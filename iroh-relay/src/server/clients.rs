//! The "Server" side of the client. Uses the `ClientConnManager`.
// Based on tailscale/derp/derp_server.go

use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicUsize},
};

use dashmap::DashMap;
use iroh_base::EndpointId;
use n0_future::IterExt;
use tokio::sync::mpsc::error::TrySendError;
use tracing::{debug, trace};

use super::{
    ConnectionId, DEFAULT_SEND_QUEUE_BYTES, OnDisconnectGuard,
    client::{Client, Config, ForwardPacketError},
};
use crate::{
    protos::{
        relay::{Datagrams, Status},
        streams::BytesStreamSink,
    },
    server::{client::SendError, metrics::Metrics},
};

/// The most receivers that the relay remembers for 1 sender. When the sender
/// leaves, the relay tells the remembered receivers that it is gone. A receiver
/// above the limit gets the datagrams of the sender, but not this notice.
/// A receiver that left gives its place to a new one.
const MAX_RECEIVERS_PER_SENDER: usize = 256;

/// Registry of connected relay clients.
///
/// This type manages the collection of active client connections and
/// handles routing messages between them.
#[derive(Debug, Clone, Default)]
pub struct Clients(Arc<Inner>);

#[derive(Debug, Default)]
struct Inner {
    /// The list of all currently connected clients.
    clients: DashMap<EndpointId, ClientState>,
    /// Map of which client has sent where
    sent_to: DashMap<EndpointId, Receivers>,
    /// Datagram bytes in the send queues of all clients.
    queued_total: Arc<AtomicUsize>,
    /// The most bytes in `queued_total`. `None` means the default.
    send_queue_bytes: Option<usize>,
}

#[derive(Debug)]
struct ClientState {
    active: Client,
    inactive: Vec<Client>,
}

impl ClientState {
    async fn shutdown_all(mut self) {
        [self.active]
            .into_iter()
            .chain(self.inactive.drain(..))
            .map(Client::shutdown)
            .join_all()
            .await;
    }
}

/// How often the relay looks for receivers that left, for 1 sender at the limit.
const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// The receivers that the relay remembers for 1 sender.
#[derive(Debug, Default)]
struct Receivers {
    ids: HashSet<EndpointId>,
    pruned_at: Option<std::time::Instant>,
}

impl Clients {
    pub(super) fn with_send_queue_bytes(bytes: usize) -> Self {
        Self(Arc::new(Inner {
            send_queue_bytes: Some(bytes),
            ..Default::default()
        }))
    }

    pub(super) fn queued_total(&self) -> Arc<AtomicUsize> {
        self.0.queued_total.clone()
    }

    pub(super) fn send_queue_bytes(&self) -> usize {
        self.0.send_queue_bytes.unwrap_or(DEFAULT_SEND_QUEUE_BYTES)
    }

    /// Shuts down all connected clients.
    ///
    /// This method gracefully disconnects all active client connections managed by
    /// this registry. It will wait for all clients to complete their shutdown before
    /// returning.
    pub async fn shutdown(&self) {
        let keys: Vec<_> = self.0.clients.iter().map(|x| *x.key()).collect();
        trace!("shutting down {} clients", keys.len());
        let clients = keys.into_iter().filter_map(|k| self.0.clients.remove(&k));
        n0_future::join_all(clients.map(|(_, state)| state.shutdown_all())).await;
    }

    /// Builds the client handler and starts the read & write loops for the connection.
    ///
    /// Once the client disconnects, the [`OnDisconnectGuard`] set in `config` will be dropped,
    /// allowing callers to be notified of the disconnect.
    pub fn register<S>(&self, client_config: Config<S>, metrics: Arc<Metrics>)
    where
        S: BytesStreamSink + Send + 'static,
    {
        let endpoint_id = client_config.guard.endpoint_id;
        trace!(remote_endpoint = %endpoint_id.fmt_short(), "registering client");

        let client = Client::new(client_config, self, metrics.clone());
        match self.0.clients.entry(endpoint_id) {
            dashmap::Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let old_client = std::mem::replace(&mut state.active, client);
                debug!(
                    remote_endpoint = %endpoint_id.fmt_short(),
                    "multiple connections found, deactivating old connection",
                );
                old_client
                    .try_send_health(Status::SameEndpointIdConnected)
                    .ok();
                state.inactive.push(old_client);
                metrics.clients_inactive_added.inc();
            }
            dashmap::Entry::Vacant(entry) => {
                entry.insert(ClientState {
                    active: client,
                    inactive: Vec::new(),
                });
            }
        }
    }

    /// Removes the client from the map of clients, & sends a notification
    /// to each client that peers has sent data to, to let them know that
    /// peer is gone from the network.
    ///
    /// Must be passed a matching connection_id.
    pub(super) fn unregister(&self, guard: OnDisconnectGuard, metrics: &Metrics) {
        let endpoint_id = guard.endpoint_id;
        let connection_id = guard.connection_id;
        trace!(
            endpoint_id = %endpoint_id.fmt_short(),
            %connection_id, "unregistering client"
        );

        let mut notify_peers = None;

        self.0.clients.remove_if_mut(&endpoint_id, |_id, state| {
            if state.active.connection_id() == connection_id {
                // The unregistering client is the currently active client
                if let Some(last_inactive_client) = state.inactive.pop() {
                    metrics.clients_inactive_removed.inc();
                    // There is an inactive client, promote to active again.
                    state.active = last_inactive_client;
                    // Inform the old client that it is healthy again.
                    state.active.try_send_health(Status::Healthy).ok();
                    // Don't remove the entry from client map.
                    false
                } else {
                    // No inactive clients: collect sent_to set for peer-gone notifications.
                    notify_peers = self
                        .0
                        .sent_to
                        .remove(&endpoint_id)
                        .map(|(_, receivers)| receivers.ids);
                    // Remove entry from the client map.
                    true
                }
            } else {
                // The unregistering client is already inactive. Remove from the list of inactive clients.
                state
                    .inactive
                    .retain(|client| client.connection_id() != connection_id);
                metrics.clients_inactive_removed.inc();
                // Active client is unmodified: keep entry in map.
                false
            }
        });

        // Inform peers that this endpoint is gone.
        // Done outside the remove_if_mut closure to avoid DashMap deadlocks.
        if let Some(peers) = notify_peers {
            for peer_id in peers {
                if let Some(peer) = self.0.clients.get(&peer_id) {
                    match peer.active.try_send_peer_gone(endpoint_id) {
                        Ok(_) => {}
                        Err(TrySendError::Full(_)) => {
                            debug!(
                                dst = %peer_id.fmt_short(),
                                "client too busy to receive peer gone notification, dropping"
                            );
                        }
                        Err(TrySendError::Closed(_)) => {
                            debug!(
                                dst = %peer_id.fmt_short(),
                                "can no longer write to client, dropping peer gone notification"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Disconnects connections registered for `endpoint_id`.
    ///
    /// With `Some(connection_id)`, disconnects only that connection (active or
    /// an inactive duplicate). With `None`, disconnects every connection for the
    /// endpoint. Returns `true` if a matching connection was found, or `false`
    /// otherwise.
    ///
    /// Shutdown happens asynchronously: each per-connection actor exits its run
    /// loop and unregisters itself after this call returns.
    pub fn disconnect(&self, endpoint_id: EndpointId, connection_id: Option<ConnectionId>) -> bool {
        let Some(state) = self.0.clients.get(&endpoint_id) else {
            return false;
        };
        let mut clients = state.inactive.iter().chain([&state.active]);
        if let Some(id) = connection_id {
            let Some(client) = clients.find(|c| c.connection_id() == id) else {
                return false;
            };
            client.start_shutdown();
        } else {
            for client in clients {
                client.start_shutdown();
            }
        }
        true
    }

    /// Attempt to send a packet to client with [`EndpointId`] `dst`.
    pub(super) fn send_packet(
        &self,
        dst: EndpointId,
        data: Datagrams,
        src: EndpointId,
        metrics: &Metrics,
    ) -> Result<(), ForwardPacketError> {
        let Some(client) = self.0.clients.get(&dst) else {
            debug!(dst = %dst.fmt_short(), "no connected client, dropped packet");
            metrics.send_packets_dropped.inc();
            return Ok(());
        };
        match client.active.try_send_packet(src, data) {
            Ok(_) => {
                // `remember_receiver` reads the map of the clients again.
                drop(client);
                self.remember_receiver(src, dst);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                debug!(
                    dst = %dst.fmt_short(),
                    "client too busy to receive packet, dropping packet"
                );
                metrics.send_packets_dropped_recipient_queue.inc();
                Err(ForwardPacketError::new(SendError::Full))
            }
            Err(TrySendError::Closed(_)) => {
                debug!(
                    dst = %dst.fmt_short(),
                    "can no longer write to client, dropping message and pruning connection"
                );
                client.active.start_shutdown();
                metrics.send_packets_dropped_recipient_queue.inc();
                Err(ForwardPacketError::new(SendError::Closed))
            }
        }
    }

    /// Records that `src` sent to `dst`, for the peer gone notice.
    fn remember_receiver(&self, src: EndpointId, dst: EndpointId) {
        let remembered: Vec<EndpointId> = {
            let mut receivers = match self.0.sent_to.entry(src) {
                dashmap::Entry::Occupied(entry) => entry.into_ref(),
                dashmap::Entry::Vacant(entry) => {
                    let mut receivers = entry.insert(Receivers::default());
                    receivers.ids.insert(dst);
                    drop(receivers);
                    // The sender can leave between its packet and this note, and `unregister`
                    // has removed its entry already. The check is after the insert and outside
                    // the lock of `sent_to`: `unregister` takes the 2 locks in the other order.
                    if !self.0.clients.contains_key(&src) {
                        self.0.sent_to.remove(&src);
                    }
                    return;
                }
            };
            if receivers.ids.len() < MAX_RECEIVERS_PER_SENDER || receivers.ids.contains(&dst) {
                receivers.ids.insert(dst);
                return;
            }
            if receivers
                .pruned_at
                .is_some_and(|at| at.elapsed() < PRUNE_INTERVAL)
            {
                return;
            }
            receivers.pruned_at = Some(std::time::Instant::now());
            receivers.ids.iter().copied().collect()
        };
        // Without the lock of `sent_to`: `unregister` takes the 2 locks in the
        // other order.
        let gone: Vec<EndpointId> = remembered
            .into_iter()
            .filter(|id| !self.0.clients.contains_key(id))
            .collect();
        if let Some(mut receivers) = self.0.sent_to.get_mut(&src) {
            for id in &gone {
                receivers.ids.remove(id);
            }
            if receivers.ids.len() < MAX_RECEIVERS_PER_SENDER {
                receivers.ids.insert(dst);
            }
        }
    }

    #[cfg(test)]
    fn active_connection_id(&self, endpoint_id: EndpointId) -> Option<ConnectionId> {
        self.0
            .clients
            .get(&endpoint_id)
            .map(|s| s.active.connection_id())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh_base::SecretKey;
    use n0_error::{Result, StdResultExt};
    use n0_future::{Stream, StreamExt};
    use n0_tracing_test::traced_test;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::{
        client::conn::Conn,
        http::ProtocolVersion,
        protos::{common::FrameType, relay::RelayToClientMsg, streams::WsBytesFramed},
        server::streams::{MaybeTlsStream, RateLimited, ServerRelayedStream},
    };

    // A sender that left between its packet and the note of its receiver must not leave an entry
    // behind: `unregister` is the only place that removes it.
    #[tokio::test]
    #[traced_test]
    async fn a_sender_that_left_leaves_no_note_of_its_receivers() {
        let gone = SecretKey::from_bytes(&[1; 32]).public();
        let receiver = SecretKey::from_bytes(&[2; 32]).public();
        let clients = Clients::default();

        clients.remember_receiver(gone, receiver);

        assert!(
            clients.0.sent_to.get(&gone).is_none(),
            "an entry for a sender that is not registered stays for ever"
        );
    }

    #[tokio::test]
    #[traced_test]
    async fn receivers_remembered_for_a_sender_are_limited() -> Result {
        let sender = SecretKey::from_bytes(&[1; 32]).public();
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        let (builder, _sender_rw) = test_client_builder(sender);
        clients.register(builder, metrics.clone());

        // 1 receiver more than the relay remembers: each gets its datagram.
        let mut receivers = Vec::new();
        for number in 0..=MAX_RECEIVERS_PER_SENDER {
            let mut seed = [2u8; 32];
            seed[..8].copy_from_slice(&(number as u64).to_le_bytes());
            let key = SecretKey::from_bytes(&seed).public();
            let (builder, mut rw) = test_client_builder(key);
            clients.register(builder, metrics.clone());
            clients.send_packet(key, Datagrams::from(&b"x"[..]), sender, &metrics)?;
            recv_frame(FrameType::RelayToClientDatagram, &mut rw).await?;
            receivers.push((key, rw));
        }

        clients
            .0
            .clients
            .get(&sender)
            .unwrap()
            .active
            .start_shutdown();
        let (last, mut last_rw) = receivers.pop().unwrap();
        for (_, mut rw) in receivers {
            let gone = tokio::time::timeout(
                Duration::from_secs(5),
                recv_frame(FrameType::EndpointGone, &mut rw),
            )
            .await
            .std_context("no peer gone notice")??;
            assert_eq!(gone, RelayToClientMsg::EndpointGone(sender));
        }

        // The notices are queued now. A notice for the last receiver would be
        // ahead of this message in the same queue.
        let client = clients.0.clients.get(&last).unwrap();
        client.active.try_send_health(Status::Healthy).ok();
        drop(client);
        recv_frame(FrameType::Status, &mut last_rw).await?;
        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn a_receiver_that_left_gives_its_place_to_a_new_one() -> Result {
        let sender = SecretKey::from_bytes(&[1; 32]).public();
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        let (builder, _sender_rw) = test_client_builder(sender);
        clients.register(builder, metrics.clone());

        let receiver = |number: usize| {
            let mut seed = [2u8; 32];
            seed[..8].copy_from_slice(&(number as u64).to_le_bytes());
            SecretKey::from_bytes(&seed).public()
        };
        let connect_and_send = async |number: usize| -> Result<_> {
            let key = receiver(number);
            let (builder, mut rw) = test_client_builder(key);
            clients.register(builder, metrics.clone());
            clients.send_packet(key, Datagrams::from(&b"x"[..]), sender, &metrics)?;
            recv_frame(FrameType::RelayToClientDatagram, &mut rw).await?;
            Ok(rw)
        };

        let mut receivers = Vec::new();
        for number in 0..MAX_RECEIVERS_PER_SENDER {
            receivers.push(connect_and_send(number).await?);
        }
        let left = receiver(0);
        clients
            .0
            .clients
            .get(&left)
            .unwrap()
            .active
            .start_shutdown();
        tokio::time::timeout(Duration::from_secs(5), async {
            while clients.0.clients.contains_key(&left) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("the receiver did not leave")?;

        let mut new_rw = connect_and_send(MAX_RECEIVERS_PER_SENDER).await?;
        clients
            .0
            .clients
            .get(&sender)
            .unwrap()
            .active
            .start_shutdown();
        let gone = tokio::time::timeout(
            Duration::from_secs(5),
            recv_frame(FrameType::EndpointGone, &mut new_rw),
        )
        .await
        .std_context("no peer gone notice")??;
        assert_eq!(gone, RelayToClientMsg::EndpointGone(sender));
        clients.shutdown().await;
        Ok(())
    }

    async fn recv_frame<
        E: std::error::Error + Sync + Send + 'static,
        S: Stream<Item = Result<RelayToClientMsg, E>> + Unpin,
    >(
        frame_type: FrameType,
        mut stream: S,
    ) -> Result<RelayToClientMsg> {
        match stream.next().await {
            Some(Ok(frame)) => {
                if frame_type != frame.typ() {
                    n0_error::bail_any!(
                        "Unexpected frame, got {:?}, but expected {:?}",
                        frame.typ(),
                        frame_type
                    );
                }
                Ok(frame)
            }
            Some(Err(err)) => Err(err).anyerr(),
            None => n0_error::bail_any!("Unexpected EOF, expected frame {frame_type:?}"),
        }
    }

    fn test_client_builder(
        key: EndpointId,
    ) -> (Config<WsBytesFramed<RateLimited<MaybeTlsStream>>>, Conn) {
        let (server, client) = tokio::io::duplex(1024);
        let guard = OnDisconnectGuard::empty(key);
        let protocol_version = ProtocolVersion::default();
        let mut config = Config::new(guard, ServerRelayedStream::test(server), protocol_version);
        config.write_timeout = Duration::from_secs(1);
        config.channel_capacity = 10;
        (config, Conn::test(client, protocol_version))
    }

    #[tokio::test]
    #[traced_test]
    async fn test_clients() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, mut a_rw) = test_client_builder(a_key);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        // send packet
        let data = b"hello world!";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        {
            let client = clients.0.clients.get(&a_key).unwrap();
            // shutdown client a, this should trigger the removal from the clients list
            client.active.start_shutdown();
        }

        // need to wait a moment for the removal to be processed
        let c = clients.clone();
        tokio::time::timeout(Duration::from_secs(1), async move {
            loop {
                if !c.0.clients.contains_key(&a_key) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .std_context("timeout")?;
        clients.shutdown().await;

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_full_queue_drops_are_counted() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, _a_rw) = test_client_builder(a_key);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        let data = [0u8; 200];
        let mut full = 0;
        for _ in 0..100 {
            match clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics) {
                Ok(()) => {}
                Err(ForwardPacketError {
                    reason: SendError::Full,
                    ..
                }) => full += 1,
                Err(err) => panic!("unexpected error: {err:#}"),
            }
        }

        assert!(full > 0);
        assert_eq!(metrics.send_packets_dropped_recipient_queue.get(), full);
        assert_eq!(metrics.send_packets_dropped.get(), 0);

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_clients_same_endpoint_id() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (a1_builder, mut a1_rw) = test_client_builder(a_key);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());

        // register client a
        clients.register(a1_builder, metrics.clone());
        let a1_conn_id = clients.active_connection_id(a_key).unwrap();

        // send packet and verify it is send to a1
        let data = b"hello world!";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a1_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        // register new client with same endpoint id
        let (a2_builder, mut a2_rw) = test_client_builder(a_key);
        clients.register(a2_builder, metrics.clone());
        let a2_conn_id = clients.active_connection_id(a_key).unwrap();
        assert!(a2_conn_id != a1_conn_id);

        // a1 is marked inactive and should receive a health frame
        let frame = recv_frame(FrameType::Status, &mut a1_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Status(Status::SameEndpointIdConnected)
        );

        // send packet and verify it is send to a2
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a2_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        // disconnect a2
        clients
            .0
            .clients
            .get(&a_key)
            .unwrap()
            .active
            .start_shutdown();

        // need to wait a moment for the removal to be processed
        tokio::time::timeout(Duration::from_secs(1), {
            let clients = clients.clone();
            async move {
                // wait until the active connection is no longer a2 (which we unregistered)
                while clients.active_connection_id(a_key) == Some(a2_conn_id) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await
        .std_context("timeout")?;

        // a1 should be marked active again now
        assert_eq!(clients.active_connection_id(a_key), Some(a1_conn_id));

        // a1 is marked active again and should receive a health frame
        let frame = recv_frame(FrameType::Status, &mut a1_rw).await?;
        assert_eq!(frame, RelayToClientMsg::Status(Status::Healthy));

        // a1 should receive packets
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a1_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        // after shutting down the now-active client, there should no longer be an entry for that endpoint id
        clients
            .0
            .clients
            .get(&a_key)
            .unwrap()
            .active
            .start_shutdown();

        // need to wait a moment for the removal to be processed
        tokio::time::timeout(Duration::from_secs(1), {
            let clients = clients.clone();
            async move {
                // wait until the active connection is no longer a2 (which we unregistered)
                while clients.0.clients.contains_key(&a_key) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await
        .std_context("timeout")?;

        clients.shutdown().await;

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_peer_gone_notification() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());

        // Register both clients
        let (builder_a, _a_rw) = test_client_builder(a_key);
        let (builder_b, mut b_rw) = test_client_builder(b_key);
        clients.register(builder_a, metrics.clone());
        clients.register(builder_b, metrics.clone());

        // A sends a packet to B (records sent_to[A] = {B})
        let data = b"hello b!";
        clients.send_packet(b_key, Datagrams::from(&data[..]), a_key, &metrics)?;

        // B receives the packet
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut b_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: a_key,
                datagrams: data.to_vec().into(),
            }
        );

        // Disconnect A
        {
            let client = clients.0.clients.get(&a_key).unwrap();
            client.active.start_shutdown();
        }

        // Wait for A to unregister
        tokio::time::timeout(Duration::from_secs(1), {
            let clients = clients.clone();
            async move {
                while clients.0.clients.contains_key(&a_key) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await
        .std_context("timeout waiting for A to unregister")?;

        // B should receive EndpointGone(a_key): notifying B that A is gone
        let frame = recv_frame(FrameType::EndpointGone, &mut b_rw).await?;
        assert_eq!(frame, RelayToClientMsg::EndpointGone(a_key));

        clients.shutdown().await;
        Ok(())
    }

    /// Sends datagrams of 32 KiB to a client that does not read, and counts
    /// the accepted ones.
    fn fill_queue(clients: &Clients, to: EndpointId, metrics: &Metrics) -> usize {
        let from = SecretKey::from_bytes(&[9; 32]).public();
        let data = vec![0u8; 32 * 1024];
        (0..300)
            .filter(|_| {
                clients
                    .send_packet(to, Datagrams::from(&data[..]), from, metrics)
                    .is_ok()
            })
            .count()
    }

    fn idle_client(clients: &Clients, seed: u8, metrics: &Arc<Metrics>) -> (EndpointId, Conn) {
        let key = SecretKey::from_bytes(&[seed; 32]).public();
        let (mut builder, rw) = test_client_builder(key);
        // Room for more packets than the byte limits hold.
        builder.channel_capacity = 512;
        builder.write_timeout = Duration::from_secs(60);
        clients.register(builder, metrics.clone());
        (key, rw)
    }

    #[tokio::test]
    #[traced_test]
    async fn send_queue_of_a_client_is_limited_in_bytes() -> Result {
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        let (key, mut rw) = idle_client(&clients, 1, &metrics);

        // 4 MiB, plus the datagrams that are already on the way out.
        let accepted = fill_queue(&clients, key, &metrics);
        assert!((128..=130).contains(&accepted), "accepted {accepted}");

        // The client reads again: the queue drains and takes new datagrams.
        for _ in 0..accepted {
            recv_frame(FrameType::RelayToClientDatagram, &mut rw).await?;
        }
        assert!(fill_queue(&clients, key, &metrics) >= 128);
        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn a_datagram_counts_until_it_is_written_or_dropped() -> Result {
        const LEN: usize = 32 * 1024;
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        let (key, mut rw) = idle_client(&clients, 1, &metrics);
        let from = SecretKey::from_bytes(&[9; 32]).public();
        let queued = clients.queued_total();
        let until = async |what: &str, done: &dyn Fn() -> bool| {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .std_context(what.to_string())
        };

        // The connection took the datagram, and its write waits for the reader.
        clients.send_packet(key, Datagrams::from(&vec![0u8; LEN][..]), from, &metrics)?;
        until("the connection did not take the datagram", &|| {
            clients
                .0
                .clients
                .get(&key)
                .unwrap()
                .active
                .packets_waiting()
                == 0
        })
        .await?;
        assert_eq!(queued.load(std::sync::atomic::Ordering::Relaxed), LEN);
        recv_frame(FrameType::RelayToClientDatagram, &mut rw).await?;
        until("a written datagram still counts", &|| {
            queued.load(std::sync::atomic::Ordering::Relaxed) == 0
        })
        .await?;

        // A datagram that is dropped with its connection counts no more.
        clients.send_packet(key, Datagrams::from(&vec![0u8; LEN][..]), from, &metrics)?;
        clients.send_packet(key, Datagrams::from(&vec![0u8; LEN][..]), from, &metrics)?;
        clients.shutdown().await;
        until("a dropped datagram still counts", &|| {
            queued.load(std::sync::atomic::Ordering::Relaxed) == 0
        })
        .await?;
        Ok(())
    }

    /// The owner of a block of memory that tells when the block is freed.
    struct Block(Vec<u8>, Arc<std::sync::atomic::AtomicBool>);

    impl AsRef<[u8]> for Block {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl Drop for Block {
        fn drop(&mut self) {
            self.1.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The counted bytes of a queue equal the memory that it holds: a queued datagram has a
    /// buffer of its own.
    #[tokio::test]
    #[traced_test]
    async fn a_queued_datagram_holds_a_buffer_of_its_own() -> Result {
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        let (key, rw) = idle_client(&clients, 1, &metrics);
        let from = SecretKey::from_bytes(&[9; 32]).public();

        // The connection takes this datagram, and its write waits for the reader. The next
        // datagram stays in the queue.
        clients.send_packet(
            key,
            Datagrams::from(&vec![0u8; 32 * 1024][..]),
            from,
            &metrics,
        )?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while clients
                .0
                .clients
                .get(&key)
                .unwrap()
                .active
                .packets_waiting()
                != 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("the connection did not take the datagram")?;

        let freed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let block = bytes::Bytes::from_owner(Block(vec![7u8; 64 * 1024], freed.clone()));
        let datagram = Datagrams {
            ecn: None,
            segment_size: None,
            contents: block.slice(0..1),
        };
        clients.send_packet(key, datagram, from, &metrics)?;
        drop(block);

        assert!(
            freed.load(std::sync::atomic::Ordering::SeqCst),
            "a queued datagram shares memory with the block that it was cut from"
        );
        drop(rw);
        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn send_queues_of_all_clients_are_limited_in_bytes() -> Result {
        let clients = Clients::with_send_queue_bytes(1024 * 1024);
        let metrics = Arc::new(Metrics::default());
        let (first, _first_rw) = idle_client(&clients, 1, &metrics);
        let (second, _second_rw) = idle_client(&clients, 2, &metrics);

        let accepted = fill_queue(&clients, first, &metrics);
        assert!((32..=34).contains(&accepted), "accepted {accepted}");

        // The total is full: a client with an empty queue still gets 1.
        let accepted = fill_queue(&clients, second, &metrics);
        assert!((1..=3).contains(&accepted), "accepted {accepted}");
        clients.shutdown().await;
        Ok(())
    }
}
