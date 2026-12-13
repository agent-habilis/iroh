use std::{
    collections::{BTreeSet, VecDeque},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::Poll,
};

use iroh_base::{EndpointId, TransportAddr};
use n0_error::StackResultExt;
use n0_future::{
    FuturesUnordered, FuturesUnorderedBounded, MaybeFuture, MergeUnbounded, Stream, StreamExt,
    boxed::BoxStream,
    future::{Boxed, now_or_never},
    task::JoinSet,
    time::{self, Duration, Instant},
};
use n0_watcher::Watcher;
use noq::{Closed, PathStats, PathStatus, WeakConnectionHandle};
use noq_proto::{PathError, PathEvent as NoqPathEvent, PathId, n0_nat_traversal};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::{SmallVec, smallvec};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Level, Span, debug, error, event, info_span, instrument, trace, warn};

use self::path_state::RemotePathState;
pub(crate) use self::path_watcher::PathStateReceiver;
pub use self::{
    path_watcher::{Path, PathEvent, PathEventStream, PathList, PathListIter, PathListStream},
    remote_info::{RemoteInfo, TransportAddrInfo, TransportAddrUsage},
};
use super::{MappedAddrs, Source};
use crate::{
    address_lookup::{AddressLookupFailed, AddressLookupServices, Item as AddressLookupItem},
    endpoint::DirectAddr,
    socket::{
        Metrics as SocketMetrics, RELAY_PATH_MAX_IDLE_TIMEOUT,
        remote_map::remote_state::path_watcher::PathStateSender,
        transports::{self, OwnedTransmit, TransportsSender},
    },
};

mod path_state;
mod path_watcher;
mod remote_info;

/// How often to attempt holepunching.
///
/// If there have been no changes to the NAT address candidates, holepunching will not be
/// attempted more frequently than at this interval.
const HOLEPUNCH_ATTEMPTS_INTERVAL: Duration = Duration::from_secs(5);

/// The latency at or under which we don't try to upgrade to a better path.
const GOOD_ENOUGH_LATENCY: Duration = Duration::from_millis(10);

// TODO: use this
// /// How long since the last activity we try to keep an established endpoint peering alive.
// ///
// /// It's also the idle time at which we stop doing QAD queries to keep NAT mappings alive.
// pub(super) const SESSION_ACTIVE_TIMEOUT: Duration = Duration::from_secs(45);

/// How often we try to upgrade to a better path.
///
/// Even if we have some non-relay route that works.
const UPGRADE_INTERVAL: Duration = Duration::from_secs(60);

/// The time after which an idle [`RemoteStateActor`] stops.
///
/// The actor only enters the idle state if no connections are active and no inbox senders exist
/// apart from the one stored in the endpoint map. Stopping and restarting the actor in this state
/// is not an issue; a timeout here serves the purpose of not stopping-and-recreating actors
/// in a high frequency, and to keep data about previous path around for subsequent connections.
const ACTOR_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

// QUIC retransmits dropped Initials; a blocked transport must not retain them indefinitely.
const DATAGRAM_SEND_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_DATAGRAM_SEND_TASKS: usize = 16;

/// The datagram sends in flight, each task with its own limit of [`MAX_DATAGRAM_SEND_TASKS`].
#[derive(derive_more::Debug)]
struct SendTasks {
    /// To the selected path, or to all known paths if none is selected.
    #[debug("{} sends", primary.len())]
    primary: FuturesUnorderedBounded<Boxed<()>>,
    /// To the other known paths while a path is selected. A transport among them that takes no
    /// datagram holds its slots, and must not hold those of the selected path.
    #[debug("{} sends", fan_out.len())]
    fan_out: FuturesUnorderedBounded<Boxed<()>>,
}

impl SendTasks {
    fn new() -> Self {
        Self {
            primary: FuturesUnorderedBounded::new(MAX_DATAGRAM_SEND_TASKS),
            fan_out: FuturesUnorderedBounded::new(MAX_DATAGRAM_SEND_TASKS),
        }
    }
}

fn spawn_send(
    slots: &mut FuturesUnorderedBounded<Boxed<()>>,
    sender: Box<TransportsSender>,
    transmit: OwnedTransmit,
    targets: SmallVec<[transports::FourTuple; 8]>,
) {
    if targets.is_empty() {
        return;
    }
    let send = Box::pin(
        async move {
            if time::timeout(
                DATAGRAM_SEND_TIMEOUT,
                send_datagram_to_targets(sender, transmit, targets),
            )
            .await
            .is_err()
            {
                debug!("Datagram send timed out");
            }
        }
        .instrument(Span::current()),
    );
    if slots.try_push(send).is_err() {
        debug!("dropping datagram: send task limit reached");
    }
}

/// A stream of events from all paths for all connections.
///
/// The connection is identified using [`ConnId`].  The event `Err` variant happens when the
/// actor has lagged processing the events, which is rather critical for us.
type PathEvents = MergeUnbounded<
    Pin<Box<dyn Stream<Item = (ConnId, Result<NoqPathEvent, noq::Lagged>)> + Send + Sync>>,
>;

/// A stream of events of announced NAT traversal candidate addresses for all connections.
///
/// The connection is identified using [`ConnId`].
type AddrEvents = MergeUnbounded<
    Pin<
        Box<
            dyn Stream<Item = (ConnId, Result<n0_nat_traversal::Event, noq::Lagged>)> + Send + Sync,
        >,
    >,
>;

/// The state we need to know about a single remote endpoint.
///
/// This actor manages all connections to the remote endpoint.  It will trigger holepunching
/// and select the best path etc.
pub(super) struct RemoteStateActor {
    /// All connections we have to this remote endpoint.
    connections: FxHashMap<ConnId, ConnectionState>,
    /// State of the actor and hooks into the rest of the remote endpoint.
    ///
    /// This is on a separate struct so that we can have parallel mutable borrows to
    /// `connections` and `state`.
    state: State,
}

/// State of the [`RemoteStateActor`] and hooks into the rest of the remote endpoint.
struct State {
    /// The endpoint ID of the remote endpoint.
    endpoint_id: EndpointId,

    // Hooks into the rest of the Socket.
    //
    /// Metrics.
    metrics: Arc<SocketMetrics>,
    /// Our local addresses.
    ///
    /// These are our local addresses and any reflexive transport addresses.
    local_direct_addrs: n0_watcher::Direct<BTreeSet<DirectAddr>>,
    /// The mapped addresses for this endpoint.
    mapped_addrs: MappedAddrs,
    /// Address lookup service, cloned from the socket.
    address_lookup: AddressLookupServices,

    // Internal state - Noq Connections we are managing.
    //
    /// Notifications when connections are closed.
    connections_close: FuturesUnordered<OnClosed>,
    /// Events emitted by Noq about path changes, for all paths, all connections.
    path_events: PathEvents,
    /// A stream of events of announced NAT traversal candidate addresses for all connections.
    addr_events: AddrEvents,

    // Internal state - Holepunching and path state.
    //
    /// All possible paths we are aware of.
    ///
    /// These paths might be entirely impossible to use, since they are added by Address Lookup
    /// mechanisms.  The are only potentially usable.
    paths: RemotePathState,
    /// Information about the last holepunching attempt.
    last_holepunch: Option<HolepunchAttempt>,

    /// The path we currently consider the preferred path to the remote endpoint.
    ///
    /// **We expect this path to work.** If we become aware this path is broken then it is
    /// set back to `None`.  Having a selected path does not mean we may not be able to get
    /// a better path: e.g. when the selected path is a relay path we still need to trigger
    /// holepunching regularly.
    ///
    /// We only select a path once the path is functional in Noq.
    selected_path: Option<transports::FourTuple>,
    /// Time at which we should schedule the next holepunch attempt.
    scheduled_holepunch: Option<Instant>,
    /// When to next attempt opening paths in [`Self::pending_open_paths`].
    scheduled_open_path: Option<Instant>,
    /// Paths which we still need to open.
    ///
    /// They failed to open because we did not have enough CIDs issued by the remote.
    pending_open_paths: VecDeque<transports::FourTuple>,

    // Internal state - address lookup
    //
    /// Stream of Address Lookup results, or always pending if Address Lookup is not running.
    address_lookup_stream: Option<BoxStream<Result<AddressLookupItem, AddressLookupFailed>>>,

    /// The path selector used to pick the preferred path among the candidates.
    path_selector: Arc<dyn PathSelector>,
}

impl RemoteStateActor {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        endpoint_id: EndpointId,
        local_direct_addrs: n0_watcher::Direct<BTreeSet<DirectAddr>>,
        mapped_addrs: MappedAddrs,
        metrics: Arc<SocketMetrics>,
        address_lookup: AddressLookupServices,
        path_selector: Arc<dyn PathSelector>,
    ) -> Self {
        Self {
            connections: FxHashMap::default(),
            state: State {
                endpoint_id,
                metrics: metrics.clone(),
                local_direct_addrs,
                mapped_addrs,
                address_lookup,
                connections_close: Default::default(),
                path_events: Default::default(),
                addr_events: Default::default(),
                paths: RemotePathState::new(metrics),
                last_holepunch: None,
                selected_path: Default::default(),
                scheduled_holepunch: None,
                scheduled_open_path: None,
                pending_open_paths: VecDeque::new(),
                address_lookup_stream: None,
                path_selector,
            },
        }
    }

    pub(super) fn start(
        self,
        initial_msgs: Vec<RemoteStateMessage>,
        tasks: &mut JoinSet<(EndpointId, Vec<RemoteStateMessage>)>,
        shutdown_token: CancellationToken,
        parent_span: Span,
    ) -> mpsc::Sender<RemoteStateMessage> {
        let (tx, rx) = mpsc::channel(16);
        let endpoint_id = self.state.endpoint_id;

        // Ideally we'd use the endpoint span as parent.  We'd have to plug that span into
        // here somehow.  Instead we have no parent and explicitly set the me attribute.  If
        // we don't explicitly set a span we get the spans from whatever call happens to
        // first create the actor, which is often very confusing as it then keeps those
        // spans for all logging of the actor.
        tasks.spawn(
            self.run(initial_msgs, rx, shutdown_token)
                .instrument(info_span!(
                    parent: parent_span,
                    "RemoteStateActor",
                    remote = %endpoint_id.fmt_short(),
                )),
        );
        tx
    }

    /// Runs the main loop of the actor.
    async fn run(
        mut self,
        initial_msgs: Vec<RemoteStateMessage>,
        mut inbox: mpsc::Receiver<RemoteStateMessage>,
        shutdown_token: CancellationToken,
    ) -> (EndpointId, Vec<RemoteStateMessage>) {
        trace!("actor started");
        let mut send_tasks = SendTasks::new();
        for msg in initial_msgs {
            self.handle_message(msg, &mut send_tasks);
        }
        let idle_timeout = time::sleep(ACTOR_MAX_IDLE_TIMEOUT);
        n0_future::pin!(idle_timeout);

        let check_connections = time::interval(UPGRADE_INTERVAL);
        n0_future::pin!(check_connections);

        loop {
            let scheduled_path_open = match self.state.scheduled_open_path {
                Some(when) => MaybeFuture::Some(time::sleep_until(when)),
                None => MaybeFuture::None,
            };
            n0_future::pin!(scheduled_path_open);
            let scheduled_hp = match self.state.scheduled_holepunch {
                Some(when) => MaybeFuture::Some(time::sleep_until(when)),
                None => MaybeFuture::None,
            };
            n0_future::pin!(scheduled_hp);
            if !self.is_idle(&inbox) {
                idle_timeout
                    .as_mut()
                    .reset(Instant::now() + ACTOR_MAX_IDLE_TIMEOUT);
            }

            tokio::select! {
                biased;

                _ = shutdown_token.cancelled() => {
                    trace!("actor cancelled");
                    break;
                }
                Some(()) = send_tasks.primary.next(), if !send_tasks.primary.is_empty() => {}
                Some(()) = send_tasks.fan_out.next(), if !send_tasks.fan_out.is_empty() => {}
                msg = inbox.recv() => {
                    match msg {
                        Some(msg) => {
                            // A handshake in flight has no registered connection yet, so
                            // its traffic must keep the actor alive: the actor's shutdown
                            // evicts the mapped address that noq still sends to.
                            if matches!(
                                msg,
                                RemoteStateMessage::SendDatagram(..)
                                    | RemoteStateMessage::ResolveRemote(..)
                            ) {
                                idle_timeout
                                    .as_mut()
                                    .reset(Instant::now() + ACTOR_MAX_IDLE_TIMEOUT);
                            }
                            self.handle_message(msg, &mut send_tasks)
                        }
                        None => break,
                    }
                }
                Some((id, evt)) = self.state.path_events.next() => {
                    self.handle_path_event(id, evt);
                }
                Some((id, evt)) = self.state.addr_events.next() => {
                    trace!(?id, ?evt, "remote addrs updated, triggering holepunching");
                    self.trigger_holepunching();
                }
                Some((conn_id, closed)) = self.state.connections_close.next(), if !self.state.connections_close.is_empty() => {
                    self.handle_connection_close(conn_id, closed);
                }
                res = self.state.local_direct_addrs.updated() => {
                    if let Err(n0_watcher::Disconnected) = res {
                        trace!("direct address watcher disconnected, shutting down");
                        break;
                    }
                    self.update_local_direct_address();
                    trace!("local addrs updated, triggering holepunching");
                    self.trigger_holepunching();
                }
                _ = &mut scheduled_path_open => {
                    trace!("triggering scheduled path_open");
                    self.state.scheduled_open_path = None;
                    let mut addrs = std::mem::take(&mut self.state.pending_open_paths);
                    while let Some(addr) = addrs.pop_front() {
                        self.open_path_on_all_conns(&addr);
                    }
                }
                _ = &mut scheduled_hp => {
                    trace!("triggering scheduled holepunching");
                    self.state.scheduled_holepunch = None;
                    self.trigger_holepunching();
                }
                Some(item) = maybe_next(self.state.address_lookup_stream.as_mut()), if self.state.address_lookup_stream.is_some() => {
                    self.state.handle_address_lookup_item(item);
                }
                _ = check_connections.tick() => {
                    self.check_connections();
                }
                _ = &mut idle_timeout => {
                    if self.is_idle(&inbox) {
                        trace!("idle timeout expired and still idle: terminate actor");
                        break;
                    } else {
                        // Seems like we weren't really idle, so we reset
                        idle_timeout.as_mut().reset(Instant::now() + ACTOR_MAX_IDLE_TIMEOUT);
                    }
                }
            }
        }

        inbox.close();
        // There might be a race between checking `inbox.is_empty()` and `inbox.close()`,
        // so we pull out all messages that are left over.
        let mut leftover_msgs = Vec::with_capacity(inbox.len());
        inbox.recv_many(&mut leftover_msgs, inbox.len()).await;

        trace!("actor terminating");
        (self.state.endpoint_id, leftover_msgs)
    }

    /// Returns `true` if the actor is fully idle.
    fn is_idle(&self, inbox: &mpsc::Receiver<RemoteStateMessage>) -> bool {
        self.connections.is_empty()
            && inbox.is_empty()
            && self.state.paths.resolve_requests_is_empty()
    }

    /// Handles an actor message.
    #[instrument(skip(self))]
    fn handle_message(&mut self, msg: RemoteStateMessage, send_tasks: &mut SendTasks) {
        match msg {
            RemoteStateMessage::SendDatagram(sender, transmit) => {
                self.state
                    .handle_msg_send_datagram(sender, transmit, send_tasks);
            }
            RemoteStateMessage::AddConnection(handle, path_idle_timeout, tx) => {
                self.handle_msg_add_connection(handle, path_idle_timeout, tx);
            }
            RemoteStateMessage::ResolveRemote(addrs, tx) => {
                self.state.handle_msg_resolve_remote(addrs, tx);
            }
            RemoteStateMessage::RemoveAddrs(addrs, tx) => {
                self.handle_msg_remove_addrs(addrs, tx);
            }
            RemoteStateMessage::RemoteInfo(tx) => {
                let addrs = self.state.paths.to_remote_addrs();
                let info = RemoteInfo {
                    endpoint_id: self.state.endpoint_id,
                    addrs,
                };
                tx.send(info).ok();
            }
            RemoteStateMessage::NetworkChange { is_major } => {
                self.handle_msg_network_change(is_major);
            }
        }
    }

    /// Handles [`RemoteStateMessage::AddConnection`].
    ///
    /// Error returns are fatal and kill the actor.
    fn handle_msg_add_connection(
        &mut self,
        conn: noq::Connection,
        path_idle_timeout: Duration,
        tx: oneshot::Sender<PathStateReceiver>,
    ) {
        let (path_state_sender, path_state_receiver) = PathStateSender::new();
        self.state.metrics.num_conns_opened.inc();
        // Remove any conflicting stable_ids from the local state.
        let conn_id = ConnId(conn.stable_id());
        self.connections.remove(&conn_id);

        // Hook up paths, NAT addresses and connection closed event streams.
        self.state
            .path_events
            .push(Box::pin(conn.path_events().map(move |evt| (conn_id, evt))));
        self.state.addr_events.push(Box::pin(
            conn.nat_traversal_updates().map(move |evt| (conn_id, evt)),
        ));
        self.state.connections_close.push(OnClosed::new(&conn));

        // Add local addrs to the connection
        let local_addrs = self.state.local_candidates();
        update_qnt_candidates(&conn, &local_addrs);

        // Store the connection
        let conn_state = self
            .connections
            .entry(conn_id)
            .insert_entry(ConnectionState {
                handle: conn.weak_handle(),
                path_state: path_state_sender,
                paths: Default::default(),
                closing: Default::default(),
                path_idle_timeout,
                has_been_direct: false,
            })
            .into_mut();

        // habilis-network patch (Initial fan-out, part 3): the mirror case of the
        // learn-time hook — this connection may have been created *after* a
        // custom-transport address was learned, and born on the relay path
        // that won the handshake race. Queue the book's custom addresses so
        // the client opens them on it; see `schedule_open_learned_paths`.
        {
            let known: Vec<transports::Addr> = self.state.paths.addrs().cloned().collect();
            self.state.schedule_open_learned_paths(known.iter());
        }

        // Store PathId(0), set path_status and select best path, check if holepunching
        // is needed.
        if let Some(path) = conn.path(PathId::ZERO) {
            let path_remote = self
                .state
                .register_and_configure_path(conn_id, conn_state, &path);
            conn_state.update_path_idle_timeouts(&conn);

            if let Some(path_remote) = path_remote
                && !path_remote.is_relay()
                && conn.side().is_client()
            {
                // We may have raced this with a relay address.  Try and add any
                // relay addresses we have back.
                let relays = self
                    .state
                    .paths
                    .addrs()
                    .filter(|addr| addr.is_relay())
                    .map(|addr| transports::FourTuple::from_remote(addr.clone()))
                    .collect::<Vec<_>>();
                for open_addr in relays {
                    self.state
                        .open_path_on_conn(conn_id, conn_state, &conn, &open_addr);
                }
            }
        }
        self.trigger_holepunching();
        self.select_path();
        tx.send(path_state_receiver).ok();
    }

    /// Handles [`RemoteStateMessage::RemoveAddrs`].
    fn handle_msg_remove_addrs(&mut self, addrs: BTreeSet<TransportAddr>, tx: oneshot::Sender<()>) {
        let addrs: Vec<_> = to_transports_addr(self.state.endpoint_id, addrs).collect();
        for addr in &addrs {
            self.state.paths.remove(addr);
        }
        for conn_state in self.connections.values() {
            let Some(conn) = conn_state.handle.upgrade() else {
                continue;
            };
            for (path_id, network_path) in &conn_state.paths {
                if addrs.contains(&network_path.remote())
                    && let Some(path) = conn.path(*path_id)
                {
                    // Refused for the last path of the connection, which stays.
                    path.close().ok();
                }
            }
        }
        tx.send(()).ok();
    }

    /// Handles [`RemoteStateMessage::NetworkChange`].
    fn handle_msg_network_change(&mut self, is_major: bool) {
        // Ping all the paths so loss-detection starts ASAP.
        for conn in self.connections.values() {
            if let Some(noq_conn) = conn.handle.upgrade() {
                for (path_id, addr) in &conn.paths {
                    if let Some(path) = noq_conn.path(*path_id) {
                        // Ping the current path
                        if let Err(err) = path.ping() {
                            warn!(%err, %path_id, ?addr, "failed to ping path");
                        }
                    }
                }
            }
        }

        if is_major {
            self.trigger_holepunching();
        }
    }

    fn handle_connection_close(&mut self, conn_id: ConnId, closed: Closed) {
        event!(
            target: "iroh::_events::conn::closed",
            Level::DEBUG,
            %conn_id,
            remote_id = %self.state.endpoint_id.fmt_short(),
            reason=?closed.reason,
        );

        if let Some(conn_state) = self.connections.remove(&conn_id) {
            self.state.metrics.num_conns_closed.inc();
            conn_state.path_state.close(closed);
        }
        if self.connections.is_empty() {
            trace!("last connection closed - clearing selected_path");
            self.state.selected_path = None;
        }
    }

    /// Updates the local [`DirectAddr`]s to all connections.
    ///
    /// Each connection needs to have the local direct addresses to use as QNT address
    /// candidates.
    fn update_local_direct_address(&mut self) {
        let local_addrs = self.state.local_candidates();
        for conn in self.connections.values().filter_map(|s| s.handle.upgrade()) {
            update_qnt_candidates(&conn, &local_addrs);
        }
        // todo: trace
    }

    /// Triggers holepunching to the remote endpoint.
    ///
    /// This will manage the entire process of holepunching with the remote endpoint.
    ///
    /// - Holepunching happens on the Connection with the lowest [`ConnId`] which is a
    ///   client.
    ///   - Both endpoints may initiate holepunching if both have a client connection.
    ///   - Any opened paths are opened on all other connections without holepunching.
    /// - If there are no changes in local or remote candidate addresses since the
    ///   last attempt **and** there was a recent attempt, a trigger_holepunching call
    ///   will be scheduled instead.
    fn trigger_holepunching(&mut self) {
        if self.connections.is_empty() {
            trace!("not holepunching: no connections");
            return;
        }

        let Some(conn) = self
            .connections
            .iter()
            .filter_map(|(id, state)| state.handle.upgrade().map(|conn| (*id, conn)))
            .filter(|(_, conn)| conn.side().is_client())
            .min_by_key(|(id, _)| *id)
            .map(|(_, conn)| conn)
        else {
            trace!("not holepunching: no client connection");
            return;
        };
        let remote_candidates = match conn.get_remote_nat_traversal_addresses() {
            Ok(addrs) => BTreeSet::from_iter(addrs),
            Err(err) => {
                warn!("failed to get nat candidate addresses: {err:#}");
                return;
            }
        };
        let local_candidates = self.state.local_candidates();
        let new_candidates = self
            .state
            .last_holepunch
            .as_ref()
            .map(|last_hp| {
                // Addrs are allowed to disappear, but if there are new ones we need to
                // holepunch again.
                trace!(
                    ?last_hp,
                    ?local_candidates,
                    ?remote_candidates,
                    "candidates to holepunch?"
                );
                !remote_candidates.is_subset(&last_hp.remote_candidates)
                    || !local_candidates.is_subset(&last_hp.local_candidates)
            })
            .unwrap_or(true);
        if !new_candidates && let Some(ref last_hp) = self.state.last_holepunch {
            let next_hp = last_hp.when + HOLEPUNCH_ATTEMPTS_INTERVAL;
            let now = Instant::now();
            if next_hp > now {
                trace!(scheduled_in = ?(next_hp - now), "not holepunching: no new addresses");
                self.state.scheduled_holepunch = Some(next_hp);
                return;
            }
        }

        self.state.do_holepunching(conn);
    }

    #[instrument(skip(self))]
    fn handle_path_event(&mut self, conn_id: ConnId, event: Result<NoqPathEvent, noq::Lagged>) {
        let Ok(event) = event else {
            warn!("missed a PathEvent, RemoteStateActor lagging");
            // TODO: Is it possible to recover using the sync APIs to figure out what the
            //    state of the connection and it's paths are?
            return;
        };
        let Some(conn_state) = self.connections.get_mut(&conn_id) else {
            trace!("event for removed connection");
            return;
        };
        let Some(conn) = conn_state.handle.upgrade() else {
            trace!("event for closed connection");
            return;
        };
        trace!("path event");
        match event {
            NoqPathEvent::Established { id: path_id, .. } => {
                let Some(path) = conn.path(path_id) else {
                    trace!("path open event for unknown path");
                    return;
                };

                self.state
                    .register_and_configure_path(conn_id, conn_state, &path);
                conn_state.update_path_idle_timeouts(&conn);
                self.select_path();
            }
            NoqPathEvent::Abandoned { id, reason, .. } => {
                // Remove abandoned path from the conn state.
                let Some(network_path) = conn_state.remove_path(&id, &conn) else {
                    debug!(%id, "path not in path_id_map");
                    return;
                };
                conn_state.update_path_idle_timeouts(&conn);

                // We track all known remote addresses for the peer in `State::paths`. The
                // paths are tracked by remote address only (we ignore the local
                // IP). Therefore, we mark a remote addr as abandoned in the remote-global
                // state only once no connections have any path to that remote addr.
                if !conn_state
                    .paths
                    .values()
                    .any(|tuple| tuple.remote() == network_path.remote())
                {
                    self.state.paths.abandoned_path(&network_path.remote());
                }

                event!(
                    target: "iroh::_events::path::abandoned",
                    Level::DEBUG,
                    remote = %self.state.endpoint_id.fmt_short(),
                    %conn_id,
                    path_id = %id,
                    %network_path,
                    ?reason
                );

                // If the remote closed our selected path, select a new one.
                self.select_path();
            }
            NoqPathEvent::Discarded { id, path_stats, .. } => {
                debug!(%conn_id, path_id = %id, ?path_stats, "path discarded");
            }
            NoqPathEvent::RemoteStatus { .. } | NoqPathEvent::ObservedAddr { .. } => {
                // Nothing to do for these events.
            }
            _ => {
                // We expect to keep noq and iroh in sync in all test setups, but in production it's totally possible
                // that iroh itself is linked against a newer version of noq with additional events we don't yet
                // know how to handle.
                #[cfg(test)]
                panic!("Unhandled path event: {event:?}");
            }
        }
    }

    /// Selects the preferred path by invoking the configured [`PathSelector`].
    ///
    /// The selected path is added to any connections which do not yet have it.  Any unused
    /// direct paths are closed for all connections.
    #[instrument(skip_all)]
    fn select_path(&mut self) {
        let current_path = self.state.selected_path.as_ref();
        let selected_addr = {
            let ctx = PathSelectionContext::new(current_path, &self.connections);
            self.state.path_selector.select(&ctx).selected().cloned()
        };

        if let Some(addr) = selected_addr
            && self.state.selected_path.as_ref() != Some(&addr)
        {
            let prev_remote = self.state.selected_path.replace(addr.clone());
            if left_ip(prev_remote.as_ref(), &addr) {
                let known: Vec<transports::Addr> = self.state.paths.addrs().cloned().collect();
                self.state.schedule_open_learned_paths(known.iter());
            }
            event!(
                target: "iroh::_events::path::selected",
                Level::DEBUG,
                remote = %self.state.endpoint_id.fmt_short(),
                network_path = %addr,
                prev_network_path = %prev_remote.map(|p| format!("{p}")).unwrap_or("None".to_string()),
            );
        } else {
            trace!(?current_path, "keeping current path");
        }

        self.apply_selected_path();
    }

    /// Propagates a change of [`State::selected_path`] to noq.
    ///
    /// Iterates over all connections and applies the selected path as follows:
    /// - Closes non-selected IP paths (but keeps one IP path open still)
    /// - Sets all non-selected paths to [`PathStatus::Backup`]
    /// - Opens the selected path if it does not exist on the connection
    /// - Sets the selected path to [`PathStatus::Available`]
    fn apply_selected_path(&mut self) {
        let Some(selected) = self.state.selected_path.clone() else {
            // We can't open the selected path on all paths if we don't have one yet.  And
            // we can't close all "unselected" paths either, because we don't know which one
            // is selected.
            return;
        };

        for (conn_id, conn_state) in self.connections.iter_mut() {
            let Some(conn) = conn_state.handle.upgrade() else {
                continue;
            };

            // Open path if it doesn't exist yet.
            self.state
                .open_path_on_conn(*conn_id, conn_state, &conn, &selected);

            for (path_id, path_fourtuple) in conn_state.paths.iter() {
                if conn_state.closing.contains(path_id) {
                    continue;
                }
                let Some(path) = conn.path(*path_id) else {
                    continue;
                };

                // Closes redundant IP paths so that at most one remains per connection.
                //
                // Relay and custom paths are kept open. Only the client closes paths,
                // to avoid the client and server independently closing different paths
                // and racing to abandon the last one.
                if conn.side().is_client()
                    && path_fourtuple.is_ip()
                    && path_fourtuple != &selected
                    && conn_state
                        .paths
                        .iter()
                        .filter(|(id, a)| a.is_ip() && !conn_state.closing.contains(*id))
                        .count()
                        > 1
                {
                    trace!(?path_fourtuple, %conn_id, %path_id, "closing direct path");
                    match path.close() {
                        Err(noq_proto::ClosePathError::MultipathNotNegotiated) => {
                            error!("multipath not negotiated");
                        }
                        Err(noq_proto::ClosePathError::LastOpenPath) => {
                            error!("could not close last open path");
                        }
                        Err(noq_proto::ClosePathError::ClosedPath) => {
                            // We already closed this.
                            conn_state.closing.insert(*path_id);
                        }
                        Ok(()) => {
                            conn_state.closing.insert(*path_id);
                        }
                    }
                    continue;
                }

                // Set path status: The selected path becomes Available, all other paths
                // become Backup.
                self.state.set_path_status(*conn_id, &path, path_fourtuple);
            }

            conn_state.update_path_idle_timeouts(&conn);

            // Record the new selected path in the path watcher.
            conn_state.path_state.record_selected(&selected);
        }
    }

    fn open_path_on_all_conns(&mut self, open_addr: &transports::FourTuple) {
        for (conn_id, conn_state) in self.connections.iter() {
            let Some(conn) = conn_state.handle.upgrade() else {
                continue;
            };
            self.state
                .open_path_on_conn(*conn_id, conn_state, &conn, open_addr);
        }
    }

    /// Handles regularly checking if any paths need hole punching currently
    ///
    /// Currently we need to have 1 IP path, with a good enough latency.
    fn check_connections(&mut self) {
        let mut is_goodenough = true;
        for conn_state in self.connections.values() {
            let mut is_conn_goodenough = false;
            if let Some(conn) = conn_state.handle.upgrade() {
                let min_ip_rtt = conn_state
                    .paths
                    .iter()
                    .filter_map(|(path_id, addr)| {
                        if addr.is_ip() {
                            conn.path_stats(*path_id).map(|stats| stats.rtt)
                        } else {
                            None
                        }
                    })
                    .min();

                if let Some(min_ip_rtt) = min_ip_rtt {
                    let is_latency_goodenough = min_ip_rtt <= GOOD_ENOUGH_LATENCY;
                    is_conn_goodenough = is_latency_goodenough;
                } else {
                    // No IP transport found
                    is_conn_goodenough = false;
                }
            }
            is_goodenough &= is_conn_goodenough;
        }

        if !is_goodenough {
            debug!("connections are not good enough, triggering holepunching");
            self.trigger_holepunching();
        }
    }
}

impl State {
    /// Handles [`RemoteStateMessage::SendDatagram`].
    fn handle_msg_send_datagram(
        &mut self,
        sender: Box<TransportsSender>,
        transmit: OwnedTransmit,
        send_tasks: &mut SendTasks,
    ) {
        // Sending datagrams might fail, e.g. because we don't have the right transports set
        // up to handle sending this owned transmit to.
        // After all, we try every single path that we know (relay URL, IP address), even
        // though we might not have a relay transport or ip-capable transport set up.
        // So these errors must not be fatal for this actor (or even this operation).

        // habilis-network patch (Initial fan-out): Initials always fan out to every
        // known path, even when a path is already selected. The selected-only
        // fast path starved custom-transport paths permanently: signalling
        // over the relay leaves the relay *selected* for the remote, a later
        // dial then sends its Initial to the relay alone, and — since live
        // connections only ever gain new paths through IP holepunching — the
        // custom transport (e.g. a negotiated WebRTC session) never becomes a
        // path on any connection. Initials are rare and tiny, so the fan-out
        // costs nothing measurable.
        let selected = self.selected_path.as_ref().map(|addr| addr.remote());
        trace!(
            paths = ?self.paths.addrs().collect::<Vec<_>>(),
            ?selected,
            "sending datagram to all known paths",
        );
        if self.paths.is_empty() {
            warn!("Cannot send datagrams: No paths to remote endpoint known");
        }

        let mut others = SmallVec::new();
        for addr in self.paths.addrs() {
            if Some(addr) == selected.as_ref() {
                continue;
            }
            // We never want to send to our local addresses.
            // The local address set is updated in the main loop so we can use `peek` here.
            if let transports::Addr::Ip(sockaddr) = addr
                && self
                    .local_direct_addrs
                    .peek()
                    .iter()
                    .any(|a| a.addr == *sockaddr)
            {
                trace!(%sockaddr, "not sending datagram to our own address");

            // TODO(Frando): We might want to include a local IP here in the future, if we confidently
            // know that it is the correct one.
            // See https://github.com/n0-computer/iroh/issues/4280.
            } else {
                others.push(transports::FourTuple::from_remote(addr.clone()));
            }
        }
        // This message is received *before* a connection is added.  So we do
        // not yet have a connection to holepunch.  Instead we trigger
        // holepunching when AddConnection is received.
        match selected {
            Some(addr) => {
                let selected = smallvec![transports::FourTuple::from_remote(addr.clone())];
                spawn_send(
                    &mut send_tasks.primary,
                    sender.clone(),
                    transmit.clone(),
                    selected,
                );
                spawn_send(&mut send_tasks.fan_out, sender, transmit, others);
            }
            None => spawn_send(&mut send_tasks.primary, sender, transmit, others),
        }
    }

    /// Handles [`RemoteStateMessage::ResolveRemote`].
    fn handle_msg_resolve_remote(
        &mut self,
        addrs: BTreeSet<TransportAddr>,
        tx: oneshot::Sender<Result<(), AddressLookupFailed>>,
    ) {
        let addrs: Vec<_> = to_transports_addr(self.endpoint_id, addrs).collect();
        // habilis-network patch (Initial fan-out, part 3): see `schedule_open_learned_paths`.
        self.schedule_open_learned_paths(addrs.iter());
        self.paths.insert_multiple(addrs.into_iter(), Source::App);
        self.paths.resolve_remote(tx);
        // Start Address Lookup if the selected path does not make it needless.
        self.trigger_address_lookup();
    }

    /// Triggers Address Lookup for the remote endpoint, if needed.
    ///
    /// Does not start Address Lookup if a path other than a relay path is selected, or if
    /// Address Lookup is currently running.
    fn trigger_address_lookup(&mut self) {
        if self.address_lookup_stream.is_some() {
            return;
        }
        // habilis-network patch (Initial fan-out, part 2): a *relay*-selected path
        // must not suppress Address Lookup. Signalling over the relay leaves
        // the relay selected for the remote; skipping the lookup then means
        // an address registered later — a custom-transport address for a
        // negotiated WebRTC session, say — is never discovered, the Initial
        // fan-out has nothing better to fan to, and the connection is pinned
        // to the relay for as long as the pair lives. A non-relay selected
        // path still suppresses the lookup, as before.
        if self
            .selected_path
            .as_ref()
            .is_some_and(|selected| !selected.remote().is_relay())
        {
            return;
        }
        let stream = self.address_lookup.resolve(self.endpoint_id);
        let stream = stream.filter_map(|item| match item {
            // We don't care about errors from individual services, we just continue.
            // Individual errors are buffered into the final error by `AddressLookupServices::resolve`,
            // and if the lookup fails we return them upstream with the final `AddressLookupFailed` error.
            Ok(Err(_err)) => None,
            Ok(Ok(item)) => Some(Ok(item)),
            Err(err) => Some(Err(err)),
        });
        self.address_lookup_stream = Some(Box::pin(stream));
    }

    /// Handles an address lookup result.
    ///
    /// All address lookup results end up being sent here. It takes care of updating the
    /// [`RemotePathState`] with the results.
    fn handle_address_lookup_item(
        &mut self,
        item: Option<Result<AddressLookupItem, AddressLookupFailed>>,
    ) {
        match item {
            None => {
                self.paths.address_lookup_finished(Ok(()));
                self.address_lookup_stream = None;
            }
            Some(Err(err)) => {
                if let AddressLookupFailed::NoServiceConfigured { .. } = err {
                    trace!("Address Lookup not configured");
                } else {
                    debug!("Address Lookup failed: {err:#}");
                }
                self.paths.address_lookup_finished(Err(err));
                self.address_lookup_stream = None;
            }
            Some(Ok(item)) => {
                if item.endpoint_id() != self.endpoint_id {
                    warn!(
                        ?item,
                        "Address Lookup emitted item for wrong remote endpoint"
                    );
                } else {
                    let source = Source::AddressLookup {
                        name: item.provenance().to_string(),
                    };
                    let addrs: Vec<_> =
                        to_transports_addr(self.endpoint_id, item.into_endpoint_addr().addrs)
                            .collect();
                    // habilis-network patch (Initial fan-out, part 3): see
                    // `schedule_open_learned_paths`.
                    self.schedule_open_learned_paths(addrs.iter());
                    self.paths.insert_multiple(addrs.into_iter(), source);
                }
            }
        }
    }

    /// Unconditionally perform holepunching.
    #[instrument(skip_all)]
    fn do_holepunching(&mut self, conn: noq::Connection) {
        self.metrics.holepunch_attempts.inc();
        let local_candidates = self.local_candidates();
        match conn.initiate_nat_traversal_round() {
            Ok(remote_candidates) => {
                let remote_candidates = remote_candidates
                    .iter()
                    .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()))
                    .collect();
                event!(
                    target: "iroh::_events::qnt::init",
                    Level::DEBUG,
                    remote = %self.endpoint_id.fmt_short(),
                    ?local_candidates,
                    ?remote_candidates,
                );
                self.last_holepunch = Some(HolepunchAttempt {
                    when: Instant::now(),
                    local_candidates,
                    remote_candidates,
                });
            }
            Err(err) => {
                debug!("failed to initiate NAT traversal: {err:#}");
                use noq_proto::n0_nat_traversal::Error;
                match err {
                    Error::Closed
                    | Error::TooManyAddresses
                    | Error::WrongConnectionSide
                    | Error::ExtensionNotNegotiated => {
                        // Fatal, no need to retry for now
                    }
                    Error::Multipath(_) | Error::NotEnoughAddresses => {
                        // Retry in a bit
                        let now = Instant::now();
                        let next_hp = now + Duration::from_millis(100);
                        trace!(scheduled_in = ?(next_hp - now), "holepunching retry");
                        self.scheduled_holepunch = Some(next_hp);
                    }
                }
            }
        }
    }

    /// Register a path with our state and configure path-specific settings.
    ///
    /// This inserts the path in the [`ConnectionState`] and [`Self::paths`].
    ///
    /// It configures the path with the correct path status (see [`Self::set_path_status`]).
    /// The idle timeout of the path is set by [`ConnectionState::update_path_idle_timeouts`].
    fn register_and_configure_path(
        &mut self,
        conn_id: ConnId,
        conn_state: &mut ConnectionState,
        path: &noq::Path,
    ) -> Option<transports::FourTuple> {
        let network_path = self
            .mapped_addrs
            .to_transport_tuple(&path.network_path().ok()?)?;
        event!(
            target: "iroh::_events::path::open",
            Level::DEBUG,
            remote = %self.endpoint_id.fmt_short(),
            %conn_id,
            path_id=%path.id(),
            %network_path,
        );
        conn_state.add_open_path(network_path.clone(), path.id(), &self.metrics);
        self.set_path_status(conn_id, path, &network_path);
        self.paths
            .insert_open_path(network_path.remote(), Source::Connection);
        Some(network_path)
    }

    fn set_path_status(
        &mut self,
        conn_id: ConnId,
        path: &noq::Path,
        network_path: &transports::FourTuple,
    ) {
        let status = self.path_status_for_addr(network_path);
        match path.set_status(status) {
            Err(error) => warn!(?error, ?network_path, ?status, "set_status failed"),
            Ok(prev_status) if prev_status != status => {
                event!(
                    target: "iroh::_events::path::set_status",
                    Level::DEBUG,
                    remote = %self.endpoint_id.fmt_short(),
                    %conn_id,
                    path_id=%path.id(),
                    %network_path,
                    ?status,
                    ?prev_status,
                );
            }
            Ok(_) => {}
        }
    }

    fn open_path_on_conn(
        &mut self,
        conn_id: ConnId,
        conn_state: &ConnectionState,
        conn: &noq::Connection,
        open_4tuple: &transports::FourTuple,
    ) {
        // Only the client opens paths; the server receives them via
        // QUIC frames and reacts to PathOpened events.
        if conn.side().is_server() {
            return;
        }
        // Already open on this connection; nothing to do.
        if conn_state.paths.values().any(|a| a == open_4tuple) {
            return;
        }

        let mapped_4tuple = self.mapped_addrs.to_mapped_tuple(open_4tuple);
        let path_status = self.path_status_for_addr(open_4tuple);

        let fut = conn.open_path_ensure(mapped_4tuple, path_status);
        match fut.path_id() {
            Some(path_id) => {
                debug!(%conn_id, %path_id, ?path_status, "opening new path");
            }
            None => {
                let ret = now_or_never(fut);
                match ret {
                    Some(Err(PathError::RemoteCidsExhausted))
                    | Some(Err(PathError::MaxPathIdReached)) => {
                        self.scheduled_open_path =
                            Some(Instant::now() + Duration::from_millis(333));
                        queue_open_retry(&mut self.pending_open_paths, open_4tuple);
                        trace!(?open_4tuple, ?ret, "scheduling open_path");
                    }
                    _ => warn!(?ret, "Opening path failed"),
                }
            }
        }
    }

    /// habilis-network patch (Initial fan-out, part 3): queue newly learned
    /// custom-transport and relay addresses for opening on every live connection.
    ///
    /// Paths are only ever opened on a live connection for the *selected*
    /// address (`apply_selected_path`), and the selector can only select
    /// among paths a connection already has — so an address learned *after*
    /// the connection exists (a custom-transport address for a WebRTC
    /// session negotiated over the relay, say) never becomes a path, the
    /// selector never sees it, and the connection is pinned to the relay for
    /// as long as the pair lives. Queuing the address through
    /// `pending_open_paths` lets the client open it as a backup path; once
    /// validated, the configured `PathSelector` can promote it.
    ///
    /// Custom and relay addresses only: IP addresses have the whole holepunching
    /// machinery. A relay address is added to a new connection on `AddConnection`, but
    /// one that is learned later (`Endpoint::add_endpoint_addr`, say) is never a path of
    /// a connection that already exists, so a pair that was dialed before its relay was
    /// known has no relay fallback for as long as it lives. The drain opens it on each
    /// client connection; `open_path_on_conn` skips a connection that has the exact
    /// address already, and a relay that moved gets a path of its own.
    ///
    /// Custom addresses are skipped when an IP path is already selected — holepunching
    /// handles the pair from there. A selected custom path does not skip: another custom
    /// transport can rank above it, and only an open path lets the selector see it. The
    /// relay is not skipped when an IP path is selected: it is the fallback for the day
    /// that the IP path is lost. The cost is one `Backup` relay path on each client
    /// connection of a pair that learned its relay late, with its keep-alive.
    ///
    /// This makes a learned relay a path. It does not make the relay learned.
    fn schedule_open_learned_paths<'a>(
        &mut self,
        addrs: impl Iterator<Item = &'a transports::Addr>,
    ) {
        // An IP path that is selected skips the custom addresses (holepunching owns the pair),
        // and not the relay: the relay is the fallback for the day that the IP path is lost.
        let ip_selected = self
            .selected_path
            .as_ref()
            .is_some_and(|selected| selected.is_ip());
        let mut queued = false;
        for addr in addrs {
            if !matches!(
                addr,
                transports::Addr::Custom(_) | transports::Addr::Relay(..)
            ) {
                continue;
            }
            if ip_selected && matches!(addr, transports::Addr::Custom(_)) {
                continue;
            }
            let four_tuple = transports::FourTuple::from_remote(addr.clone());
            if self.pending_open_paths.contains(&four_tuple) {
                continue;
            }
            debug!(?addr, "scheduling open_path for a learned address");
            self.pending_open_paths.push_back(four_tuple);
            queued = true;
        }
        if queued && self.scheduled_open_path.is_none() {
            self.scheduled_open_path = Some(Instant::now());
        }
    }

    /// Returns the [`PathStatus`] for `addr`.
    ///
    /// Returns [`PathStatus::Available`] if `addr` is the currently-selected path,
    /// or [`PathStatus::Backup`] otherwise.
    fn path_status_for_addr(&self, addr: &transports::FourTuple) -> PathStatus {
        if Some(addr) == self.selected_path.as_ref() {
            PathStatus::Available
        } else {
            PathStatus::Backup
        }
    }

    /// Returns the current set of local direct addresses.
    fn local_candidates(&mut self) -> BTreeSet<SocketAddr> {
        self.local_direct_addrs
            .get()
            .iter()
            .map(|d| d.addr)
            .collect()
    }
}

/// Updates QNT's candidate addresses to be the current set of direct addresses.
///
/// `direct_addrs` must be a set of addresses extracted from the endpoint's current
/// [`DirectAddr`]s.
fn update_qnt_candidates(conn: &noq::Connection, direct_addrs: &BTreeSet<SocketAddr>) {
    let noq_candidates = match conn.get_local_nat_traversal_addresses() {
        Ok(addrs) => BTreeSet::from_iter(addrs),
        Err(err) => {
            warn!("failed to get local nat candidates: {err:#}");
            return;
        }
    };
    for addr in direct_addrs.difference(&noq_candidates) {
        if let Err(err) = conn.add_nat_traversal_address(*addr) {
            warn!("failed adding local addr: {err:#}",);
        }
    }
    for addr in noq_candidates.difference(direct_addrs) {
        if let Err(err) = conn.remove_nat_traversal_address(*addr) {
            warn!("failed removing local addr: {err:#}");
        }
    }
    trace!(?direct_addrs, "updated local QNT addresses");
}

fn send_datagram<'a>(
    sender: &'a mut TransportsSender,
    addr: transports::FourTuple,
    owned_transmit: OwnedTransmit,
) -> impl Future<Output = n0_error::Result<()>> + 'a {
    std::future::poll_fn(move |cx| {
        let transmit = transports::Transmit {
            ecn: owned_transmit.ecn,
            contents: owned_transmit.contents.as_ref(),
            segment_size: owned_transmit.segment_size,
        };

        Pin::new(&mut *sender)
            .poll_send(cx, &addr, &transmit)
            .map(|res| res.with_context(|_| format!("failed to send datagram to {:?}", addr)))
    })
}

async fn send_datagram_to_targets(
    sender: Box<TransportsSender>,
    transmit: OwnedTransmit,
    targets: SmallVec<[transports::FourTuple; 8]>,
) {
    let mut sends = targets
        .into_iter()
        .map(|target| {
            let mut sender = sender.clone();
            let transmit = transmit.clone();
            async move {
                if let Err(err) = send_datagram(&mut sender, target.clone(), transmit).await {
                    debug!(?target, "failed to send datagram: {err:#}");
                }
            }
        })
        .collect::<FuturesUnordered<_>>();
    while sends.next().await.is_some() {}
}

/// Messages to send to the [`RemoteStateActor`].
#[derive(derive_more::Debug)]
pub(crate) enum RemoteStateMessage {
    /// Sends a datagram to all known paths.
    ///
    /// Used to send QUIC Initial packets. A send to the selected path does not wait for the
    /// sends to the other paths.
    ///
    /// This is not acceptable to use on the normal send path, as it is an async send
    /// operation with a bunch more copying.  So it should only be used for sending QUIC
    /// Initial packets.
    #[debug("SendDatagram(..)")]
    SendDatagram(Box<TransportsSender>, OwnedTransmit),
    /// Adds an active connection to this remote endpoint.
    ///
    /// The actor will downgrade the connection to a [`noq::WeakConnectionHandle`] as soon
    /// as it processes the message. It will keep hold of the weak handle until it closes,
    /// but only update to a strong [`noq::Connection`] for brief moments.
    ///
    /// The actor will actively manage paths on the connection and start holepunching as needed.
    #[debug("AddConnection({})", _0.stable_id())]
    AddConnection(
        noq::Connection,
        Duration,
        oneshot::Sender<PathStateReceiver>,
    ),
    /// Asks if there is any possible path that could be used.
    ///
    /// This adds the provided transport addresses to the list of potential paths for this
    /// remote and starts Address Lookup if needed.
    ///
    /// Sends back `Ok` immediately if the provided address list is non-empy or we have are
    /// other known paths.  Otherwise sends back `Ok` once Address Lookup produces a result,
    /// or the Address Lookup error if Address Lookup fails or produces no results,
    #[debug("ResolveRemote(..)")]
    ResolveRemote(
        BTreeSet<TransportAddr>,
        oneshot::Sender<Result<(), AddressLookupFailed>>,
    ),
    /// Forgets these transport addresses of the remote, and closes the paths of the live
    /// connections that run to them, unless one is the last path of its connection.
    #[debug("RemoveAddrs(..)")]
    RemoveAddrs(BTreeSet<TransportAddr>, oneshot::Sender<()>),
    /// Returns information about the remote.
    ///
    /// This currently only includes a list of all known transport addresses for the remote.
    RemoteInfo(oneshot::Sender<RemoteInfo>),
    /// The network status has changed in some way
    NetworkChange { is_major: bool },
}

/// Information about a holepunch attempt.
///
/// Addresses are always stored in canonical form.
#[derive(Debug)]
struct HolepunchAttempt {
    when: Instant,
    /// The set of local addresses which could take part in holepunching.
    ///
    /// This does not mean every address here participated in the holepunching.  E.g. we
    /// could have tried only a sub-set of the addresses because a previous attempt already
    /// covered part of the range.
    ///
    /// We do not store this as a [`DirectAddr`] because this is checked for equality and we
    /// do not want to compare the sources of these addresses.
    local_candidates: BTreeSet<SocketAddr>,
    /// The set of remote addresses which could take part in holepunching.
    ///
    /// Like [`Self::local_candidates`] we may not have used them.
    remote_candidates: BTreeSet<SocketAddr>,
}

/// Newtype to track Connections.
///
/// The wrapped value is the [`noq::Connection::stable_id`] value, and is thus only valid
/// for active connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display)]
#[display("{_0}")]
struct ConnId(usize);

/// A connection managed by the [`RemoteStateActor`].
///
/// - A handle to the connection.
/// - The paths we know about.
/// - Some stuff to make observers happy.
#[derive(Debug)]
struct ConnectionState {
    /// Weak handle to the connection.
    handle: WeakConnectionHandle,
    /// Writer-side handle for the connection's path observation state.
    ///
    /// The matching [`PathStateReceiver`] is held by the [`Connection`].
    ///
    /// [`Connection`]: crate::endpoint::Connection
    path_state: PathStateSender,
    /// The open paths that exist on this connection.
    ///
    /// This might be lagging from the connection state inside noq itself as this can only
    /// be updated once we received the event from noq.
    ///
    /// IP paths *should* have the local IP address filled in by the time we receive the
    /// event. The noq established event is only emitted once at least one datagram is
    /// received from the peer on the path.
    paths: FxHashMap<PathId, transports::FourTuple>,
    /// The paths in [`Self::paths`] that this endpoint has closed.
    ///
    /// noq reports a closed path as abandoned a short time after the close, and until then the
    /// path stays in [`Self::paths`]. It is not open, so it does not count as a path to keep.
    closing: FxHashSet<PathId>,
    /// The idle timeout of the paths of the connection, from its transport config.
    path_idle_timeout: Duration,
    /// Whether this connection has ever had a direct path.
    ///
    /// Used for recording metrics.
    has_been_direct: bool,
}

impl ConnectionState {
    /// Tracks an open path for the connection.
    fn add_open_path(
        &mut self,
        network_path: transports::FourTuple,
        path_id: PathId,
        metrics: &Arc<SocketMetrics>,
    ) {
        match network_path {
            transports::FourTuple::Ip { .. } => metrics.paths_direct.inc(),
            transports::FourTuple::Relay { .. } => metrics.paths_relay.inc(),
            transports::FourTuple::Custom { .. } => metrics.paths_custom.inc(),
        };
        if !self.has_been_direct && network_path.is_ip() {
            self.has_been_direct = true;
            metrics.num_conns_direct.inc();
        }

        self.paths.insert(path_id, network_path.clone());
        if let Some(conn) = self.handle.upgrade()
            && let Some(path) = conn.path(path_id)
        {
            let handle = path.weak_handle();
            self.path_state.record_opened(handle, network_path);
        }
    }

    /// Sets the idle timeout of the open paths of the connection.
    ///
    /// A path that idles is closed by noq. That is useful only when another path can carry
    /// the connection. With one open path, noq refuses to close it and logs a warning, and the
    /// connection idle timeout ends the connection anyway. So the paths have no idle timeout
    /// while only one is open, and get it back when a second one opens.
    fn update_path_idle_timeouts(&mut self, conn: &noq::Connection) {
        let open: Vec<_> = self
            .paths
            .iter()
            .filter(|(id, _)| !self.closing.contains(*id))
            .map(|(id, addr)| (*id, addr.is_relay()))
            .collect();
        for path_id in &self.closing {
            if let Some(path) = conn.path(*path_id) {
                path.set_max_idle_timeout(None).ok();
            }
        }
        for (path_id, is_relay) in &open {
            let Some(path) = conn.path(*path_id) else {
                continue;
            };
            let timeout = if open.len() <= 1 {
                None
            } else if *is_relay {
                Some(RELAY_PATH_MAX_IDLE_TIMEOUT)
            } else {
                Some(self.path_idle_timeout)
            };
            let result = path.set_max_idle_timeout(timeout);
            debug!(
                conn_id = %ConnId(conn.stable_id()),
                %path_id,
                ?timeout,
                ?result,
                "set path idle timeout"
            );
        }
    }

    /// Removes a path from this connection.
    fn remove_path(
        &mut self,
        path_id: &PathId,
        conn: &noq::Connection,
    ) -> Option<transports::FourTuple> {
        self.closing.remove(path_id);
        let addr = self.paths.remove(path_id)?;
        // noq keeps the path until it is drained, and it arms the idle timer again for each
        // packet on the path or for a timeout that we set before we saw the event. The timer
        // then fires on a path that is closed already.
        if let Some(path) = conn.path(*path_id) {
            path.set_max_idle_timeout(None).ok();
        }
        self.path_state.record_abandoned(*path_id, conn);
        Some(addr)
    }
}

/// State of the endpoint relevant for path selection.
///
/// Constructed by the endpoint and passed to [`PathSelector::select`].  Borrows from
/// the endpoint's internal data.
#[derive(Debug)]
#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
pub struct PathSelectionContext<'a> {
    current: Option<&'a transports::FourTuple>,
    source: PathsSource<'a>,
}

/// Either a reference to live connection state, or a synthesized list of paths
/// (for unit-testing selectors).
#[derive(Debug)]
enum PathsSource<'a> {
    Live(&'a FxHashMap<ConnId, ConnectionState>),
    #[cfg(any(test, feature = "selector-test-utils"))]
    Test(Vec<PathSelectionData<'a>>),
}

#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
impl<'a> PathSelectionContext<'a> {
    fn new(
        current: Option<&'a transports::FourTuple>,
        connections: &'a FxHashMap<ConnId, ConnectionState>,
    ) -> Self {
        Self {
            current,
            source: PathsSource::Live(connections),
        }
    }

    /// Constructs a context with synthetic path data for testing.
    #[cfg(any(test, feature = "selector-test-utils"))]
    pub fn for_test(
        current: Option<&'a transports::FourTuple>,
        paths: Vec<PathSelectionData<'a>>,
    ) -> Self {
        Self {
            current,
            source: PathsSource::Test(paths),
        }
    }

    /// The path currently considered the preferred path to the remote endpoint, if any.
    pub fn current(&self) -> Option<&transports::FourTuple> {
        self.current
    }

    /// Iterator over candidate paths.
    ///
    /// The same address may appear more than once when it is a path on multiple
    /// connections to the remote.  Selectors that care should aggregate as appropriate.
    /// A path that this endpoint has closed is not a candidate, see `ConnectionState::closing`.
    pub fn paths(&self) -> Box<dyn Iterator<Item = PathSelectionData<'a>> + '_> {
        match &self.source {
            PathsSource::Live(connections) => Box::new(
                connections
                    .values()
                    .filter_map(|state| state.handle.upgrade().map(|conn| (state, conn)))
                    .flat_map(|(state, conn)| {
                        state
                            .paths
                            .iter()
                            .filter(|(path_id, _)| !state.closing.contains(*path_id))
                            .map(move |(path_id, addr)| {
                                PathSelectionData::live(addr, *path_id, conn.clone())
                            })
                    }),
            ),
            #[cfg(any(test, feature = "selector-test-utils"))]
            PathsSource::Test(paths) => Box::new(paths.iter().cloned()),
        }
    }
}

/// Data the selector sees about one candidate path.
//
// In production this borrows from a live connection and looks up stats from noq on
// demand.  In `#[cfg(test)]` builds it can also wrap synthesized stats so selectors
// can be unit-tested without standing up real connections.
#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
#[derive(derive_more::Debug, Clone)]
pub struct PathSelectionData<'a> {
    network_path: &'a transports::FourTuple,
    #[debug(skip)]
    source: StatsSource,
}

#[derive(Clone)]
enum StatsSource {
    Live {
        path_id: PathId,
        conn: noq::Connection,
    },
    /// Boxed so `PathStats` (100+ bytes, 14 fields) doesn't inflate the enum's
    /// size in production where only the `Live` variant is ever constructed.
    #[cfg(any(test, feature = "selector-test-utils"))]
    Test(Option<Box<PathStats>>),
}

#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
impl<'a> PathSelectionData<'a> {
    fn live(
        network_path: &'a transports::FourTuple,
        path_id: PathId,
        conn: noq::Connection,
    ) -> Self {
        Self {
            network_path,
            source: StatsSource::Live { path_id, conn },
        }
    }

    /// Constructs a [`PathSelectionData`] with synthetic stats for testing.
    ///
    /// `PathStats` is `#[non_exhaustive]` so callers build it via
    /// `let mut s = PathStats::default(); s.rtt = ...;`.
    #[cfg(any(test, feature = "selector-test-utils"))]
    pub fn for_test(network_path: &'a transports::FourTuple, stats: Option<PathStats>) -> Self {
        Self {
            network_path,
            source: StatsSource::Test(stats.map(Box::new)),
        }
    }

    /// The network path of the candidate path.
    pub fn network_path(&self) -> &transports::FourTuple {
        self.network_path
    }

    /// Returns path statistics if available.
    pub fn stats(&self) -> Option<PathStats> {
        match &self.source {
            StatsSource::Live { path_id, conn } => conn.path_stats(*path_id),
            #[cfg(any(test, feature = "selector-test-utils"))]
            StatsSource::Test(stats) => stats.as_deref().copied(),
        }
    }
}

/// Trait to configure path selection.
///
/// Most users do not need to provide their own selector.
#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
pub trait PathSelector: Send + Sync + std::fmt::Debug + 'static {
    /// Pick the selected path to carry application data among the currently
    /// open network paths to the remote endpoint.
    ///
    /// Build the result by starting from [`PathSelection::none`] and calling
    /// [`PathSelection::set`] for the path the selector wants active.
    ///
    /// Returning an empty [`PathSelection`] keeps the current selection unchanged.
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection;
}

/// The set of paths a [`PathSelector`] has chosen.
///
/// Today this holds at most one path.  Build via [`PathSelection::none`] +
/// [`PathSelection::set`].
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
pub struct PathSelection {
    selection: Option<transports::FourTuple>,
}

#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
impl PathSelection {
    /// An empty selection.
    pub fn none() -> Self {
        Self { selection: None }
    }

    /// Sets the path as the selected path.
    ///
    /// This discards any previously selected path and sets this one as a single selected
    /// path.
    pub fn set(&mut self, path: &PathSelectionData<'_>) {
        if self.selection.is_some() {
            tracing::warn!(
                path = %path.network_path(),
                "PathSelection already contains a path; ignoring additional path"
            );
            return;
        }
        self.selection = Some(path.network_path.clone());
    }

    /// The selected path: the one data should be sent on. This is not public so
    /// we can later allow for selecting multiple paths without changing the
    /// public API of `PathSelection`.
    ///
    /// Returns `None` when nothing has been selected.
    pub(crate) fn selected(&self) -> Option<&transports::FourTuple> {
        self.selection.as_ref()
    }

    /// The selected path, for a test of a [`PathSelector`] outside this crate.
    #[cfg(feature = "selector-test-utils")]
    pub fn selected_for_test(&self) -> Option<&transports::FourTuple> {
        self.selected()
    }
}

/// Future that resolves to the `conn_id` once a connection is closed.
///
/// This uses [`noq::Connection::on_closed`], which does not keep the connection alive
/// while awaiting the future.
struct OnClosed {
    conn_id: ConnId,
    inner: noq::OnClosed,
}

impl OnClosed {
    fn new(conn: &noq::Connection) -> Self {
        Self {
            conn_id: ConnId(conn.stable_id()),
            inner: conn.on_closed(),
        }
    }
}

impl Future for OnClosed {
    type Output = (ConnId, Closed);

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        let closed = std::task::ready!(Pin::new(&mut self.inner).poll(cx));
        Poll::Ready((self.conn_id, closed))
    }
}

/// Converts an iterator of [`TransportAddr'] into an iterator of [`transports::Addr`].
fn to_transports_addr(
    endpoint_id: EndpointId,
    addrs: impl IntoIterator<Item = TransportAddr>,
) -> impl Iterator<Item = transports::Addr> {
    addrs.into_iter().filter_map(move |addr| match addr {
        TransportAddr::Relay(relay_url) => Some(transports::Addr::from((relay_url, endpoint_id))),
        TransportAddr::Ip(sockaddr) => Some(transports::Addr::from(sockaddr)),
        TransportAddr::Custom(custom_addr) => Some(transports::Addr::from(custom_addr)),
        _ => {
            warn!(?addr, "Unsupported TransportAddr");
            None
        }
    })
}

/// Queues `open_addr` to be opened again on the next scheduled attempt, unless it is queued.
///
/// The attempt opens each queued address on every connection of the remote, and each
/// connection that still has no free path id queues the address again. A queued copy
/// is enough: without this check the queue grows by the number of connections at every
/// attempt, and a remote with a few such connections takes gigabytes in seconds.
fn queue_open_retry(
    queue: &mut VecDeque<transports::FourTuple>,
    open_addr: &transports::FourTuple,
) {
    if !queue.contains(open_addr) {
        queue.push_back(open_addr.clone());
    }
}

/// Whether the selected path moved off an IP path to another kind.
///
/// `schedule_open_learned_paths` skips a pair whose selected path is IP, so a custom
/// address learned meanwhile is queued by nobody. When the IP path goes away, the
/// pair is pinned to its relay path unless the learned addresses are queued again.
///
/// Cost: once a pair has left IP, its custom path stays open on every connection of the
/// pair, also after IP returns. Each custom address keeps one more path id and its
/// keep-alive for as long as the connections live.
fn left_ip(prev: Option<&transports::FourTuple>, now: &transports::FourTuple) -> bool {
    prev.is_some_and(|prev| prev.is_ip()) && !now.is_ip()
}

/// Returns the next item if `maybe_stream` is `Some`, or `None` otherwise.
async fn maybe_next<S: Stream + Unpin>(maybe_stream: Option<&mut S>) -> Option<Option<S::Item>> {
    match maybe_stream {
        None => None,
        Some(s) => Some(s.next().await),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    /// Replays the timer that retries the queue: it takes every queued address and
    /// opens it on every connection of the remote. A connection that still has no free
    /// path id queues the address again.
    fn drain_pass(queue: &mut VecDeque<transports::FourTuple>, conns: usize) {
        let mut taken = std::mem::take(queue);
        while let Some(addr) = taken.pop_front() {
            for _ in 0..conns {
                queue_open_retry(queue, &addr);
            }
        }
    }

    // A path that this endpoint closed stays in `paths` until noq reports it abandoned. It is
    // not open, so the selector must not see it: a selector that picks it selects a path that
    // is gone, and `open_path_on_conn` takes the path for open and opens nothing.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_path_that_is_closing_is_not_offered_to_the_selector() -> n0_error::Result {
        use crate::endpoint::presets;

        const ALPN: &[u8] = b"/iroh/test/closing-path";
        let server = crate::Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await?;
        let client = crate::Endpoint::bind(presets::Minimal).await?;
        let accepting = tokio::spawn({
            let server = server.clone();
            async move {
                server
                    .accept()
                    .await
                    .expect("an incoming connection")
                    .await
                    .expect("the handshake")
            }
        });
        let conn = client.connect(server.addr(), ALPN).await?;
        let noq_conn = conn.noq_connection().clone();
        let (path_state, _path_state_receiver) = PathStateSender::new();
        let open = transports::FourTuple::from_remote(transports::Addr::from(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            4000,
        ))));
        let closing = transports::FourTuple::from_remote(transports::Addr::from(SocketAddr::from(
            (Ipv4Addr::LOCALHOST, 4001),
        )));
        let mut state = ConnectionState {
            handle: noq_conn.weak_handle(),
            path_state,
            paths: Default::default(),
            closing: Default::default(),
            path_idle_timeout: Duration::from_secs(15),
            has_been_direct: false,
        };
        state.paths.insert(PathId::ZERO, open.clone());
        state.paths.insert(PathId::MAX, closing);
        state.closing.insert(PathId::MAX);
        let mut connections = FxHashMap::default();
        connections.insert(ConnId(noq_conn.stable_id()), state);

        let offered: Vec<_> = PathSelectionContext::new(None, &connections)
            .paths()
            .map(|path| path.network_path().clone())
            .collect();

        assert_eq!(offered, vec![open]);
        drop(connections);
        conn.close(0u32.into(), b"done");
        let _ = accepting.await;
        client.close().await;
        server.close().await;
        Ok(())
    }

    // A pair on an IP path queues no learned custom address. The addresses must be queued
    // when the pair leaves that path, or its connection stays on the relay for good.
    #[test]
    fn leaving_an_ip_path_is_told_from_moving_between_other_paths() {
        let ip = transports::FourTuple::from_remote(transports::Addr::from(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            4000,
        ))));
        let relay = transports::FourTuple::from_remote(transports::Addr::Relay(
            "http://127.0.0.1:1".parse().expect("a relay url"),
            iroh_base::SecretKey::from_bytes(&[7; 32]).public(),
        ));
        assert!(left_ip(Some(&ip), &relay), "IP to relay");
        assert!(!left_ip(None, &relay), "nothing before");
        assert!(!left_ip(Some(&relay), &ip), "relay to IP");
        assert!(!left_ip(Some(&relay), &relay), "no move");
    }

    // A connection with no free path id queues the address for a later attempt. The
    // timer opens the queued addresses on all connections of the remote, and each one
    // that is still exhausted queues the address again. Without a check for a copy, the
    // queue grows by the number of connections at every pass, without bound.
    #[test]
    fn exhausted_connections_do_not_grow_the_retry_queue() {
        let addr = transports::FourTuple::from_remote(transports::Addr::from(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            4000,
        ))));
        let mut queue = VecDeque::new();
        queue_open_retry(&mut queue, &addr);

        for _ in 0..5 {
            drain_pass(&mut queue, 3);
        }

        assert_eq!(queue.len(), 1, "one address queued, once");
    }

    #[cfg(not(wasm_browser))]
    #[tokio::test]
    async fn blocked_relay_does_not_delay_direct_initial() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut sender, _relay_receiver) = TransportsSender::with_bounded_relay(
            1,
            [transports::IpConfig::V4 {
                ip_net: "127.0.0.1/8".parse().unwrap(),
                port: 0,
                is_required: true,
                is_default: true,
            }]
            .into_iter(),
        );
        let relay = transports::FourTuple::Relay {
            url: "https://relay.example.invalid".parse().unwrap(),
            endpoint_id: iroh_base::SecretKey::from_bytes(&[1; 32]).public(),
        };
        let transmit = OwnedTransmit {
            ecn: None,
            contents: bytes::Bytes::from_static(b"initial"),
            segment_size: None,
        };
        send_datagram(&mut sender, relay.clone(), transmit.clone())
            .await
            .unwrap();
        let sends = send_datagram_to_targets(
            Box::new(sender),
            transmit,
            smallvec![
                relay,
                transports::FourTuple::from_remote(transports::Addr::Ip(
                    receiver.local_addr().unwrap(),
                )),
            ],
        );
        let mut buf = [0; 64];
        // The Relay queue stays full while the later Direct target receives its Initial.
        tokio::select! {
            _ = sends => panic!("blocked Relay send unexpectedly completed"),
            received = time::timeout(Duration::from_secs(1), receiver.recv(&mut buf)) => {
                let len = received.expect("Direct send blocked behind Relay").unwrap();
                assert_eq!(&buf[..len], b"initial");
            }
        }
    }

    #[cfg(not(wasm_browser))]
    // A relay whose queue is full keeps each send to it pending. Such a send cannot come from a
    // custom transport: iroh drops a transmit that a custom sender does not take.
    #[tokio::test]
    async fn a_full_relay_queue_does_not_delay_the_selected_path() {
        use std::pin::Pin;

        use iroh_base::{RelayUrl, SecretKey};

        use crate::socket::{
            biased_rtt_path_selector::BiasedRttPathSelector,
            transports::{IpConfig, Transmit},
        };

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let selected = transports::Addr::Ip(receiver.local_addr().expect("local addr"));
        let endpoint_id = SecretKey::from_bytes(&[1u8; 32]).public();
        let relay_url: RelayUrl = "https://relay.example.invalid".parse().expect("url");
        let relay = transports::Addr::Relay(relay_url.clone(), endpoint_id);

        let ip = IpConfig::V4 {
            ip_net: ipnet::Ipv4Net::new([127, 0, 0, 1].into(), 8).expect("prefix"),
            port: 0,
            is_required: true,
            is_default: true,
        };
        let (mut sender, _relay_queue) =
            TransportsSender::with_bounded_relay(1, std::iter::once(ip));
        let queued = Transmit {
            ecn: None,
            contents: b"queued",
            segment_size: None,
        };
        let relay_path = transports::FourTuple::Relay {
            url: relay_url,
            endpoint_id,
        };
        n0_future::future::poll_fn(|cx| Pin::new(&mut sender).poll_send(cx, &relay_path, &queued))
            .await
            .expect("fill the relay queue");

        // A new socket reports that it is not writable until the reactor saw it, and 2 sends
        // that wait at the same time share 1 waker. The socket of an endpoint is past that.
        let selected_path = transports::FourTuple::from_remote(selected.clone());
        n0_future::future::poll_fn(|cx| {
            Pin::new(&mut sender).poll_send(cx, &selected_path, &queued)
        })
        .await
        .expect("first send");
        receiver.recv(&mut [0u8; 16]).await.expect("first receive");

        let local_direct_addrs = n0_watcher::Watchable::new(BTreeSet::new());
        let mut actor = RemoteStateActor::new(
            endpoint_id,
            local_direct_addrs.watch(),
            Default::default(),
            Default::default(),
            Default::default(),
            Arc::new(BiasedRttPathSelector::default()),
        );
        actor.state.paths.insert_open_path(relay, Source::App);
        actor
            .state
            .paths
            .insert_open_path(selected.clone(), Source::App);
        actor.state.selected_path = Some(selected_path);

        // More datagrams than there are send slots, all within the time for which a send to
        // the full queue holds its slot.
        let count = MAX_DATAGRAM_SEND_TASKS + 8;
        let mut send_tasks = SendTasks::new();
        // In pairs, as the 2 datagrams of a post-quantum ClientHello arrive.
        for _ in 0..count / 2 {
            for _ in 0..2 {
                let transmit = OwnedTransmit {
                    ecn: None,
                    contents: bytes::Bytes::from_static(b"initial"),
                    segment_size: None,
                };
                actor.state.handle_msg_send_datagram(
                    Box::new(sender.clone()),
                    transmit,
                    &mut send_tasks,
                );
            }
            // Lets the sends that can finish do so.
            time::timeout(Duration::from_millis(20), async {
                while send_tasks.primary.next().await.is_some() {}
            })
            .await
            .ok();
        }

        let mut received = 0;
        let mut buf = [0u8; 16];
        while time::timeout(Duration::from_millis(500), receiver.recv(&mut buf))
            .await
            .is_ok()
        {
            received += 1;
        }
        assert_eq!(
            received, count,
            "the full relay queue delayed the selected path"
        );
    }
}
