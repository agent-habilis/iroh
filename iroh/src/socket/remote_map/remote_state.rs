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
use super::{MappedAddrs, RemoteRelays, Source};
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

/// The time from the end of an Address Lookup to the next one while a relay is selected.
const LOOKUP_PAUSE: Duration = Duration::from_secs(1);

// QUIC retransmits dropped Initials; a blocked transport must not retain them indefinitely.
const DATAGRAM_SEND_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_DATAGRAM_SEND_TASKS: usize = 16;
// Slots that only the copy of an Initial can use: sends to a dead relay link hold the others.
const RESERVED_COPY_TASKS: usize = 4;
// The datagrams of 1 flight leave together. A retransmission leaves a probe timeout later.
const INITIAL_SENT_AGAIN_AFTER: Duration = Duration::from_millis(200);
const MAX_REMEMBERED_INITIALS: usize = 16;
/// How long an evicted relay waits before its open is tried again.
const EVICTED_RELAY_RETRY: Duration = Duration::from_secs(2);
/// The delay of the second holepunch round after an eviction: the freed path id returns with
/// the Abandoned event.
const EVICTION_ROUND_DELAY: Duration = Duration::from_millis(333);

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

/// An Initial that left for a remote.
struct SentInitial {
    /// The destination connection id of the Initial.
    id: Vec<u8>,
    /// When its last flight left.
    left: Instant,
    /// The window of addresses of its last resend.
    window: Option<usize>,
}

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
    /// The scheduled holepunch round follows an eviction, and runs even if no address is new.
    rerun_holepunch: bool,
    /// Paths which we still need to open, each with the time before which it is not tried again.
    ///
    /// They failed to open because we did not have enough CIDs issued by the remote, or an
    /// eviction freed their id. The times differ by the cause, so each entry has its own.
    pending_open_paths: VecDeque<(transports::FourTuple, Instant)>,
    /// The idle timeout of each path that is not established yet, taken off it at its open.
    unarmed_paths: std::collections::HashMap<(ConnId, PathId), Duration>,
    /// The paths that were opened and are not established yet. The entry goes at the Established
    /// event, at the Abandoned event, and when this side closes the path.
    pending_opens: std::collections::HashMap<(ConnId, PathId), transports::FourTuple>,

    // Internal state - address lookup
    //
    /// Stream of Address Lookup results, or always pending if Address Lookup is not running.
    address_lookup_stream: Option<BoxStream<Result<AddressLookupItem, AddressLookupFailed>>>,

    /// The path selector used to pick the preferred path among the candidates.
    path_selector: Arc<dyn PathSelector>,
    /// The relays that an address of the remote can name.
    remote_relays: RemoteRelays,

    /// The addresses that were removed while the current Address Lookup stream runs. A result
    /// of that stream can be older than the removal.
    removed_in_lookup: std::collections::HashSet<transports::Addr>,
    /// When the last Address Lookup ended.
    lookup_ended: Option<Instant>,
    /// When to run the Address Lookup that a pause deferred.
    lookup_due: Option<Instant>,
    initials: VecDeque<SentInitial>,
    /// The window that the first resend of the next Initial takes.
    next_window: usize,

    /// The removed addresses to which a connection still has a path, because it had no other
    /// established one. No path selection takes them.
    removed_kept: std::collections::HashSet<transports::Addr>,

    /// The custom paths that broke, for each connection and address.
    reopens: std::collections::HashMap<(ConnId, transports::Addr), Reopen>,
}

/// The reopen of a custom path that broke.
#[derive(Debug, Clone, Copy)]
struct Reopen {
    /// When the last one was due.
    at: Instant,
    /// How many came in a row.
    count: u32,
    /// The one that is due at `at` did not run yet.
    pending: bool,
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
        remote_relays: RemoteRelays,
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
                rerun_holepunch: false,
                pending_open_paths: VecDeque::new(),
                unarmed_paths: Default::default(),
                pending_opens: Default::default(),
                removed_in_lookup: Default::default(),
                lookup_ended: None,
                lookup_due: None,
                initials: Default::default(),
                next_window: 0,
                removed_kept: Default::default(),
                reopens: Default::default(),
                address_lookup_stream: None,
                path_selector,
                remote_relays,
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
        let mut send_tasks = new_send_tasks();
        for msg in initial_msgs {
            self.handle_message(msg, &mut send_tasks);
        }
        let idle_timeout = time::sleep(ACTOR_MAX_IDLE_TIMEOUT);
        n0_future::pin!(idle_timeout);

        let check_connections = time::interval(UPGRADE_INTERVAL);
        n0_future::pin!(check_connections);

        loop {
            let scheduled_path_open = match self.state.next_open_due() {
                Some(when) => MaybeFuture::Some(time::sleep_until(when)),
                None => MaybeFuture::None,
            };
            n0_future::pin!(scheduled_path_open);
            let scheduled_hp = match self.state.scheduled_holepunch {
                Some(when) => MaybeFuture::Some(time::sleep_until(when)),
                None => MaybeFuture::None,
            };
            n0_future::pin!(scheduled_hp);
            let reopens = self.state.reopens.values().filter(|r| r.pending);
            let scheduled_reopen = match reopens.map(|r| r.at).min() {
                Some(when) => MaybeFuture::Some(time::sleep_until(when)),
                None => MaybeFuture::None,
            };
            n0_future::pin!(scheduled_reopen);
            let deferred_lookup = match self.state.lookup_due {
                Some(when) => MaybeFuture::Some(time::sleep_until(when)),
                None => MaybeFuture::None,
            };
            n0_future::pin!(deferred_lookup);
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
                Some(()) = send_tasks.next(), if !send_tasks.is_empty() => {}
                msg = inbox.recv() => {
                    match msg {
                        Some(msg) => {
                            // A handshake in flight has no connection yet, so its datagrams keep
                            // the actor: the end of the actor frees the addr that noq sends to.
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
                    // Each client connection has its own address events, so each one evicts its
                    // own pending relay. The round that follows runs on the client connection
                    // with the lowest id, and opens its new addresses on the others.
                    if let Ok(n0_nat_traversal::Event::AddressAdded(_)) = &evt
                        && let Some(cs) = self.connections.get_mut(&id)
                        && let Some(c) = cs.handle.upgrade()
                        && c.side().is_client()
                        && self.state.evict_pending_relay(id, cs, &c)
                    {
                        self.state.last_holepunch = None;
                        self.state.rerun_holepunch = true;
                        self.state
                            .schedule_holepunch(Instant::now() + EVICTION_ROUND_DELAY);
                    }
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
                    retain_known(&mut self.state.pending_open_paths, &self.state.paths);
                    for addr in self.state.take_due_open_paths(Instant::now()) {
                        self.open_path_on_all_conns(&addr);
                    }
                }
                _ = &mut deferred_lookup => {
                    self.state.lookup_due = None;
                    self.state.trigger_address_lookup();
                }
                _ = &mut scheduled_reopen => {
                    self.reopen_custom_paths();
                }
                _ = &mut scheduled_hp => {
                    trace!("triggering scheduled holepunching");
                    self.state.holepunch_round_is_due();
                    self.trigger_holepunching();
                }
                Some(item) = maybe_next(self.state.address_lookup_stream.as_mut()), if self.state.address_lookup_stream.is_some() => {
                    for addr in self.state.handle_address_lookup_item(item) {
                        self.open_looked_up_path(&addr);
                    }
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
    fn handle_message(
        &mut self,
        msg: RemoteStateMessage,
        send_tasks: &mut FuturesUnorderedBounded<Boxed<()>>,
    ) {
        match msg {
            RemoteStateMessage::SendDatagram(sender, transmit) => {
                self.state
                    .handle_msg_send_datagram(sender, transmit, send_tasks);
            }
            RemoteStateMessage::AddConnection(handle, tx) => {
                self.handle_msg_add_connection(handle, tx);
            }
            RemoteStateMessage::ResolveRemote(addrs, tx) => {
                // Open the address on the connections that exist. An open that nothing answers
                // keeps its path id until its idle timer ends it, and a custom path has no timer.
                // So a connection with no free id retries the address later.
                for addr in self.state.handle_msg_resolve_remote(addrs, tx) {
                    self.open_path_on_all_conns(&addr);
                }
            }
            RemoteStateMessage::RemoveAddrs(addrs, tx) => {
                self.handle_msg_remove_addrs(addrs);
                tx.send(()).ok();
            }
            RemoteStateMessage::RemoteInfo(tx) => {
                let addrs = self.state.paths.to_remote_addrs();
                let info = RemoteInfo {
                    endpoint_id: self.state.endpoint_id,
                    addrs,
                };
                tx.send(info).ok();
            }
            #[cfg(all(test, feature = "unstable-custom-transports"))]
            RemoteStateMessage::PendingRelayOpens(tx) => {
                let pending = self
                    .state
                    .pending_opens
                    .iter()
                    .filter(|((conn_id, path_id), addr)| {
                        addr.is_relay()
                            && self
                                .connections
                                .get(conn_id)
                                .is_some_and(|conn| !conn.paths.contains_key(path_id))
                    })
                    .count();
                tx.send(pending).ok();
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
                has_been_direct: false,
            })
            .into_mut();

        // Store PathId(0), set path_status and select best path, check if holepunching
        // is needed.
        if let Some(path) = conn.path(PathId::ZERO) {
            let path_remote = self
                .state
                .register_and_configure_path(conn_id, conn_state, &path);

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

            // Nothing else opens a custom address on a new connection: its Initial goes to the
            // selected path only. A direct pair keeps it as a backup.
            if conn.side().is_client() {
                let custom = self
                    .state
                    .paths
                    .latest_custom_addrs()
                    .into_iter()
                    .map(|addr| transports::FourTuple::from_remote(addr.clone()))
                    .collect::<Vec<_>>();
                for open_addr in custom {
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
    fn handle_msg_remove_addrs(&mut self, addrs: BTreeSet<TransportAddr>) {
        // The table has a relay of the list by the URL of the list, and the relay of a connection by
        // its own. The list is no filter here.
        let as_in_table = |addr| match addr {
            TransportAddr::Relay(named) => {
                let listed = self.state.remote_relays.find(&named);
                TransportAddr::Relay(listed.unwrap_or(named))
            }
            addr => addr,
        };
        let addrs = addrs.into_iter().map(as_in_table);
        let addrs: Vec<_> = to_transports_addr(self.state.endpoint_id, addrs).collect();
        let removed = |tuple: &transports::FourTuple| addrs.contains(&tuple.remote());

        for addr in &addrs {
            self.state.paths.remove(addr);
        }
        if self.state.address_lookup_stream.is_some() {
            self.state.removed_in_lookup.extend(addrs.iter().cloned());
        }
        self.state
            .pending_open_paths
            .retain(|(addr, _)| !removed(addr));
        if self.state.selected_path.as_ref().is_some_and(removed) {
            self.state.selected_path = None;
        }

        for (conn_id, conn_state) in self.connections.iter_mut() {
            let Some(conn) = conn_state.handle.upgrade() else {
                continue;
            };
            // An open that is not established yet would bring the address back if the remote
            // answered it.
            let pending = self
                .state
                .pending_opens
                .iter()
                .filter(|((id, path_id), addr)| {
                    id == conn_id && removed(addr) && !conn_state.paths.contains_key(path_id)
                })
                .map(|((_, path_id), _)| *path_id)
                .collect::<Vec<_>>();
            for path_id in pending {
                self.state
                    .close_pending_path(*conn_id, conn_state, &conn, path_id);
            }
            let kept = close_established(*conn_id, conn_state, &conn, removed);
            self.state.removed_kept.extend(kept);
        }
        self.state.drop_unwanted_reopens();
        self.forget_unused_removed();
        self.select_path();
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

        self.state.unarmed_paths.retain(|(id, _), _| *id != conn_id);
        self.state.pending_opens.retain(|(id, _), _| *id != conn_id);
        self.state.reopens.retain(|(id, _), _| *id != conn_id);
        if let Some(conn_state) = self.connections.remove(&conn_id) {
            self.state.metrics.num_conns_closed.inc();
            conn_state.path_state.close(closed);
        }
        self.forget_unused_removed();
        if self.connections.is_empty() {
            trace!("last connection closed - clearing selected_path");
            self.state.selected_path = None;
        } else if let Some(selected) = self.state.selected_path.as_ref().map(|p| p.remote())
            && !self
                .connections
                .values()
                .any(|conn| conn.live_paths().any(|(_, a)| a.remote() == selected))
        {
            trace!("no connection has the selected path any more - clearing selected_path");
            self.state.selected_path = None;
            self.select_path();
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
                self.state.schedule_holepunch(next_hp);
                return;
            }
        }

        self.state.do_holepunching(conn);
    }

    #[instrument(skip(self))]
    fn handle_path_event(&mut self, conn_id: ConnId, event: Result<NoqPathEvent, noq::Lagged>) {
        let event = match event {
            Ok(event) => event,
            Err(noq::Lagged(skipped)) => {
                debug!(
                    skipped,
                    "missed PathEvents, RemoteStateActor lagging; paths are resynced"
                );
                self.resync_paths(conn_id);
                return;
            }
        };
        let Some(conn_state) = self.connections.get(&conn_id) else {
            trace!("event for removed connection");
            return;
        };
        if conn_state.handle.upgrade().is_none() {
            trace!("event for closed connection");
            return;
        }
        trace!("path event");
        match event {
            NoqPathEvent::Established { id: path_id, .. } => {
                self.path_established(conn_id, path_id);
            }
            NoqPathEvent::Abandoned { id, reason, .. } => {
                self.path_abandoned(conn_id, id, broke(&reason));
            }
            NoqPathEvent::Discarded { id, path_stats, .. } => {
                trace!(%id, ?path_stats, "path discarded");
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

    /// A path of the connection is established.
    fn path_established(&mut self, conn_id: ConnId, path_id: PathId) {
        let Some(conn_state) = self.connections.get_mut(&conn_id) else {
            return;
        };
        let Some(conn) = conn_state.handle.upgrade() else {
            return;
        };
        // The event can be older than the close of the path.
        if conn_state.closing.contains(&path_id) {
            return;
        }
        let Some(path) = conn.path(path_id) else {
            trace!("path open event for unknown path");
            return;
        };

        self.state
            .register_and_configure_path(conn_id, conn_state, &path);
        // The open is answered: the path is not pending any more.
        if conn_state.paths.contains_key(&path_id) {
            self.state.pending_opens.remove(&(conn_id, path_id));
        }
        // A removed path that stayed because it was the only one can close now.
        let kept = &self.state.removed_kept;
        if !kept.is_empty() {
            close_established(conn_id, conn_state, &conn, |tuple| {
                kept.contains(&tuple.remote())
            });
            self.forget_unused_removed();
        }
        self.select_path();
    }

    /// A path of the connection is abandoned. `broke` is true if the reason is a broken path.
    fn path_abandoned(&mut self, conn_id: ConnId, id: PathId, broke: bool) {
        let Some(conn_state) = self.connections.get_mut(&conn_id) else {
            return;
        };
        let Some(conn) = conn_state.handle.upgrade() else {
            return;
        };
        self.state.unarmed_paths.remove(&(conn_id, id));
        let pending = self.state.pending_opens.remove(&(conn_id, id));
        // Remove abandoned path from the conn state.
        let removed = conn_state.remove_path(&id, &conn);
        // A custom path that broke is opened again. noq replaces it after a network
        // change, but with an idle timer, and the server can open no path. `broke` is also true
        // for a timeout, but a relay or IP path that broke is not opened again here.
        if conn.side().is_client()
            && broke
            && let Some(addr) = removed.as_ref().or(pending.as_ref())
            && custom_transport(addr).is_some()
        {
            self.state.schedule_reopen(conn_id, addr.remote());
        }
        let Some(network_path) = removed else {
            debug!(%id, "path not in path_id_map");
            return;
        };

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
            broke
        );

        self.forget_unused_removed();

        // If the remote closed our selected path, select a new one.
        self.select_path();
    }

    /// Brings the paths of a connection back in line with noq after events were lost: a path
    /// that noq has not open is gone, and an open path that the state does not know is new.
    fn resync_paths(&mut self, conn_id: ConnId) {
        let Some(conn_state) = self.connections.get(&conn_id) else {
            return;
        };
        let Some(conn) = conn_state.handle.upgrade() else {
            return;
        };
        let open = conn.open_paths();
        // The reason of a lost Abandoned event is not known. A custom path of the client is
        // opened again if it was not closed by this side.
        let gone: Vec<(PathId, bool)> = conn_state
            .paths
            .keys()
            .filter(|id| !open.contains(id))
            .map(|id| (*id, !conn_state.closing.contains(id)))
            .collect();
        let new: Vec<PathId> = open
            .iter()
            .filter(|id| !conn_state.paths.contains_key(id) && !conn_state.closing.contains(id))
            .copied()
            .collect();
        debug!(%conn_id, ?gone, ?new, "resync of the paths after lost events");
        for (id, broke) in gone {
            self.path_abandoned(conn_id, id, broke);
        }
        for id in new {
            self.path_established(conn_id, id);
        }
    }

    /// Opens each custom path that is due.
    fn reopen_custom_paths(&mut self) {
        self.state.drop_unwanted_reopens();
        let now = Instant::now();
        let mut due = Vec::new();
        for (key, reopen) in &mut self.state.reopens {
            if reopen.pending && reopen.at <= now {
                reopen.pending = false;
                due.push(key.clone());
            }
        }
        for (conn_id, addr) in due {
            let Some(conn_state) = self.connections.get_mut(&conn_id) else {
                continue;
            };
            let Some(conn) = conn_state.handle.upgrade() else {
                continue;
            };
            let addr = transports::FourTuple::from_remote(addr);
            // A newer address of the transport replaces this one: a path that waits for an
            // answer, or an established path.
            let replaced = self.state.pending_opens.iter().any(|((id, _), other)| {
                *id == conn_id
                    && *other != addr
                    && custom_transport(other) == custom_transport(&addr)
            }) || conn_state.live_paths().any(|(_, other)| {
                *other != addr && custom_transport(other) == custom_transport(&addr)
            });
            if !replaced {
                self.state
                    .open_path_on_conn(conn_id, conn_state, &conn, &addr);
            }
        }
    }

    /// Selects the preferred path by invoking the configured [`PathSelector`].
    ///
    /// The selected path is added to any connections which do not yet have it.  Any unused
    /// direct paths are closed for all connections.
    #[instrument(skip_all)]
    fn select_path(&mut self) {
        // A selected path that no connection has any more must not be opened again: the new path
        // would restart the idle time of a connection to a remote that does not answer.
        if let Some(selected) = self.state.selected_path.as_ref().map(|p| p.remote())
            && !self
                .connections
                .values()
                .any(|conn| conn.live_paths().any(|(_, a)| a.remote() == selected))
        {
            trace!("no connection has the selected path any more - clearing selected_path");
            self.state.selected_path = None;
        }
        let current_path = self.state.selected_path.as_ref();
        let selected_addr = {
            let ctx = PathSelectionContext::new(current_path, &self.connections);
            self.state.path_selector.select(&ctx).selected().cloned()
        };

        if let Some(addr) = selected_addr
            && self.state.selected_path.as_ref() != Some(&addr)
            // The last path of a connection can run to a removed address. A dial must not.
            && !self.state.removed_kept.contains(&addr.remote())
        {
            let prev_remote = self.state.selected_path.replace(addr.clone());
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

            // noq can give up a path before the actor reads the event, so only noq knows which
            // paths are open. The event removes such a path from the state.
            let open = conn.open_paths();
            let mut live_ip_paths = conn_state
                .live_paths()
                .filter(|(path_id, a)| a.is_ip() && open.contains(path_id))
                .count();
            for (path_id, path_fourtuple) in conn_state.paths.iter() {
                if conn_state.closing.contains(path_id) || !open.contains(path_id) {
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
                    && live_ip_paths > 1
                {
                    trace!(?path_fourtuple, %conn_id, %path_id, "closing direct path");
                    let closed = match path.close() {
                        Err(noq_proto::ClosePathError::MultipathNotNegotiated) => {
                            error!("multipath not negotiated");
                            false
                        }
                        // noq gave up the other path after `open_paths` was read.
                        Err(noq_proto::ClosePathError::LastOpenPath) => {
                            debug!(%conn_id, %path_id, "could not close last open path");
                            false
                        }
                        // We already closed this.
                        Err(noq_proto::ClosePathError::ClosedPath) => true,
                        Ok(()) => true,
                    };
                    // A refused close gets no Abandoned event, and the path stays in use.
                    if closed {
                        conn_state.closing.insert(*path_id);
                        live_ip_paths -= 1;
                        continue;
                    }
                }

                // Set path status: The selected path becomes Available, all other paths
                // become Backup.
                self.state.set_path_status(*conn_id, &path, path_fourtuple);
            }

            // Record the new selected path in the path watcher.
            conn_state.path_state.record_selected(&selected);
        }
    }

    /// Forgets each removed address to which no connection has a path any more.
    fn forget_unused_removed(&mut self) {
        let connections = &self.connections;
        self.state.removed_kept.retain(|addr| {
            connections
                .values()
                .any(|conn| conn.live_paths().any(|(_, a)| a.remote() == *addr))
        });
    }

    fn open_path_on_all_conns(&mut self, open_addr: &transports::FourTuple) {
        for (conn_id, conn_state) in self.connections.iter_mut() {
            let Some(conn) = conn_state.handle.upgrade() else {
                continue;
            };
            self.state
                .open_path_on_conn(*conn_id, conn_state, &conn, open_addr);
        }
    }

    /// Opens an address of a lookup result on each connection that does not have it and does not
    /// wait for it. It does not replace a custom path that a connection has or waits for.
    fn open_looked_up_path(&mut self, open_addr: &transports::FourTuple) {
        let transport = custom_transport(open_addr);
        for (conn_id, conn_state) in self.connections.iter_mut() {
            let taken = transport.is_some()
                && (conn_state
                    .live_paths()
                    .any(|(_, addr)| custom_transport(addr) == transport)
                    || self.state.pending_opens.iter().any(|((id, _), addr)| {
                        id == conn_id && custom_transport(addr) == transport
                    }));
            if taken {
                continue;
            }
            let waits = self
                .state
                .pending_opens
                .iter()
                .any(|((id, _), addr)| id == conn_id && addr == open_addr)
                || self
                    .state
                    .reopens
                    .get(&(*conn_id, open_addr.remote()))
                    .is_some_and(|reopen| reopen.pending);
            if waits {
                continue;
            }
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

fn new_send_tasks() -> FuturesUnorderedBounded<Boxed<()>> {
    FuturesUnorderedBounded::new(MAX_DATAGRAM_SEND_TASKS + RESERVED_COPY_TASKS)
}

fn send_task(
    sender: Box<TransportsSender>,
    transmit: OwnedTransmit,
    targets: SmallVec<[transports::FourTuple; 8]>,
) -> Boxed<()> {
    Box::pin(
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
    )
}

/// Whether a datagram starts with a QUIC version 1 Initial packet.
fn is_initial(datagram: &[u8]) -> bool {
    // Long header bit, and packet type 0. The fixed bit can be greased.
    datagram.first().is_some_and(|first| first & 0xb0 == 0x80)
}

impl State {
    /// The scheduled holepunch round fires. The time is cleared, so that a later schedule does
    /// not keep a time that is past.
    fn holepunch_round_is_due(&mut self) {
        self.scheduled_holepunch = None;
        if std::mem::take(&mut self.rerun_holepunch) {
            self.last_holepunch = None;
        }
    }

    /// Sets the time of the next holepunch round. A round that is due earlier stays: a later
    /// trigger must not delay it, for example the round after the eviction of a relay path.
    fn schedule_holepunch(&mut self, at: Instant) {
        self.scheduled_holepunch = Some(self.scheduled_holepunch.map_or(at, |due| due.min(at)));
    }

    /// Returns `None` for an Initial that leaves for the first time. When noq got no answer and
    /// sends it again, returns which window of the addresses the copies go to.
    ///
    /// Each resend takes the next window, so that each address gets a copy. The count goes on
    /// in the next Initial: a caller can give up on a dial before it reached each window.
    fn resend_window(&mut self, datagram: &[u8]) -> Option<usize> {
        // long header: 1 byte of flags, 4 of version, 1 of length, then the destination id
        let len = usize::from(*datagram.get(5)?);
        let id = datagram.get(6..6 + len)?;
        let Some(initial) = self.initials.iter_mut().find(|initial| initial.id == id) else {
            if self.initials.len() == MAX_REMEMBERED_INITIALS {
                self.initials.pop_front();
            }
            self.initials.push_back(SentInitial {
                id: id.to_vec(),
                left: Instant::now(),
                window: None,
            });
            return None;
        };
        if initial.left.elapsed() >= INITIAL_SENT_AGAIN_AFTER {
            let window = initial.window.map_or(self.next_window, |last| last + 1);
            initial.window = Some(window);
            initial.left = Instant::now();
            self.next_window = self.next_window.max(window + 1);
        }
        initial.window
    }

    /// Handles [`RemoteStateMessage::SendDatagram`].
    fn handle_msg_send_datagram(
        &mut self,
        sender: Box<TransportsSender>,
        transmit: OwnedTransmit,
        send_tasks: &mut FuturesUnorderedBounded<Boxed<()>>,
    ) {
        // Sending datagrams might fail, e.g. because we don't have the right transports set
        // up to handle sending this owned transmit to.
        // After all, we try every single path that we know (relay URL, IP address), even
        // though we might not have a relay transport or ip-capable transport set up.
        // So these errors must not be fatal for this actor (or even this operation).

        let mut copies = SmallVec::new();
        let initial = is_initial(&transmit.contents);
        let window = initial
            .then(|| self.resend_window(&transmit.contents))
            .flatten();
        let sent_again = window.is_some();
        let targets = if let Some(addr) = self.selected_path.as_ref() {
            trace!(?addr, "sending datagram to selected path");

            // TODO(Frando): We might want to include a local IP here in the future, if we confidently
            // know that it is the correct one.
            // See https://github.com/n0-computer/iroh/issues/4280.
            let targets = smallvec![transports::FourTuple::from_remote(addr.remote())];
            // The remote can have come back on another address while the selected path is dead.
            // So the first Initial goes to the newest known IP addresses too, and a dial does not
            // wait for the resend of noq. A custom address gets a copy only with a resend, or
            // when the selected path is a relay, because a relay link can be dead while it is
            // still selected. A relay address gets a copy only with a resend.
            if initial {
                if sent_again {
                    trace!("no answer to the Initial, copying it to other addresses");
                } else {
                    trace!("copying the Initial to the custom addresses");
                }
                let selected = addr.remote();
                let local = self.local_direct_addrs.peek();
                let wanted = |addr: &transports::Addr| match addr {
                    transports::Addr::Custom(_) => {
                        (sent_again || selected.is_relay()) && *addr != selected
                    }
                    transports::Addr::Ip(ip) => {
                        *addr != selected && !local.iter().any(|a| a.addr == *ip)
                    }
                    transports::Addr::Relay(..) => sent_again && *addr != selected,
                };
                copies.extend(
                    self.paths
                        .newest_addrs(window.unwrap_or(0), wanted)
                        .map(|addr| transports::FourTuple::from_remote(addr.clone())),
                );
            }
            targets
        } else {
            trace!(
                paths = ?self.paths.addrs().collect::<Vec<_>>(),
                "sending datagram to all known paths",
            );
            if self.paths.is_empty() {
                warn!("Cannot send datagrams: No paths to remote endpoint known");
            }

            let mut targets = SmallVec::new();
            for addr in self.paths.addrs() {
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
                    targets.push(transports::FourTuple::from_remote(addr.clone()));
                }
            }
            // This message is received *before* a connection is added.  So we do
            // not yet have a connection to holepunch.  Instead we trigger
            // holepunching when AddConnection is received.
            targets
        };

        if targets.is_empty() {
            return;
        }
        // The datagram goes first: a copy that takes the last slot must not drop the datagram.
        // The copies use the reserve.
        let copy_transmit = (!copies.is_empty()).then(|| transmit.clone());
        let copy_sender = (!copies.is_empty()).then(|| sender.clone());
        if send_tasks.len() >= MAX_DATAGRAM_SEND_TASKS
            || send_tasks
                .try_push(send_task(sender, transmit, targets))
                .is_err()
        {
            debug!("dropping datagram: send task limit reached");
        }
        if let (Some(sender), Some(transmit)) = (copy_sender, copy_transmit)
            && send_tasks
                .try_push(send_task(sender, transmit, copies))
                .is_err()
        {
            debug!("dropping the copy of an Initial: send task limit reached");
        }
    }

    /// The addresses that the caller or Address Lookup names for the remote, as the table has them.
    ///
    /// An address that names a relay which is not in [`Self::remote_relays`] is left out. The path
    /// of a connection does not come through here: no address names it.
    fn named_addrs(&self, addrs: impl IntoIterator<Item = TransportAddr>) -> Vec<transports::Addr> {
        let known = |addr| match addr {
            TransportAddr::Relay(named) => {
                let relay = self.remote_relays.find(&named);
                if relay.is_none() {
                    self.metrics.remote_relays_refused.inc();
                    debug!(remote = %self.endpoint_id.fmt_short(), relay = %named, "relay refused: not in the list of this endpoint");
                }
                relay.map(TransportAddr::Relay)
            }
            addr => Some(addr),
        };
        to_transports_addr(self.endpoint_id, addrs.into_iter().filter_map(known)).collect()
    }

    /// Handles [`RemoteStateMessage::ResolveRemote`]. Returns the addresses to open: each
    /// custom and each relay address that the dial names.
    fn handle_msg_resolve_remote(
        &mut self,
        addrs: BTreeSet<TransportAddr>,
        tx: oneshot::Sender<Result<(), AddressLookupFailed>>,
    ) -> Vec<transports::FourTuple> {
        let addrs = self.named_addrs(addrs);
        for addr in &addrs {
            self.removed_in_lookup.remove(addr);
            self.removed_kept.remove(addr);
        }
        self.paths
            .insert_multiple(addrs.iter().cloned(), Source::App);
        retain_known(&mut self.pending_open_paths, &self.paths);
        let to_open = self.paths_to_open(&addrs);
        self.paths.resolve_remote(tx);
        // Start Address Lookup if we have no selected path.
        self.trigger_address_lookup();
        to_open
    }

    /// The paths to open for the named `addrs`: each custom and each relay address that the table
    /// kept. No path is opened to an address that left it.
    fn paths_to_open(&self, addrs: &[transports::Addr]) -> Vec<transports::FourTuple> {
        addrs
            .iter()
            .filter(|addr| !matches!(addr, transports::Addr::Ip(_)) && self.paths.contains(addr))
            .map(|addr| transports::FourTuple::from_remote(addr.clone()))
            .collect()
    }

    /// Triggers Address Lookup for the remote endpoint, if needed.
    ///
    /// Does not start Address Lookup while one is running, or if the selected path is IP or
    /// custom. A selected relay does not stop it: the lookup can know a better address. It then
    /// starts at most once in [`LOOKUP_PAUSE`]: a call inside the pause runs it at the end.
    fn trigger_address_lookup(&mut self) {
        if self.address_lookup_stream.is_some() {
            return;
        }
        if let Some(selected) = &self.selected_path {
            if !selected.remote().is_relay() {
                return;
            }
            if let Some(ended) = self.lookup_ended
                && ended.elapsed() < LOOKUP_PAUSE
            {
                self.lookup_due = Some(ended + LOOKUP_PAUSE);
                return;
            }
        }
        self.lookup_due = None;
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
    /// [`RemotePathState`] with the results. Returns the addresses to open: each custom and
    /// each relay address of the item.
    fn handle_address_lookup_item(
        &mut self,
        item: Option<Result<AddressLookupItem, AddressLookupFailed>>,
    ) -> Vec<transports::FourTuple> {
        let mut to_open = Vec::new();
        match item {
            None => {
                self.paths.address_lookup_finished(Ok(()));
                self.address_lookup_stream = None;
                self.lookup_ended = Some(Instant::now());
                self.removed_in_lookup.clear();
            }
            Some(Err(err)) => {
                if let AddressLookupFailed::NoServiceConfigured { .. } = err {
                    trace!("Address Lookup not configured");
                } else {
                    debug!("Address Lookup failed: {err:#}");
                }
                self.paths.address_lookup_finished(Err(err));
                self.address_lookup_stream = None;
                self.lookup_ended = Some(Instant::now());
                self.removed_in_lookup.clear();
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
                    let mut addrs = self.named_addrs(item.into_endpoint_addr().addrs);
                    addrs.retain(|addr| !self.removed_in_lookup.contains(addr));
                    for addr in &addrs {
                        self.removed_kept.remove(addr);
                    }
                    self.paths.insert_multiple(addrs.iter().cloned(), source);
                    retain_known(&mut self.pending_open_paths, &self.paths);
                    to_open = self.paths_to_open(&addrs);
                }
            }
        }
        to_open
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
                        self.schedule_holepunch(next_hp);
                    }
                }
            }
        }
    }

    /// Register a path with our state and configure path-specific settings.
    ///
    /// This inserts the path in the [`ConnectionState`] and [`Self::paths`].
    ///
    /// It configures the path with the correct path status (see [`Self::set_path_status`]),
    /// and applies path-type-specific settings:
    /// Relay paths get a longer idle timeout to accommodate transparent reconnection
    /// by the relay actor (see [`RELAY_PATH_MAX_IDLE_TIMEOUT`]).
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
        // A path that the remote opens from a removed address makes it known again.
        if !conn_state.paths.contains_key(&path.id()) {
            self.removed_kept.remove(&network_path.remote());
        }
        conn_state.add_open_path(network_path.clone(), path.id(), &self.metrics);
        if let Some(configured) = self.unarmed_paths.remove(&(conn_id, path.id()))
            && let Err(e) = path.set_max_idle_timeout(Some(configured))
        {
            debug!(?e, "failed to restore path idle timeout");
        }
        // A path that is established is never unarmed: the restore above is the only way out.
        debug_assert!(!self.unarmed_paths.contains_key(&(conn_id, path.id())));
        if network_path.is_relay()
            && let Err(e) = path.set_max_idle_timeout(Some(RELAY_PATH_MAX_IDLE_TIMEOUT))
        {
            debug!(?e, "failed to set relay path idle timeout");
        }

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

    /// The first reopen is at once. A path that breaks again soon after it waits 1, 2, 4 ..
    /// seconds, so that a peer or a link that breaks each new path gets few opens.
    fn schedule_reopen(&mut self, conn_id: ConnId, addr: transports::Addr) {
        /// A path that lived this long after its reopen starts the count again.
        const STABLE: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let reopen = self.reopens.entry((conn_id, addr)).or_insert(Reopen {
            at: now,
            count: 0,
            pending: false,
        });
        if now.saturating_duration_since(reopen.at) > STABLE {
            reopen.count = 0;
        }
        let delay = match reopen.count {
            0 => Duration::ZERO,
            n => Duration::from_secs(1 << (n - 1).min(6)).min(UPGRADE_INTERVAL),
        };
        *reopen = Reopen {
            at: now + delay,
            count: reopen.count + 1,
            pending: true,
        };
        self.drop_unwanted_reopens();
    }

    /// An address that is removed or forgotten is not opened again.
    fn drop_unwanted_reopens(&mut self) {
        let (paths, removed) = (&self.paths, &self.removed_kept);
        self.reopens
            .retain(|(_, addr), _| paths.addrs().any(|a| a == addr) && !removed.contains(addr));
    }

    fn open_path_on_conn(
        &mut self,
        conn_id: ConnId,
        conn_state: &mut ConnectionState,
        conn: &noq::Connection,
        open_4tuple: &transports::FourTuple,
    ) {
        // Only the client opens paths; the server receives them via
        // QUIC frames and reacts to PathOpened events.
        if conn.side().is_server() {
            return;
        }
        // Already open on this connection; nothing to do.
        if conn_state.live_paths().any(|(_, a)| a == open_4tuple) {
            return;
        }

        let transport = custom_transport(open_4tuple);
        if let Some(transport) = transport {
            self.give_up_pending_custom(conn_id, conn_state, conn, transport, open_4tuple);
        }

        let mapped_4tuple = self.mapped_addrs.to_mapped_tuple(open_4tuple);
        let path_status = self.path_status_for_addr(open_4tuple);

        let fut = conn.open_path_ensure(mapped_4tuple, path_status);
        match fut.path_id() {
            Some(path_id) => {
                // noq answers with the path that has this address already, as the path of the
                // dial. It is not new: its idle timeout stays armed.
                if conn_state.paths.contains_key(&path_id) {
                    trace!(%conn_id, %path_id, "the address is an established path");
                    return;
                }
                trace!(%conn_id, %path_id, ?path_status, "opening new path");
                self.pending_opens
                    .insert((conn_id, path_id), open_4tuple.clone());
                if transport.is_some() {
                    let custom_opens = self
                        .pending_opens
                        .values()
                        .filter(|addr| custom_transport(addr).is_some())
                        .count();
                    trace!(custom_opens, "custom path opened");
                }
                // An open that nothing answers keeps its path id until its idle timer ends it.
                // A custom path has no timer, so it stays pending, and the next open of the
                // address finds it. A relay or IP open keeps its timer: a connection that joins
                // has many dead ones, and pending opens hold every path id, so that no address
                // that comes later can be opened. Only a pending relay open is closed early, to
                // free an id for a later address (`evict_pending_relay`).
                if transport.is_some()
                    && let Some(path) = conn.path(path_id)
                    && let Ok(Some(configured)) = path.set_max_idle_timeout(None)
                {
                    debug_assert!(!conn_state.paths.contains_key(&path_id));
                    self.unarmed_paths.insert((conn_id, path_id), configured);
                }
            }
            None => {
                let ret = now_or_never(fut);
                match ret {
                    Some(Err(PathError::RemoteCidsExhausted))
                    | Some(Err(PathError::MaxPathIdReached)) => {
                        // The number of distinct candidate 4-tuples for a remote is
                        // small (single digits), so the scan is short and bounds the
                        // queue to that set. A queued address keeps its time: an
                        // evicted relay waits longer than 333 ms.
                        if !self
                            .pending_open_paths
                            .iter()
                            .any(|(addr, _)| addr == open_4tuple)
                        {
                            self.pending_open_paths.push_back((
                                open_4tuple.clone(),
                                Instant::now() + Duration::from_millis(333),
                            ));
                        }
                        trace!(?open_4tuple, ?ret, "scheduling open_path");
                    }
                    _ => warn!(?ret, "Opening path failed"),
                }
            }
        }
    }

    /// When the first queued address is due.
    fn next_open_due(&self) -> Option<Instant> {
        self.pending_open_paths.iter().map(|(_, due)| *due).min()
    }

    /// Takes the queued addresses whose open is due at `now`. The others stay queued.
    fn take_due_open_paths(&mut self, now: Instant) -> Vec<transports::FourTuple> {
        let (due, later) = std::mem::take(&mut self.pending_open_paths)
            .into_iter()
            .partition::<VecDeque<_>, _>(|(_, due)| *due <= now);
        self.pending_open_paths = later;
        due.into_iter().map(|(addr, _)| addr).collect()
    }

    /// A direct address comes when every path id of the connection is in use. A relay open that
    /// nothing answers keeps its id until it times out, so the address has no id for 15 s. This
    /// closes the oldest relay path that is pending and has received nothing, and gives its
    /// address a later retry. The close frees an id only after the peer raises the limit of
    /// path ids. An established path stays. A refused close keeps the path.
    /// Returns true if it closed one.
    fn evict_pending_relay(
        &mut self,
        conn_id: ConnId,
        conn_state: &mut ConnectionState,
        conn: &noq::Connection,
    ) -> bool {
        // noq never reuses a path id: an open fails when the next id is above the limit that
        // the peer allows. The peer raises the limit after it drops a path.
        if conn.remaining_path_ids() != Some(0) {
            return false;
        }
        let oldest = self
            .pending_opens
            .iter()
            .filter(|((id, path_id), addr)| {
                *id == conn_id
                    && matches!(addr, transports::FourTuple::Relay { .. })
                    && !conn_state.paths.contains_key(path_id)
            })
            .map(|((_, path_id), addr)| (*path_id, addr.clone()))
            .min_by_key(|(path_id, _)| *path_id);
        let Some((path_id, addr)) = oldest else {
            return false;
        };
        let Some(path) = conn.path(path_id) else {
            return false;
        };
        if path.stats().udp_rx.datagrams != 0 {
            return false;
        }
        if !self.close_pending_path(conn_id, conn_state, conn, path_id) {
            return false;
        }
        let retry = Instant::now() + EVICTED_RELAY_RETRY;
        match self
            .pending_open_paths
            .iter_mut()
            .find(|(queued, _)| *queued == addr)
        {
            Some((_, due)) => *due = retry,
            None => self.pending_open_paths.push_back((addr, retry)),
        }
        debug!(%conn_id, %path_id, "evicted a pending relay path");
        true
    }

    /// A connection has few path ids, and an open that nothing answers keeps its id. So a custom
    /// transport has at most 1 path that is not established on a connection: the address that
    /// is named now replaces the older one. An established path stays.
    fn give_up_pending_custom(
        &mut self,
        conn_id: ConnId,
        conn_state: &mut ConnectionState,
        conn: &noq::Connection,
        transport: u64,
        next: &transports::FourTuple,
    ) {
        self.pending_open_paths
            .retain(|(addr, _)| addr == next || custom_transport(addr) != Some(transport));
        let older = self
            .pending_opens
            .iter()
            .filter(|((id, _), addr)| {
                *id == conn_id && *addr != next && custom_transport(addr) == Some(transport)
            })
            .map(|((_, path_id), _)| *path_id)
            .collect::<Vec<_>>();
        for path_id in older {
            // The peer answered on it: it is established, even if its event is still on the way.
            if !conn_state.paths.contains_key(&path_id)
                && let Some(path) = conn.path(path_id)
                && path.stats().udp_rx.datagrams == 0
            {
                // A refused close leaves the path pending: keep it, so that the next open tries
                // again.
                self.close_pending_path(conn_id, conn_state, conn, path_id);
            } else {
                self.pending_opens.remove(&(conn_id, path_id));
            }
        }
    }

    /// Closes a path that is pending and gives up its open. Its id stays in use until the
    /// Abandoned event of the path, so it is recorded in `closing`. A refused close leaves the
    /// path pending.
    fn close_pending_path(
        &mut self,
        conn_id: ConnId,
        conn_state: &mut ConnectionState,
        conn: &noq::Connection,
        path_id: PathId,
    ) -> bool {
        let closed = close_path(conn_id, conn_state, conn, path_id);
        if closed {
            self.pending_opens.remove(&(conn_id, path_id));
        }
        closed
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

/// Closes a path and records its id in `closing` until the Abandoned event of the path. Returns
/// false if the path stays open.
fn close_path(
    conn_id: ConnId,
    conn_state: &mut ConnectionState,
    conn: &noq::Connection,
    path_id: PathId,
) -> bool {
    let Some(path) = conn.path(path_id) else {
        return false;
    };
    match path.close() {
        Ok(()) | Err(noq_proto::ClosePathError::ClosedPath) => {
            conn_state.closing.insert(path_id);
            true
        }
        Err(err) => {
            debug!(%conn_id, %path_id, ?err, "could not close a path");
            false
        }
    }
}

/// Closes the established paths of a connection that `removed` matches, but never the last
/// established one. Returns the addresses of the paths that stay.
fn close_established(
    conn_id: ConnId,
    conn_state: &mut ConnectionState,
    conn: &noq::Connection,
    removed: impl Fn(&transports::FourTuple) -> bool,
) -> Vec<transports::Addr> {
    let matching = conn_state
        .live_paths()
        .filter(|(_, tuple)| removed(tuple))
        .map(|(path_id, tuple)| (*path_id, tuple.remote()))
        .collect::<Vec<_>>();
    for (path_id, _) in &matching {
        // noq counts a pending path as open, so it does not protect the last established one.
        if conn_state.live_paths().count() > 1 {
            close_path(conn_id, conn_state, conn, *path_id);
        }
    }
    matching
        .into_iter()
        .filter(|(path_id, _)| !conn_state.closing.contains(path_id))
        .map(|(_, addr)| addr)
        .collect()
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
    /// Used to send QUIC Initial packets.  If there is no working direct path this will
    /// trigger holepunching.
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
    AddConnection(noq::Connection, oneshot::Sender<PathStateReceiver>),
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
    /// Forgets these transport addresses of the remote, and closes the paths that run to them.
    #[debug("RemoveAddrs(..)")]
    RemoveAddrs(BTreeSet<TransportAddr>, oneshot::Sender<()>),
    /// Returns information about the remote.
    ///
    /// This currently only includes a list of all known transport addresses for the remote.
    RemoteInfo(oneshot::Sender<RemoteInfo>),
    /// The number of relay opens that no path answered yet, on every connection.
    #[cfg(all(test, feature = "unstable-custom-transports"))]
    PendingRelayOpens(oneshot::Sender<usize>),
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
    /// The paths that are closed and not abandoned yet, established or not. They carry nothing,
    /// and their ids stay in use.
    closing: FxHashSet<PathId>,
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

    fn live_paths(&self) -> impl Iterator<Item = (&PathId, &transports::FourTuple)> {
        self.paths
            .iter()
            .filter(|(path_id, _)| !self.closing.contains(path_id))
    }

    /// Removes a path from this connection.
    fn remove_path(
        &mut self,
        path_id: &PathId,
        conn: &noq::Connection,
    ) -> Option<transports::FourTuple> {
        self.closing.remove(path_id);
        let addr = self.paths.remove(path_id)?;
        self.path_state.record_abandoned(*path_id, conn);
        Some(addr)
    }
}

/// Whether a path ended because it stopped to work, and not because a side closed it on purpose.
/// The peer sends 1 code for a network change and for a timeout.
fn broke(reason: &noq_proto::PathAbandonReason) -> bool {
    use noq_proto::{PathAbandonReason, TransportErrorCode};
    match reason {
        PathAbandonReason::UnusableAfterNetworkChange | PathAbandonReason::TimedOut => true,
        PathAbandonReason::RemoteAbandoned { error_code } => {
            *error_code == TransportErrorCode::PATH_UNSTABLE_OR_POOR.into()
        }
        _ => false,
    }
}

fn custom_transport(addr: &transports::FourTuple) -> Option<u64> {
    match addr.remote() {
        transports::Addr::Custom(custom) => Some(custom.id()),
        transports::Addr::Ip(_) | transports::Addr::Relay(..) => None,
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
    pub fn paths(&self) -> Box<dyn Iterator<Item = PathSelectionData<'a>> + '_> {
        match &self.source {
            PathsSource::Live(connections) => Box::new(
                connections
                    .values()
                    .filter_map(|state| state.handle.upgrade().map(|conn| (state, conn)))
                    .flat_map(|(state, conn)| {
                        state.live_paths().map(move |(path_id, addr)| {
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

/// Drops the queued addresses that are not in the table of the remote any more.
///
/// An address can leave the table while it is in the queue: the caller took it out, or the remote
/// has more addresses than the table keeps. No path is opened to it, and the queue is never longer
/// than the table.
fn retain_known(queue: &mut VecDeque<(transports::FourTuple, Instant)>, paths: &RemotePathState) {
    queue.retain(|(path, _)| paths.contains(&path.remote()));
}

/// Returns the next item if `maybe_stream` is `Some`, or `None` otherwise.
async fn maybe_next<S: Stream + Unpin>(maybe_stream: Option<&mut S>) -> Option<Option<S::Item>> {
    match maybe_stream {
        None => None,
        Some(s) => Some(s.next().await),
    }
}

#[cfg(all(test, not(wasm_browser)))]
mod tests {
    use super::{
        path_state::{MAX_NOT_OPEN_RELAY_PATHS, MAX_UNTRIED_CUSTOM_PATHS},
        *,
    };

    /// A dial opens its relay addresses at once, without the queue. It opens no path to an
    /// address that the table did not keep.
    #[tokio::test]
    async fn a_dial_opens_no_address_that_left_the_table() {
        let endpoint_id = iroh_base::SecretKey::from_bytes(&[1; 32]).public();
        let mut actor = RemoteStateActor::new(
            endpoint_id,
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        let relays = (0..20).map(|i| {
            let url = format!("https://relay-{i}.example");
            TransportAddr::Relay(url.parse().expect("a relay URL"))
        });

        let (tx, _rx) = oneshot::channel();
        let opened = actor.state.handle_msg_resolve_remote(relays.collect(), tx);

        assert_eq!(opened.len(), MAX_NOT_OPEN_RELAY_PATHS, "{opened:?}");
        for path in opened {
            assert!(actor.state.paths.contains(&path.remote()), "{path:?}");
        }
    }

    #[test]
    fn a_queued_address_that_left_the_table_is_dropped() {
        let addr =
            |port| transports::Addr::Ip(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)));
        let now = Instant::now();
        let path = |port| (transports::FourTuple::from_remote(addr(port)), now);
        let mut paths = RemotePathState::new(Default::default());
        paths.insert_multiple([addr(1), addr(2), addr(3)].into_iter(), Source::App);
        let mut queue = VecDeque::from([path(1), path(2), path(3)]);
        paths.remove(&addr(2));

        retain_known(&mut queue, &paths);

        assert_eq!(queue, [path(1), path(3)]);
    }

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

    #[derive(Debug, Default, Clone)]
    struct Recording(Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl crate::socket::transports::custom::CustomSender for Recording {
        fn is_valid_send_addr(&self, _addr: &iroh_base::CustomAddr) -> bool {
            true
        }

        fn poll_send(
            &self,
            _cx: &mut std::task::Context,
            _dst: &iroh_base::CustomAddr,
            _src: Option<&iroh_base::CustomAddr>,
            transmit: &crate::socket::transports::Transmit<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.0.lock().unwrap().push(transmit.contents.to_vec());
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A dead relay link fills the relay queue, and each send to it then waits in a send slot.
    /// The copy of an Initial to the custom address must still leave.
    #[cfg(not(wasm_browser))]
    #[tokio::test]
    async fn stuck_relay_sends_do_not_stop_the_copy_of_an_initial() {
        let endpoint_id = iroh_base::SecretKey::from_bytes(&[1; 32]).public();
        let relay = transports::FourTuple::Relay {
            url: "https://relay.example.invalid".parse().unwrap(),
            endpoint_id,
        };
        let recording = Recording::default();
        let (sender, _relay_queue) = TransportsSender::with_bounded_relay(1, std::iter::empty());
        let mut sender = sender.with_custom(Arc::new(recording.clone()));
        let datagram = |contents: &'static [u8]| OwnedTransmit {
            ecn: None,
            contents: bytes::Bytes::from_static(contents),
            segment_size: None,
        };
        // fills the queue
        send_datagram(&mut sender, relay.clone(), datagram(b"queued"))
            .await
            .unwrap();

        let mut actor = RemoteStateActor::new(
            endpoint_id,
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        let custom = transports::Addr::Custom(iroh_base::CustomAddr::from_parts(1, &[1]));
        actor
            .state
            .paths
            .insert_multiple([custom].into_iter(), Source::App);
        actor.state.selected_path = Some(relay);

        let mut send_tasks = new_send_tasks();
        for _ in 0..MAX_DATAGRAM_SEND_TASKS + 8 {
            // a short header: not an Initial
            actor.state.handle_msg_send_datagram(
                Box::new(sender.clone()),
                datagram(b"\x40data"),
                &mut send_tasks,
            );
        }
        assert_eq!(send_tasks.len(), MAX_DATAGRAM_SEND_TASKS);
        actor.state.handle_msg_send_datagram(
            Box::new(sender),
            datagram(b"\xc0initial"),
            &mut send_tasks,
        );
        // the stuck sends stay, the copy runs
        let _ = time::timeout(Duration::from_millis(200), async {
            while send_tasks.next().await.is_some() {}
        })
        .await;
        assert_eq!(*recording.0.lock().unwrap(), vec![b"\xc0initial".to_vec()]);
    }

    /// The copy of an Initial must not take the send slot of the Initial itself: with 1 slot
    /// left, the datagram to the selected path leaves, and the copy uses the reserve.
    #[cfg(not(wasm_browser))]
    #[tokio::test]
    async fn the_copy_of_an_initial_does_not_take_the_slot_of_the_initial() {
        let endpoint_id = iroh_base::SecretKey::from_bytes(&[1; 32]).public();
        let relay = transports::FourTuple::Relay {
            url: "https://relay.example.invalid".parse().unwrap(),
            endpoint_id,
        };
        let recording = Recording::default();
        let (sender, _relay_queue) = TransportsSender::with_bounded_relay(1, std::iter::empty());
        let mut sender = sender.with_custom(Arc::new(recording.clone()));
        let datagram = |contents: &'static [u8]| OwnedTransmit {
            ecn: None,
            contents: bytes::Bytes::from_static(contents),
            segment_size: None,
        };
        // fills the queue
        send_datagram(&mut sender, relay.clone(), datagram(b"queued"))
            .await
            .unwrap();

        let mut actor = RemoteStateActor::new(
            endpoint_id,
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        let custom = transports::Addr::Custom(iroh_base::CustomAddr::from_parts(1, &[1]));
        actor
            .state
            .paths
            .insert_multiple([custom].into_iter(), Source::App);
        actor.state.selected_path = Some(relay);

        let mut send_tasks = new_send_tasks();
        for _ in 0..MAX_DATAGRAM_SEND_TASKS - 1 {
            actor.state.handle_msg_send_datagram(
                Box::new(sender.clone()),
                datagram(b"\x40data"),
                &mut send_tasks,
            );
        }
        assert_eq!(send_tasks.len(), MAX_DATAGRAM_SEND_TASKS - 1);

        actor.state.handle_msg_send_datagram(
            Box::new(sender),
            datagram(b"\xc0initial"),
            &mut send_tasks,
        );

        // The Initial to the selected path and its copy each have a task.
        assert_eq!(
            send_tasks.len(),
            MAX_DATAGRAM_SEND_TASKS + 1,
            "the copy took the slot of the Initial"
        );
    }

    #[derive(Debug, Default, Clone)]
    struct Destinations(Arc<std::sync::Mutex<Vec<iroh_base::CustomAddr>>>);

    impl crate::socket::transports::custom::CustomSender for Destinations {
        fn is_valid_send_addr(&self, _addr: &iroh_base::CustomAddr) -> bool {
            true
        }

        fn poll_send(
            &self,
            _cx: &mut std::task::Context,
            dst: &iroh_base::CustomAddr,
            _src: Option<&iroh_base::CustomAddr>,
            _transmit: &crate::socket::transports::Transmit<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.0.lock().unwrap().push(dst.clone());
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// The first Initial goes to the selected path only. When noq sends it again, the newest
    /// known addresses get a copy too, and their number has a limit.
    #[cfg(not(wasm_browser))]
    #[tokio::test(start_paused = true)]
    async fn an_initial_that_is_sent_again_also_goes_to_the_newest_addresses() {
        use super::path_state::MAX_INITIAL_COPIES;

        let custom = |id: u64| iroh_base::CustomAddr::from_parts(id, &[1]);
        let destinations = Destinations::default();
        let (sender, _relay_queue) = TransportsSender::with_bounded_relay(1, std::iter::empty());
        let sender = sender.with_custom(Arc::new(destinations.clone()));
        let mut actor = RemoteStateActor::new(
            iroh_base::SecretKey::from_bytes(&[1; 32]).public(),
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        let known = |ids: std::ops::Range<u64>| ids.map(|id| transports::Addr::Custom(custom(id)));
        name_custom_addrs(&mut actor.state.paths, known(0..40));
        tokio::time::advance(Duration::from_secs(1)).await;
        actor
            .state
            .paths
            .insert_multiple(known(40..41), Source::App);
        actor.state.selected_path = Some(transports::FourTuple::from_remote(
            transports::Addr::Custom(custom(0)),
        ));

        let mut send_tasks = new_send_tasks();
        let mut send = async |actor: &mut RemoteStateActor| {
            let initial = OwnedTransmit {
                ecn: None,
                contents: bytes::Bytes::from_static(b"\xc0\x00\x00\x00\x01\x04dcid"),
                segment_size: None,
            };
            actor.state.handle_msg_send_datagram(
                Box::new(sender.clone()),
                initial,
                &mut send_tasks,
            );
            while send_tasks.next().await.is_some() {}
            std::mem::take(&mut *destinations.0.lock().unwrap())
        };

        assert_eq!(send(&mut actor).await, vec![custom(0)]);
        tokio::time::advance(Duration::from_secs(1)).await;
        let again = send(&mut actor).await;
        assert_eq!(again.len(), 1 + MAX_INITIAL_COPIES, "{again:?}");
        assert!(again.contains(&custom(40)), "{again:?}");
    }

    /// Puts the custom `addrs` in the table. A source keeps a few untried custom addresses, so
    /// each few of them come from a source of their own.
    fn name_custom_addrs(
        paths: &mut RemotePathState,
        addrs: impl Iterator<Item = transports::Addr>,
    ) {
        let addrs: Vec<_> = addrs.collect();
        for (n, few) in addrs.chunks(MAX_UNTRIED_CUSTOM_PATHS).enumerate() {
            let source = Source::AddressLookup {
                name: format!("lookup-{n}"),
            };
            paths.insert_multiple(few.iter().cloned(), source);
        }
    }

    /// The custom addresses that get the datagrams of each resend. The remote has 43 addresses of
    /// 1 batch, and `resends[i]` is the count of resends of dial `i`.
    async fn resend_targets(resends: &[usize]) -> Vec<Vec<iroh_base::CustomAddr>> {
        let custom = |id: u64| iroh_base::CustomAddr::from_parts(id, &[1]);
        let destinations = Destinations::default();
        let (sender, _relay_queue) = TransportsSender::with_bounded_relay(1, std::iter::empty());
        let sender = sender.with_custom(Arc::new(destinations.clone()));
        let mut actor = RemoteStateActor::new(
            iroh_base::SecretKey::from_bytes(&[1; 32]).public(),
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        name_custom_addrs(
            &mut actor.state.paths,
            (0..43).map(|id| transports::Addr::Custom(custom(id))),
        );
        actor.state.selected_path = Some(transports::FourTuple::from_remote(
            transports::Addr::Custom(custom(0)),
        ));

        let mut send_tasks = new_send_tasks();
        let mut send = async |actor: &mut RemoteStateActor, dial: u8| {
            let initial = OwnedTransmit {
                ecn: None,
                contents: [b"\xc0\x00\x00\x00\x01\x01".as_slice(), &[dial]]
                    .concat()
                    .into(),
                segment_size: None,
            };
            actor.state.handle_msg_send_datagram(
                Box::new(sender.clone()),
                initial,
                &mut send_tasks,
            );
            while send_tasks.next().await.is_some() {}
            let mut sent = std::mem::take(&mut *destinations.0.lock().unwrap());
            sent.retain(|addr| *addr != custom(0));
            sent.sort();
            sent
        };

        let mut targets = Vec::new();
        for (dial, resends) in resends.iter().enumerate() {
            let dial = dial as u8;
            // A large ClientHello takes 2 datagrams, and both must reach the same addresses.
            assert_eq!(send(&mut actor, dial).await, vec![]);
            assert_eq!(send(&mut actor, dial).await, vec![]);
            for _ in 0..*resends {
                tokio::time::advance(Duration::from_secs(1)).await;
                let first = send(&mut actor, dial).await;
                assert_eq!(send(&mut actor, dial).await, first);
                targets.push(first);
            }
        }
        targets
    }

    /// 42 addresses that are not selected need 3 windows of 16.
    async fn each_address_gets_a_copy_in_3_resends(resends: &[usize]) {
        let mut before = None;
        // Each map has its own order.
        for _ in 0..32 {
            let targets = resend_targets(resends).await;
            let reached: BTreeSet<_> = targets.iter().flatten().collect();
            assert_eq!(reached.len(), 42, "{targets:?}");
            // Each actor starts at the first window: the counter goes with the remote.
            assert_eq!(
                targets[0].first(),
                Some(&iroh_base::CustomAddr::from_parts(1, &[1]))
            );
            assert_eq!(*before.get_or_insert_with(|| targets.clone()), targets);
        }
    }

    /// A trigger inside the delay of an eviction round must not move the round to a later time.
    #[tokio::test(start_paused = true)]
    async fn a_later_holepunch_trigger_does_not_delay_a_scheduled_round() {
        let mut actor = RemoteStateActor::new(
            iroh_base::SecretKey::from_bytes(&[1; 32]).public(),
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        let now = Instant::now();
        actor.state.schedule_holepunch(now + EVICTION_ROUND_DELAY);
        actor
            .state
            .schedule_holepunch(now + HOLEPUNCH_ATTEMPTS_INTERVAL);
        assert_eq!(
            actor.state.scheduled_holepunch,
            Some(now + EVICTION_ROUND_DELAY)
        );
    }

    /// A round that has fired leaves no time in the field: the next schedule is the time that
    /// it gets, also when that time is later.
    #[tokio::test(start_paused = true)]
    async fn a_holepunch_round_that_fired_does_not_keep_its_time() {
        let mut actor = RemoteStateActor::new(
            iroh_base::SecretKey::from_bytes(&[1; 32]).public(),
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        actor
            .state
            .schedule_holepunch(Instant::now() + EVICTION_ROUND_DELAY);
        tokio::time::advance(EVICTION_ROUND_DELAY * 2).await;
        actor.state.holepunch_round_is_due();
        let later = Instant::now() + HOLEPUNCH_ATTEMPTS_INTERVAL;
        actor.state.schedule_holepunch(later);
        assert_eq!(actor.state.scheduled_holepunch, Some(later));
    }

    #[tokio::test(start_paused = true)]
    async fn the_resends_of_an_initial_reach_each_address() {
        each_address_gets_a_copy_in_3_resends(&[3]).await;
    }

    #[tokio::test(start_paused = true)]
    async fn dials_that_give_up_after_1_resend_reach_each_address() {
        each_address_gets_a_copy_in_3_resends(&[1, 1, 1]).await;
    }

    /// A client connection with 3 paths to 1 server on raw noq, so that no actor of iroh acts
    /// on it. The actor under test reads paths 0 and 1 as IP paths and path 2 as a relay path.
    #[cfg(with_crypto_provider)]
    struct ThreePaths {
        actor: RemoteStateActor,
        conn: noq::Connection,
        events: n0_future::boxed::BoxStream<Result<NoqPathEvent, noq::Lagged>>,
        first: (PathId, transports::FourTuple),
        second: (PathId, transports::FourTuple),
        relay: (PathId, transports::FourTuple),
        _endpoints: (noq::Endpoint, noq::Endpoint, noq::Connection),
    }

    #[cfg(with_crypto_provider)]
    async fn three_paths() -> ThreePaths {
        const ALPN: &[u8] = b"/iroh/test/close-paths";
        let server_key = iroh_base::SecretKey::from_bytes(&[2; 32]);
        let client_key = iroh_base::SecretKey::from_bytes(&[3; 32]);
        let tls = |key: iroh_base::SecretKey| {
            crate::tls::TlsConfig::new(
                key,
                crate::tls::DEFAULT_MAX_TLS_TICKETS,
                crate::tls::default_provider(),
            )
        };
        let mut transport = noq::TransportConfig::default();
        transport.max_concurrent_multipath_paths(8);
        let transport = Arc::new(transport);

        let mut server_crypto = tls(server_key.clone()).make_server_config(false).unwrap();
        server_crypto.set_alpn_protocols(vec![ALPN.to_vec()]);
        let token_key = Arc::new(
            crate::tls::misc::RustlsTokenKey::new(
                &mut rand::rng(),
                &crate::tls::default_provider(),
            )
            .unwrap(),
        );
        let mut server_config = noq::ServerConfig::new(Arc::new(server_crypto), token_key);
        server_config.transport_config(transport.clone());
        let server = noq::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();

        let mut client_crypto = tls(client_key).make_client_config(false).unwrap();
        client_crypto.set_alpn_protocols(vec![ALPN.to_vec()]);
        let mut client_config = noq::ClientConfig::new(Arc::new(client_crypto));
        client_config.transport_config(transport);
        let client = noq::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();

        let connecting = client
            .connect_with(
                client_config,
                server_addr,
                &crate::tls::name::encode(server_key.public()),
            )
            .unwrap();
        let (conn, server_conn) = tokio::join!(connecting, async {
            server.accept().await.unwrap().await.unwrap()
        });
        let conn = conn.unwrap();
        for _ in 0..2 {
            let opened = time::timeout(Duration::from_secs(5), async {
                loop {
                    match conn
                        .open_path(
                            noq_proto::FourTuple::from_remote(server_addr),
                            PathStatus::Backup,
                        )
                        .await
                    {
                        Ok(path) => return path,
                        // The server has not sent the connection ids yet.
                        Err(_) => time::sleep(Duration::from_millis(20)).await,
                    }
                }
            })
            .await
            .expect("a path opens");
            drop(opened);
        }

        let ip = |port| {
            transports::FourTuple::from_remote(transports::Addr::Ip(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                port,
            ))))
        };
        let mut ids = vec![PathId::ZERO];
        let mut id = 1u32;
        while ids.len() < 3 {
            if conn.path(PathId::from(id)).is_some() {
                ids.push(PathId::from(id));
            }
            id += 1;
            assert!(id < 16, "3 paths exist");
        }
        let first = (ids[0], ip(4000));
        let second = (ids[1], ip(4001));
        let relay = (
            ids[2],
            transports::FourTuple::Relay {
                url: "https://relay.example.invalid".parse().unwrap(),
                endpoint_id: server_key.public(),
            },
        );

        let mut actor = RemoteStateActor::new(
            server_key.public(),
            n0_watcher::Watchable::new(BTreeSet::new()).watch(),
            MappedAddrs::default(),
            Arc::new(SocketMetrics::default()),
            AddressLookupServices::default(),
            Arc::new(crate::socket::biased_rtt_path_selector::BiasedRttPathSelector::default()),
            Default::default(),
        );
        let (path_state, _receiver) = PathStateSender::new();
        actor.connections.insert(
            ConnId(conn.stable_id()),
            ConnectionState {
                handle: conn.weak_handle(),
                path_state,
                paths: [first.clone(), second.clone(), relay.clone()]
                    .into_iter()
                    .collect(),
                closing: Default::default(),
                has_been_direct: true,
            },
        );
        let events = Box::pin(conn.path_events());
        ThreePaths {
            actor,
            conn,
            events,
            first,
            second,
            relay,
            _endpoints: (server, client, server_conn),
        }
    }

    #[cfg(with_crypto_provider)]
    impl ThreePaths {
        /// One close pass of the actor with `selected`. The actor reads no path event, so each
        /// path that an earlier pass closed is still in its state.
        fn pass(&mut self, selected: transports::FourTuple) {
            self.actor.state.selected_path = Some(selected);
            self.actor.apply_selected_path();
        }

        /// The IP paths that noq has not abandoned, and the time until the first Abandoned event.
        async fn live_ip_paths(&mut self) -> usize {
            let start = std::time::Instant::now();
            let mut gone = Vec::new();
            while let Ok(Some(event)) =
                time::timeout(Duration::from_millis(300), self.events.next()).await
            {
                if let Ok(NoqPathEvent::Abandoned { id, .. }) = event {
                    eprintln!("abandoned {id} after {:?}", start.elapsed());
                    gone.push(id);
                }
            }
            [self.first.0, self.second.0]
                .iter()
                .filter(|id| !gone.contains(id))
                .count()
        }
    }

    /// noq keeps 32 path events per connection. A reader that lags loses the oldest ones, and
    /// an Abandoned event among them leaves a dead path in the state of the connection.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_lost_abandoned_event_does_not_leave_a_dead_path_in_the_state() {
        let mut t = three_paths().await;
        let conn_id = ConnId(t.conn.stable_id());
        t.conn
            .path(t.first.0)
            .expect("the path exists")
            .close()
            .expect("the path closes");
        // Read the event from the stream of the test, so that the actor never sees it.
        let abandoned = time::timeout(Duration::from_secs(5), async {
            while let Some(event) = t.events.next().await {
                if matches!(event, Ok(NoqPathEvent::Abandoned { id, .. }) if id == t.first.0) {
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(abandoned, Ok(true), "noq abandons the closed path");

        t.actor.handle_path_event(conn_id, Err(noq::Lagged(1)));

        let paths = &t.actor.connections[&conn_id].paths;
        assert!(
            !paths.contains_key(&t.first.0),
            "the abandoned path is still in the state after the actor lagged: {paths:?}"
        );
    }

    /// A lost Established event leaves a working path unknown to the actor.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_lost_established_event_does_not_leave_a_working_path_unknown() {
        let mut t = three_paths().await;
        let conn_id = ConnId(t.conn.stable_id());
        let unknown = t.second.0;
        t.actor
            .connections
            .get_mut(&conn_id)
            .expect("the connection exists")
            .paths
            .remove(&unknown);

        t.actor.handle_path_event(conn_id, Err(noq::Lagged(1)));

        // The harness names the paths by made-up addresses. The actor reads the address of the
        // path from noq, so only the id is compared.
        let paths = &t.actor.connections[&conn_id].paths;
        assert!(
            paths.contains_key(&unknown),
            "the open path is still unknown after the actor lagged: {paths:?}"
        );
    }

    /// A connection with every path id in use, 1 relay open that nothing answers, and a path that
    /// the client closed and noq abandoned before the peer raised the limit of path ids.
    #[cfg(with_crypto_provider)]
    async fn ids_full_with_a_pending_relay() -> (ThreePaths, ConnId) {
        let mut t = three_paths().await;
        let conn_id = ConnId(t.conn.stable_id());
        let server_addr = t._endpoints.0.local_addr().unwrap();
        // 4 more paths that the server answers: path ids 3 to 6.
        for _ in 0..4 {
            time::timeout(Duration::from_secs(5), async {
                loop {
                    match t
                        .conn
                        .open_path(
                            noq_proto::FourTuple::from_remote(server_addr),
                            PathStatus::Backup,
                        )
                        .await
                    {
                        Ok(_) => return,
                        Err(_) => time::sleep(Duration::from_millis(20)).await,
                    }
                }
            })
            .await
            .expect("a path opens");
        }
        // 1 relay open that nothing answers: path id 7.
        let nobody = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
        let pending = t.conn.open_path_ensure(
            noq_proto::FourTuple::from_remote(nobody),
            PathStatus::Backup,
        );
        let pending_id = pending.path_id().expect("the last path id is free");
        let relay = t.relay.1.clone();
        t.actor
            .state
            .pending_opens
            .insert((conn_id, pending_id), relay);
        // The relay path of the harness is established, so it is not the one to evict.
        assert_eq!(t.conn.remaining_path_ids(), Some(0), "every id is used");

        // The client closes path 3, and noq abandons it. The server has not raised the limit.
        let closed = PathId::from(3u32);
        t.conn.path(closed).expect("path 3 exists").close().unwrap();
        let abandoned = time::timeout(Duration::from_secs(5), async {
            while let Some(event) = t.events.next().await {
                if matches!(event, Ok(NoqPathEvent::Abandoned { id, .. }) if id == closed) {
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(abandoned, Ok(true), "noq abandons the closed path");
        let state = t.actor.connections.get_mut(&conn_id).unwrap();
        state.paths.remove(&closed);
        state.closing.remove(&closed);
        assert_eq!(
            t.conn.remaining_path_ids(),
            Some(0),
            "the peer raised the limit before the check: the test proves nothing"
        );

        (t, conn_id)
    }

    /// The id of an abandoned path is free in the count of the actor, but noq refuses to open a
    /// path until the peer raises the limit of path ids. A late direct address must evict a
    /// pending relay then, and not wait for the peer.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn an_abandoned_path_does_not_free_an_id_before_the_peer_raises_the_limit() {
        let (mut t, conn_id) = ids_full_with_a_pending_relay().await;
        let state = t.actor.connections.get_mut(&conn_id).unwrap();
        let evicted = t.actor.state.evict_pending_relay(conn_id, state, &t.conn);

        assert!(
            evicted,
            "the actor counts a free id, but noq refuses to open a path"
        );
    }

    /// An eviction queues the relay for a retry in 2 s. A retry of other addresses that is due
    /// sooner must stay due then.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn an_eviction_does_not_delay_the_retry_of_other_addresses() {
        let (mut t, conn_id) = ids_full_with_a_pending_relay().await;
        let other = transports::FourTuple::from_remote(transports::Addr::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 5000)),
        ));
        let queued = Instant::now();
        t.actor
            .state
            .pending_open_paths
            .push_back((other, queued + Duration::from_millis(333)));

        let state = t.actor.connections.get_mut(&conn_id).unwrap();
        assert!(t.actor.state.evict_pending_relay(conn_id, state, &t.conn));

        let due = t.actor.state.next_open_due().expect("a retry is due");
        assert!(
            due <= queued + Duration::from_millis(400),
            "the retry of the other address moved to {:?} after the queue",
            due - queued
        );
    }

    /// An address that no path id is free for makes the next try in 333 ms. The relay that an
    /// eviction queued waits 2 s, and that try must not open it.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_retry_of_another_address_does_not_open_an_evicted_relay_early() {
        let (mut t, conn_id) = ids_full_with_a_pending_relay().await;
        let state = t.actor.connections.get_mut(&conn_id).unwrap();
        assert!(t.actor.state.evict_pending_relay(conn_id, state, &t.conn));
        let relay = t.relay.1.clone();
        let other = transports::FourTuple::from_remote(transports::Addr::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 5000)),
        ));
        let state = t.actor.connections.get_mut(&conn_id).unwrap();
        t.actor
            .state
            .open_path_on_conn(conn_id, state, &t.conn, &other);
        assert!(
            t.actor
                .state
                .pending_open_paths
                .iter()
                .any(|(addr, _)| *addr == other),
            "no path id is free, so the address is queued"
        );
        let queued = Instant::now();

        let due = t
            .actor
            .state
            .take_due_open_paths(queued + Duration::from_millis(400));

        assert!(
            !due.contains(&relay),
            "the relay opens 400 ms after its eviction, and not after 2 s"
        );
    }

    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn closing_the_last_conn_with_the_selected_path_drops_the_selection() {
        let mut t = three_paths().await;
        let mut other = three_paths().await;
        let other_id = ConnId(other.conn.stable_id());
        let mut state = other.actor.connections.remove(&other_id).unwrap();
        let live = transports::FourTuple::from_remote(transports::Addr::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 5000)),
        ));
        state.paths = [(PathId::ZERO, live)].into_iter().collect();
        t.actor.connections.insert(other_id, state);
        let dead = t.first.1.clone();
        t.actor.state.selected_path = Some(dead.clone());
        let closed = t.conn.on_closed();
        t.conn.close(0u32.into(), b"gone");
        let closed = closed.await;
        let id = ConnId(t.conn.stable_id());
        t.actor.handle_connection_close(id, closed);
        assert_ne!(t.actor.state.selected_path, Some(dead));
    }

    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn close_pass_twice_with_the_same_selection_keeps_an_ip_path() {
        let mut t = three_paths().await;
        let first = t.first.1.clone();
        t.pass(first.clone());
        t.pass(first);
        assert_eq!(t.live_ip_paths().await, 1);
    }

    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn close_pass_after_a_move_to_the_relay_keeps_an_ip_path() {
        let mut t = three_paths().await;
        let (first, relay) = (t.first.1.clone(), t.relay.1.clone());
        t.pass(first);
        t.pass(relay);
        assert_eq!(
            t.live_ip_paths().await,
            1,
            "the last live IP path was closed"
        );
    }

    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn close_pass_after_a_move_to_the_closing_path_keeps_an_ip_path() {
        let mut t = three_paths().await;
        let (first, second) = (t.first.1.clone(), t.second.1.clone());
        t.pass(first);
        t.pass(second);
        assert_eq!(
            t.live_ip_paths().await,
            1,
            "the last live IP path was closed"
        );
    }

    /// The control with no closing path: 1 pass, the relay is selected, 2 live IP paths.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn one_close_pass_with_the_relay_selected_keeps_an_ip_path() {
        let mut t = three_paths().await;
        let relay = t.relay.1.clone();
        t.pass(relay);
        assert_eq!(t.live_ip_paths().await, 1, "1 pass closed each IP path");
    }

    /// noq can give up a path before the actor reads the event. The path is still in the state
    /// of the actor then, and it does not count as a second open IP path.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    #[n0_tracing_test::traced_test]
    async fn close_pass_before_an_abandoned_event_leaves_the_last_path() {
        let mut t = three_paths().await;
        let conn_id = ConnId(t.conn.stable_id());
        for id in [t.second.0, t.relay.0] {
            let path = t.conn.path(id).expect("the path exists");
            path.close().expect("the path closes");
        }

        t.pass(t.second.1.clone());

        assert!(
            !logs_contain("could not close last open path"),
            "the actor tried to close the only open path"
        );
        let first = t.conn.path(t.first.0).expect("the path exists");
        assert_eq!(first.status(), Ok(PathStatus::Backup));

        // The late events select the path that is left.
        let mut unread = 2;
        while unread > 0 {
            let event = time::timeout(Duration::from_secs(5), t.events.next())
                .await
                .expect("noq reports each abandoned path")
                .expect("the connection lives");
            if matches!(event, Ok(NoqPathEvent::Abandoned { .. })) {
                t.actor.handle_path_event(conn_id, event);
                unread -= 1;
            }
        }
        assert_eq!(t.actor.state.selected_path, Some(t.first.1.clone()));
        assert_eq!(first.status(), Ok(PathStatus::Available));
    }

    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_closing_path_is_not_offered_to_the_selector() {
        let mut t = three_paths().await;
        let first = t.first.1.clone();
        t.pass(first);
        let closing = t.second.1.clone();
        let offered = PathSelectionContext::new(None, &t.actor.connections)
            .paths()
            .any(|path| path.network_path() == &closing);
        assert_eq!(t.live_ip_paths().await, 1);
        assert!(
            !offered,
            "the selector got a path that the client had closed"
        );
    }

    // A path that this endpoint closed stays in `paths` until noq reports it abandoned. It is
    // not open, so the selector must not see it: a selector that picks it selects a path that
    // is gone, and `open_path_on_conn` takes the path for open and opens nothing.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_path_that_is_closing_is_not_offered_to_the_selector() {
        let t = three_paths().await;
        let (path_state, _path_state_receiver) = PathStateSender::new();
        let ip = |port| {
            transports::FourTuple::from_remote(transports::Addr::from(std::net::SocketAddr::from(
                ([127, 0, 0, 1], port),
            )))
        };
        let open = ip(4000);
        let mut state = ConnectionState {
            handle: t.conn.weak_handle(),
            path_state,
            paths: Default::default(),
            closing: Default::default(),
            has_been_direct: false,
        };
        state.paths.insert(PathId::ZERO, open.clone());
        state.paths.insert(PathId::MAX, ip(4001));
        state.closing.insert(PathId::MAX);
        let mut connections = FxHashMap::default();
        connections.insert(ConnId(t.conn.stable_id()), state);

        let offered: Vec<_> = PathSelectionContext::new(None, &connections)
            .paths()
            .map(|path| path.network_path().clone())
            .collect();

        assert_eq!(offered, vec![open]);
    }

    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn a_refused_close_leaves_the_path_for_the_selector() {
        let mut t = three_paths().await;
        for id in [t.second.0, t.relay.0] {
            t.conn
                .path(id)
                .expect("the path exists")
                .close()
                .expect("noq closes it");
        }
        let (first, second) = (t.first.1.clone(), t.second.1.clone());
        t.pass(second);
        let offered = PathSelectionContext::new(None, &t.actor.connections)
            .paths()
            .any(|path| path.network_path() == &first);
        assert!(
            offered,
            "the only open path is hidden after noq refused to close it"
        );
    }

    // A connection with no free path id queues the address for a later attempt. The timer opens
    // the queued addresses on all connections of the remote, and each one that is still
    // exhausted queues the address again. A queued copy is enough, or the queue grows without
    // bound.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn exhausted_connections_do_not_grow_the_retry_queue() {
        let mut paths = three_paths().await;
        let conn = paths.conn.clone();
        let id = ConnId(conn.stable_id());
        let ip = |port| {
            transports::FourTuple::from_remote(transports::Addr::Ip(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                port,
            ))))
        };
        let mut open = |addr: &transports::FourTuple| {
            let conn_state = paths.actor.connections.get_mut(&id).expect("registered");
            paths
                .actor
                .state
                .open_path_on_conn(id, conn_state, &conn, addr);
            paths
                .actor
                .state
                .pending_open_paths
                .iter()
                .map(|(addr, _)| addr.clone())
                .collect::<Vec<_>>()
        };
        let full = (5000..5032)
            .map(ip)
            .find(|addr| !open(addr).is_empty())
            .expect("the connection runs out of path ids");

        for _ in 0..3 {
            open(&full);
        }

        assert_eq!(open(&full), [full], "one address queued, once");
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
            Default::default(),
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
        let mut send_tasks = new_send_tasks();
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
                while send_tasks.next().await.is_some() {}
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
