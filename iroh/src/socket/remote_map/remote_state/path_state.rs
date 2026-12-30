//! The state kept for each network path to a remote endpoint.

use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};

use n0_error::e;
use n0_future::time::Instant;
use tokio::sync::oneshot;
use tracing::trace;

use super::{Source, TransportAddrInfo, TransportAddrUsage};
use crate::{address_lookup::AddressLookupFailed, metrics::SocketMetrics, socket::transports};

/// Maximum number of non-relay paths we keep around per endpoint.
pub(super) const MAX_NON_RELAY_PATHS: usize = 30;

/// Maximum number of inactive non-relay paths we keep around per endpoint.
///
/// These are paths that at one point been opened and are now closed.
pub(super) const MAX_INACTIVE_NON_RELAY_PATHS: usize = 10;

/// Maximum number of IP paths that were never tried which we keep around for each [`Source`].
///
/// This is the number of addresses that a remote can offer for NAT traversal, so all of them fit.
pub(super) const MAX_UNTRIED_IP_PATHS: usize = crate::socket::MAX_QNT_ADDRESSES as usize;

/// Maximum number of custom paths that were never tried which we keep around for each [`Source`].
///
/// A remote has 1 address for each custom transport, and an endpoint has a few of these transports.
/// So this is in effect the max of custom transports that 1 source can name for a remote. With
/// more than the max in 1 call, the lowest addresses stay.
pub(super) const MAX_UNTRIED_CUSTOM_PATHS: usize = 8;

/// Maximum number of relay paths that are not open which we keep around for each [`Source`].
///
/// A remote has 1 home relay, and a second one while it moves to another relay.
pub(super) const MAX_NOT_OPEN_RELAY_PATHS: usize = 8;

/// The most addresses that get the copy of an Initial. It is more than a host has at 1 time, so
/// that a dial reaches each address that it names.
pub(super) const MAX_INITIAL_COPIES: usize = 16;

/// Map of all paths that we are aware of for a remote endpoint.
///
/// Also stores a list of resolve requests which are triggered once at least one path is known,
/// or once this struct is notified of a failed Address Lookup run.
#[derive(Debug)]
pub(super) struct RemotePathState {
    /// All possible paths we are aware of.
    ///
    /// These paths might be entirely impossible to use, since they are added by Address Lookup
    /// mechanisms. The are only potentially usable.
    paths: HashMap<transports::Addr, PathState>,
    /// Pending resolve requests from [`Self::resolve_remote`].
    pending_resolve_requests: VecDeque<oneshot::Sender<Result<(), AddressLookupFailed>>>,
    metrics: Arc<SocketMetrics>,
}

/// Describes the usability of this path, i.e. whether it has ever been opened,
/// when it was closed, or if it has never been usable.
#[derive(Debug, Default)]
pub(super) enum PathStatus {
    /// This path is open and active.
    Open,
    /// This path was once opened, but was abandoned at the given [`Instant`].
    Inactive(Instant),
    /// This path was never usable (we attempted holepunching and it didn't work).
    Unusable,
    /// We have not yet attempted holepunching, or holepunching is currently in
    /// progress, so we do not know the usability of this path.
    #[default]
    Unknown,
}

impl RemotePathState {
    pub(super) fn new(metrics: Arc<SocketMetrics>) -> Self {
        Self {
            paths: Default::default(),
            pending_resolve_requests: Default::default(),
            metrics,
        }
    }

    pub(super) fn to_remote_addrs(&self) -> Vec<TransportAddrInfo> {
        self.paths
            .iter()
            .flat_map(|(addr, state)| {
                let usage = match state.status {
                    PathStatus::Open => TransportAddrUsage::Active,
                    PathStatus::Inactive(_) | PathStatus::Unusable | PathStatus::Unknown => {
                        TransportAddrUsage::Inactive
                    }
                };
                Some(TransportAddrInfo {
                    addr: addr.clone().into(),
                    usage,
                })
            })
            .collect()
    }

    /// Insert a new address of an open path into our list of paths.
    ///
    /// This will emit pending resolve requests and trigger pruning paths.
    pub(super) fn insert_open_path(&mut self, addr: transports::Addr, source: Source) {
        match addr {
            transports::Addr::Ip(_) => self.metrics.transport_ip_paths_added.inc(),
            transports::Addr::Relay(_, _) => self.metrics.transport_relay_paths_added.inc(),
            transports::Addr::Custom(_) => self.metrics.transport_custom_paths_added.inc(),
        };
        let state = self.paths.entry(addr).or_default();
        state.status = PathStatus::Open;
        state.sources.insert(source.clone(), Instant::now());
        self.emit_pending_resolve_requests(None);
        self.prune_paths();
    }

    /// Mark a path as abandoned.
    ///
    /// If this path does not exist, it does nothing to the
    /// `RemotePathState`
    pub(super) fn abandoned_path(&mut self, addr: &transports::Addr) {
        if let Some(state) = self.paths.get_mut(addr) {
            if matches!(state.status, PathStatus::Open) {
                count_removed(&self.metrics, addr);
            }
            match state.status {
                PathStatus::Open | PathStatus::Inactive(_) => {
                    state.status = PathStatus::Inactive(Instant::now());
                }
                PathStatus::Unusable | PathStatus::Unknown => {
                    state.status = PathStatus::Unusable;
                }
            }
        }
    }

    /// Inserts multiple addresses of unknown status into our list of potential paths.
    ///
    /// If this caused the path set to transition from empty to non-empty, any
    /// pending resolve requests are woken with `Ok(())`. Inserts that add no
    /// new paths (empty iterator, or only duplicates) are a no-op: waking
    /// pending requests while the path set is still empty would send a bogus
    /// `AddressLookupFailed::NoResults` while an address lookup is in flight.
    pub(super) fn insert_multiple(
        &mut self,
        addrs: impl Iterator<Item = transports::Addr>,
        source: Source,
    ) {
        let now = Instant::now();
        let was_empty = self.paths.is_empty();
        for addr in addrs {
            self.paths
                .entry(addr)
                .or_default()
                .sources
                .insert(source.clone(), now);
        }
        trace!("added addressing information");
        if was_empty && !self.paths.is_empty() {
            self.emit_pending_resolve_requests(None);
        }
        self.prune_paths();
    }

    /// Sends back on `tx` once a possible path to the remote is known.
    ///
    /// If there already is a known path, `Ok(())` is returned immediately. Otherwise an
    /// address lookup is performed and the result is sent back once that
    /// completes. [`AddressLookupFailed`] is sent if there are no known paths.
    pub(super) fn resolve_remote(&mut self, tx: oneshot::Sender<Result<(), AddressLookupFailed>>) {
        if !self.paths.is_empty() {
            tx.send(Ok(())).ok();
        } else {
            self.pending_resolve_requests.push_back(tx);
        }
    }

    /// Returns `true` if there are any queued resolve requests from [`Self::resolve_remote`].
    pub(super) fn resolve_requests_is_empty(&self) -> bool {
        self.pending_resolve_requests.is_empty()
    }

    /// Notifies that a Address Lookup run has finished.
    ///
    /// This will emit pending resolve requests.
    pub(super) fn address_lookup_finished(&mut self, result: Result<(), AddressLookupFailed>) {
        self.emit_pending_resolve_requests(result.err());
    }

    /// For each custom transport, the address that was named or learned last. An address that
    /// a dial named wins over one that only a lookup or a connection gave. Addresses that
    /// came in 1 batch have 1 time: an open one then wins over an unused one, and that one over
    /// a closed one.
    pub(super) fn latest_custom_addrs(&self) -> Vec<&transports::Addr> {
        let mut latest = HashMap::new();
        for (addr, state) in &self.paths {
            let transports::Addr::Custom(custom) = addr else {
                continue;
            };
            let status = match state.status {
                PathStatus::Open => 2,
                PathStatus::Unknown => 1,
                PathStatus::Inactive(_) | PathStatus::Unusable => 0,
            };
            let named = state.sources.contains_key(&Source::App);
            let rank = (named, state.sources.values().max().copied(), status);
            let best = latest.entry(custom.id()).or_insert((rank, addr));
            if rank > best.0 {
                *best = (rank, addr);
            }
        }
        latest.into_values().map(|(_, addr)| addr).collect()
    }

    /// Up to [`MAX_INITIAL_COPIES`] of the addresses that `wanted` takes. Of one custom
    /// transport only the last one counts.
    ///
    /// Window 0 holds the addresses that were named or learned last. Each next window goes on
    /// where the one before ends, and wraps. At the same time a relay comes first, because it
    /// needs no direct route.
    pub(super) fn newest_addrs(
        &self,
        window: usize,
        wanted: impl Fn(&transports::Addr) -> bool,
    ) -> impl Iterator<Item = &transports::Addr> {
        let mut addrs: Vec<_> = self
            .paths
            .keys()
            .filter(|addr| !matches!(addr, transports::Addr::Custom(_)))
            .chain(self.latest_custom_addrs())
            .filter(|addr| wanted(addr))
            .collect();
        // The addresses of one dial have the same time. The order of the map must not decide.
        addrs.sort_by_cached_key(|addr| {
            let named = self.paths[*addr].sources.values().max().copied();
            (std::cmp::Reverse((named, addr.is_relay())), (*addr).clone())
        });
        let len = addrs.len();
        let start = (window * MAX_INITIAL_COPIES).checked_rem(len).unwrap_or(0);
        addrs
            .into_iter()
            .cycle()
            .skip(start)
            .take(len.min(MAX_INITIAL_COPIES))
    }

    /// Returns an iterator over the addresses of all paths.
    pub(super) fn addrs(&self) -> impl Iterator<Item = &transports::Addr> {
        self.paths.keys()
    }

    /// Returns whether `addr` is a known address of the remote.
    pub(super) fn contains(&self, addr: &transports::Addr) -> bool {
        self.paths.contains_key(addr)
    }

    /// Forgets an address. The close of its path finds no entry later, so it is counted here.
    pub(super) fn remove(&mut self, addr: &transports::Addr) {
        if let Some(state) = self.paths.remove(addr)
            && matches!(state.status, PathStatus::Open)
        {
            count_removed(&self.metrics, addr);
        }
    }

    /// Returns whether this stores any addresses.
    pub(super) fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Replies to all pending resolve requests.
    ///
    /// This is a no-op if no requests are queued. Replies `Ok` if we have any known paths,
    /// otherwise with the provided `address_lookup_error` or with [`AddressLookupFailed::NoResults`].
    fn emit_pending_resolve_requests(&mut self, address_lookup_error: Option<AddressLookupFailed>) {
        if self.pending_resolve_requests.is_empty() {
            return;
        }
        let result = match (self.paths.is_empty(), address_lookup_error) {
            (false, _) => Ok(()),
            (true, Some(err)) => Err(err),
            (true, None) => Err(e!(AddressLookupFailed::NoResults { errors: Vec::new() })),
        };
        for tx in self.pending_resolve_requests.drain(..) {
            tx.send(result.clone()).ok();
        }
    }

    /// Prune paths.
    ///
    /// Should be invoked any time we insert a new path.
    ///
    /// For more information on the criteria for when and which paths we prune, look at the
    /// [`prune_beyond_max`] and [`prune_non_relay_paths`] functions.
    pub(super) fn prune_paths(&mut self) {
        prune_beyond_max(&mut self.paths, MAX_UNTRIED_IP_PATHS, |addr, status| {
            matches!(
                (addr, status),
                (transports::Addr::Ip(_), PathStatus::Unknown)
            )
        });
        prune_beyond_max(&mut self.paths, MAX_UNTRIED_CUSTOM_PATHS, |addr, status| {
            matches!(
                (addr, status),
                (transports::Addr::Custom(_), PathStatus::Unknown)
            )
        });
        prune_beyond_max(&mut self.paths, MAX_NOT_OPEN_RELAY_PATHS, |addr, status| {
            addr.is_relay() && !matches!(status, PathStatus::Open)
        });
        prune_non_relay_paths(&mut self.paths);
    }
}

fn count_removed(metrics: &SocketMetrics, addr: &transports::Addr) {
    match addr {
        transports::Addr::Ip(_) => metrics.transport_ip_paths_removed.inc(),
        transports::Addr::Relay(_, _) => metrics.transport_relay_paths_removed.inc(),
        transports::Addr::Custom(_) => metrics.transport_custom_paths_removed.inc(),
    };
}

/// The state of a single path to the remote endpoint.
///
/// Each path is identified by the destination [`transports::Addr`] and they are stored in
/// the [`RemotePathState`] map in [`RemoteStateActor`].
///
/// [`RemoteStateActor`]: super::RemoteStateActor
#[derive(Debug, Default)]
pub(super) struct PathState {
    /// How we learned about this path, and when.
    ///
    /// We keep track of only the latest [`Instant`] for each [`Source`], keeping the size
    /// of the map of sources down to one entry per type of source.
    pub(super) sources: HashMap<Source, Instant>,
    /// The usability status of this path.
    pub(super) status: PathStatus,
}

/// Prunes the paths that `counts` selects, so that each source that named them keeps `max` of them.
///
/// A source keeps the addresses that it named most recently, and the address decides between equal
/// times. An address goes only when each source that named it has `max` newer ones. So the addresses
/// of one source never take the place of an address that another source named, and the table does not
/// need to know which source is right.
fn prune_beyond_max(
    paths: &mut HashMap<transports::Addr, PathState>,
    max: usize,
    counts: impl Fn(&transports::Addr, &PathStatus) -> bool,
) {
    let mut by_source: HashMap<&Source, Vec<(Reverse<Instant>, &transports::Addr)>> =
        HashMap::new();
    for (addr, state) in paths
        .iter()
        .filter(|(addr, state)| counts(addr, &state.status))
    {
        for (source, named) in &state.sources {
            let named = (Reverse(*named), addr);
            by_source.entry(source).or_default().push(named);
        }
    }
    let mut kept = HashSet::new();
    let mut beyond = HashSet::new();
    for mut named in by_source.into_values() {
        named.sort_unstable();
        let old = named.split_off(named.len().min(max));
        kept.extend(named.into_iter().map(|(_, addr)| addr));
        beyond.extend(old.into_iter().map(|(_, addr)| addr));
    }
    let must_prune: Vec<_> = beyond.difference(&kept).copied().cloned().collect();
    for addr in must_prune {
        paths.remove(&addr);
    }
}

/// Prunes the non-relay paths in the paths HashMap.
///
/// Only prunes if the number of non-relay paths is above [`MAX_NON_RELAY_PATHS`].
///
/// Keeps paths that are open or of unknown status.
///
/// Always prunes paths that have unsuccessfully holepunched.
///
/// Keeps [`MAX_INACTIVE_NON_RELAY_PATHS`] of the most recently closed paths
/// that are not currently being used but have successfully been
/// holepunched previously.
///
/// This all ensures that:
///
/// - We do not have unbounded growth of paths.
/// - If we have many paths for this remote, we prune the paths that cannot hole punch.
/// - We do not prune holepunched paths that are currently not in use too quickly. For
///   example, if a large number of untested paths are added at once, we will not
///   immediately prune all of the unused, but valid, paths at once.
fn prune_non_relay_paths(paths: &mut HashMap<transports::Addr, PathState>) {
    // if the total number of paths is less than the max, bail early
    if paths.len() < MAX_NON_RELAY_PATHS {
        return;
    }

    let primary_paths: Vec<_> = paths.iter().filter(|(addr, _)| !addr.is_relay()).collect();

    // if the total number of non-relay paths is less than the max, bail early
    if primary_paths.len() < MAX_NON_RELAY_PATHS {
        return;
    }

    // paths that were opened at one point but have previously been closed
    let mut inactive = Vec::with_capacity(primary_paths.len());
    // paths where we attempted hole punching but it not successful
    let mut failed = Vec::with_capacity(primary_paths.len());

    for (addr, state) in primary_paths {
        match state.status {
            PathStatus::Inactive(t) => {
                // paths where holepunching succeeded at one point, but the path was closed.
                inactive.push((addr.clone(), t));
            }
            PathStatus::Unusable => {
                // paths where holepunching has been attempted and failed.
                failed.push(addr.clone());
            }
            _ => {
                // ignore paths that are open or the status is unknown
            }
        }
    }

    // All paths are bad, don't prune all of them.
    //
    // This implies that `inactive` is empty.
    if failed.len() == paths.len() {
        // leave the max number of non-relay paths
        failed.truncate(paths.len().saturating_sub(MAX_NON_RELAY_PATHS));
    }

    // sort the potentially prunable from most recently closed to least recently closed
    inactive.sort_by_key(|b| std::cmp::Reverse(b.1));

    // Prune the "oldest" closed paths.
    let old_inactive = inactive.split_off(inactive.len().min(MAX_INACTIVE_NON_RELAY_PATHS));

    // collect all the paths that should be pruned
    let must_prune: HashSet<_> = failed
        .into_iter()
        .chain(old_inactive.into_iter().map(|(addr, _)| addr))
        .collect();

    paths.retain(|addr, _| !must_prune.contains(addr));
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddrV4},
        time::Duration,
    };

    use iroh_base::{CustomAddr, RelayUrl, SecretKey};
    use rand::{RngExt, SeedableRng};

    use super::*;

    fn ip_addr(port: u16) -> transports::Addr {
        transports::Addr::Ip(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into())
    }

    fn path_state_inactive(closed: Instant) -> PathState {
        PathState {
            sources: HashMap::new(),
            status: PathStatus::Inactive(closed),
        }
    }

    fn path_state_unusable() -> PathState {
        PathState {
            sources: HashMap::new(),
            status: PathStatus::Unusable,
        }
    }

    #[cfg(feature = "metrics")]
    #[test]
    fn a_removed_open_path_counts_as_removed() {
        let metrics = Arc::new(SocketMetrics::default());
        let mut state = RemotePathState::new(metrics.clone());
        state.insert_open_path(ip_addr(1), Source::Connection);
        state.remove(&ip_addr(1));
        state.abandoned_path(&ip_addr(1));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);
    }

    #[test]
    fn test_prune_under_max_paths() {
        let mut paths = HashMap::default();
        for i in 0..20 {
            paths.insert(ip_addr(i), PathState::default());
        }

        prune_non_relay_paths(&mut paths);
        assert_eq!(
            20,
            paths.len(),
            "should not prune when under MAX_NON_RELAY_PATHS"
        );
    }

    #[test]
    fn test_prune_at_max_paths_no_prunable() {
        let mut paths = HashMap::default();
        // All paths are active (never abandoned), so none should be pruned
        for i in 0..MAX_NON_RELAY_PATHS {
            paths.insert(ip_addr(i as u16), PathState::default());
        }

        prune_non_relay_paths(&mut paths);
        assert_eq!(
            MAX_NON_RELAY_PATHS,
            paths.len(),
            "should not prune active paths"
        );
    }

    #[test]
    fn test_prune_failed_holepunch() {
        let mut paths = HashMap::default();

        // Add 20 active paths
        for i in 0..20 {
            paths.insert(ip_addr(i), PathState::default());
        }

        // Add 15 failed holepunch paths (must_prune)
        for i in 20..35 {
            paths.insert(ip_addr(i), path_state_unusable());
        }

        prune_non_relay_paths(&mut paths);

        // All failed holepunch paths should be pruned
        assert_eq!(20, paths.len());
        for i in 0..20 {
            assert!(paths.contains_key(&ip_addr(i)));
        }
        for i in 20..35 {
            assert!(!paths.contains_key(&ip_addr(i)));
        }
    }

    #[test]
    fn test_prune_keeps_most_recent_inactive() {
        let mut paths = HashMap::default();
        let now = Instant::now();

        // Add 15 active paths
        for i in 0..15 {
            paths.insert(ip_addr(i), PathState::default());
        }

        // Add 20 inactive paths with different abandon times
        // Ports 15-34, with port 34 being most recently abandoned
        for i in 0..20 {
            let abandoned_time = now - Duration::from_secs((20 - i) as u64);
            paths.insert(ip_addr(15 + i as u16), path_state_inactive(abandoned_time));
        }

        assert_eq!(35, paths.len());
        prune_non_relay_paths(&mut paths);

        // Should keep 15 active + 10 most recently abandoned
        assert_eq!(25, paths.len());

        // Active paths should remain
        for i in 0..15 {
            assert!(paths.contains_key(&ip_addr(i)));
        }

        // Most recently abandoned (ports 25-34) should remain
        for i in 25..35 {
            assert!(paths.contains_key(&ip_addr(i)), "port {} should be kept", i);
        }

        // Oldest abandoned (ports 15-24) should be pruned
        for i in 15..25 {
            assert!(
                !paths.contains_key(&ip_addr(i)),
                "port {} should be pruned",
                i
            );
        }
    }

    #[test]
    fn test_prune_keeps_each_inactive_path_up_to_the_max() {
        let now = Instant::now();
        for closed in [
            1,
            MAX_INACTIVE_NON_RELAY_PATHS,
            MAX_INACTIVE_NON_RELAY_PATHS + 2,
        ] {
            let mut paths = HashMap::default();
            for i in 0..MAX_NON_RELAY_PATHS {
                paths.insert(ip_addr(i as u16), PathState::default());
            }
            for i in 0..closed {
                let closed_at = now - Duration::from_secs(i as u64);
                paths.insert(ip_addr(1000 + i as u16), path_state_inactive(closed_at));
            }

            prune_non_relay_paths(&mut paths);

            let kept = (0..closed)
                .filter(|i| paths.contains_key(&ip_addr(1000 + *i as u16)))
                .collect::<Vec<_>>();
            let newest = (0..closed.min(MAX_INACTIVE_NON_RELAY_PATHS)).collect::<Vec<_>>();
            assert_eq!(newest, kept, "of {closed} closed paths");
        }
    }

    #[test]
    fn test_prune_mixed_must_and_can_prune() {
        let mut paths = HashMap::default();
        let now = Instant::now();

        // Add 15 active paths
        for i in 0..15 {
            paths.insert(ip_addr(i), PathState::default());
        }

        // Add 5 failed holepunch paths
        for i in 15..20 {
            paths.insert(ip_addr(i), path_state_unusable());
        }

        // Add 15 usable but abandoned paths
        for i in 0..15 {
            let abandoned_time = now - Duration::from_secs((15 - i) as u64);
            paths.insert(ip_addr(20 + i as u16), path_state_inactive(abandoned_time));
        }

        assert_eq!(35, paths.len());
        prune_non_relay_paths(&mut paths);

        // Remove all failed paths -> down to 30
        // Keep MAX_INACTIVE_NON_RELAY_PATHS, eg remove 5 usable but abandoned paths -> down to 25
        assert_eq!(25, paths.len());

        // Active paths should remain
        for i in 0..15 {
            assert!(paths.contains_key(&ip_addr(i)));
        }

        // Failed holepunch should be pruned
        for i in 15..20 {
            assert!(!paths.contains_key(&ip_addr(i)));
        }

        // Most recently abandoned (ports 25-34) should remain
        for i in 25..35 {
            assert!(paths.contains_key(&ip_addr(i)), "port {} should be kept", i);
        }
    }

    #[test]
    fn test_prune_relay_paths_not_counted() {
        let mut paths = HashMap::default();

        // Add 25 IP paths (under MAX_NON_RELAY_PATHS)
        for i in 0..25 {
            paths.insert(ip_addr(i), path_state_unusable());
        }

        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let relay_url: RelayUrl = url::Url::parse("https://localhost")
            .expect("should be valid url")
            .into();
        // Add 10 relay addresses
        for _ in 0..10 {
            let id = SecretKey::from_bytes(&rng.random()).public();
            let relay_addr = transports::Addr::Relay(relay_url.clone(), id);
            paths.insert(relay_addr, PathState::default());
        }

        assert_eq!(35, paths.len()); // 25 IP + 10 relay
        prune_non_relay_paths(&mut paths);

        // Should not prune since non-relay paths < MAX_NON_RELAY_PATHS
        assert_eq!(35, paths.len());
    }

    #[test]
    fn test_prune_preserves_never_dialed() {
        let mut paths = HashMap::default();

        // Add 20 never-dialed paths (PathStatus::Unknown)
        for i in 0..20 {
            paths.insert(ip_addr(i), PathState::default());
        }

        // Add 15 failed paths to trigger pruning
        for i in 20..35 {
            paths.insert(ip_addr(i), path_state_unusable());
        }

        prune_non_relay_paths(&mut paths);

        // Never-dialed paths should be preserved
        for i in 0..20 {
            assert!(paths.contains_key(&ip_addr(i)));
        }
    }

    #[test]
    fn test_prune_all_paths_failed() {
        let mut paths = HashMap::default();

        // Add 40 failed holepunch paths (all paths have failed)
        for i in 0..40 {
            paths.insert(ip_addr(i), path_state_unusable());
        }

        assert_eq!(40, paths.len());
        prune_non_relay_paths(&mut paths);

        // Should keep MAX_NON_RELAY_PATHS instead of pruning everything
        // This prevents catastrophic loss of all path information
        assert_eq!(
            MAX_NON_RELAY_PATHS,
            paths.len(),
            "should keep MAX_NON_RELAY_PATHS when all paths failed"
        );
    }

    #[test]
    fn test_untried_paths_are_bounded() {
        let mut state = RemotePathState::new(Default::default());

        for i in 0..100 {
            state.insert_multiple([ip_addr(i)].into_iter(), Source::App);
        }

        assert_eq!(MAX_UNTRIED_IP_PATHS, state.paths.len());
        assert!(
            state.paths.contains_key(&ip_addr(99)),
            "the address that came last should be kept"
        );
    }

    #[test]
    fn test_prune_untried_keeps_open_and_most_recently_named() {
        let mut state = RemotePathState::new(Default::default());
        let open = ip_addr(1000);
        let named_again = ip_addr(1001);
        state.insert_open_path(open.clone(), Source::Connection);
        state.insert_multiple([named_again.clone()].into_iter(), Source::App);

        for i in 0..100 {
            state.insert_multiple([ip_addr(i), named_again.clone()].into_iter(), Source::App);
        }

        assert!(state.paths.contains_key(&open), "an open path is kept");
        assert!(
            state.paths.contains_key(&named_again),
            "an address that is named again is not old"
        );
    }

    fn lookup(name: &str) -> Source {
        Source::AddressLookup {
            name: name.to_string(),
        }
    }

    fn custom_addr(i: u16) -> transports::Addr {
        transports::Addr::Custom(CustomAddr::from_parts(7, &i.to_be_bytes()))
    }

    /// Whatever a second source names later, and how much of it, an address of the first one stays.
    #[test]
    fn test_prune_untried_keeps_the_address_of_another_source() {
        let sources = [Source::App, lookup("book"), lookup("gossip")];
        for first in &sources {
            for second in sources.iter().filter(|second| *second != first) {
                for addr in [ip_addr(9), custom_addr(9)] {
                    let mut state = RemotePathState::new(Default::default());
                    state.insert_multiple([addr.clone()].into_iter(), first.clone());

                    state.insert_multiple((1000..1100).map(ip_addr), second.clone());
                    state.insert_multiple((1000..1100).map(custom_addr), second.clone());

                    assert!(
                        state.paths.contains_key(&addr),
                        "{second} pushed out {addr:?} of {first}"
                    );
                    assert_eq!(
                        1 + MAX_UNTRIED_IP_PATHS + MAX_UNTRIED_CUSTOM_PATHS,
                        state.paths.len()
                    );
                }
            }
        }
    }

    #[test]
    fn test_prune_untried_keeps_an_address_while_a_source_keeps_it() {
        let mut state = RemotePathState::new(Default::default());
        let named_by_both = ip_addr(9);
        for source in [Source::App, lookup("book")] {
            state.insert_multiple([named_by_both.clone()].into_iter(), source);
        }

        state.insert_multiple((1000..1100).map(ip_addr), Source::App);
        assert!(
            state.paths.contains_key(&named_by_both),
            "the book keeps it"
        );

        state.insert_multiple((2000..2100).map(ip_addr), lookup("book"));
        assert!(!state.paths.contains_key(&named_by_both), "nobody keeps it");
    }

    /// The max of a source holds in a table of any size.
    #[test]
    fn test_prune_untried_in_a_small_table() {
        let mut state = RemotePathState::new(Default::default());

        state.insert_multiple((0..9).map(custom_addr), Source::App);

        assert_eq!(MAX_UNTRIED_CUSTOM_PATHS, state.paths.len());
    }

    /// The order of the addresses in one source is the order in which that source named them. A second
    /// source that names one of them again does not change it.
    #[test]
    fn test_prune_untried_ranks_by_the_time_of_the_source() {
        let max = MAX_UNTRIED_IP_PATHS as u16;
        let mut state = RemotePathState::new(Default::default());
        for i in 0..max {
            state.insert_multiple([ip_addr(i)].into_iter(), lookup("book"));
        }
        state.insert_multiple([ip_addr(0)].into_iter(), lookup("gossip"));

        state.insert_multiple([ip_addr(max)].into_iter(), lookup("book"));
        for i in 0..=max {
            assert!(state.paths.contains_key(&ip_addr(i)), "{i} has a source");
        }

        state.insert_multiple((1000..1100).map(ip_addr), lookup("gossip"));
        assert!(!state.paths.contains_key(&ip_addr(0)), "nobody keeps it");
        for i in 1..=max {
            assert!(state.paths.contains_key(&ip_addr(i)), "the book keeps {i}");
        }
    }

    /// One call gives all its addresses the same time, so the address decides which of them stay. An
    /// address of one kind takes no place of the other kind.
    #[test]
    fn test_prune_untried_of_one_call_keeps_the_lowest_of_each_kind() {
        let mut state = RemotePathState::new(Default::default());

        let ips = (0..100).rev().map(ip_addr);
        let customs = (0..100).rev().map(custom_addr);
        state.insert_multiple(ips.chain(customs), Source::App);

        let mut kept: Vec<_> = state.paths.keys().cloned().collect();
        kept.sort();
        let mut expected: Vec<_> = (0..MAX_UNTRIED_IP_PATHS as u16)
            .map(ip_addr)
            .chain((0..MAX_UNTRIED_CUSTOM_PATHS as u16).map(custom_addr))
            .collect();
        expected.sort();
        assert_eq!(expected, kept);
    }

    /// A path that was open and is closed now has its own max. It takes no place of an untried one.
    #[test]
    fn test_prune_counts_a_closed_path_as_closed() {
        let mut state = RemotePathState::new(Default::default());
        for i in 0..20 {
            state.insert_multiple([ip_addr(i)].into_iter(), Source::App);
            state.insert_open_path(ip_addr(i), Source::Connection);
            state.abandoned_path(&ip_addr(i));
        }

        state.insert_multiple((1000..1100).map(ip_addr), Source::App);

        let closed = |state: &&PathState| matches!(state.status, PathStatus::Inactive(_));
        let closed = state.paths.values().filter(closed).count();
        assert_eq!(MAX_INACTIVE_NON_RELAY_PATHS, closed);
        assert_eq!(MAX_UNTRIED_IP_PATHS, state.paths.len() - closed);
    }

    fn relay_addr(i: usize) -> transports::Addr {
        let id = SecretKey::from_bytes(&[1; 32]).public();
        let url: RelayUrl = format!("https://relay-{i}.example")
            .parse()
            .expect("valid url");
        transports::Addr::Relay(url, id)
    }

    #[test]
    fn test_relay_paths_that_are_not_open_are_bounded() {
        let mut state = RemotePathState::new(Default::default());
        let open = relay_addr(1000);
        state.insert_open_path(open.clone(), Source::Connection);
        let closed = relay_addr(1001);
        state.insert_open_path(closed.clone(), Source::Connection);
        state.abandoned_path(&closed);
        let in_the_book = relay_addr(1002);
        state.insert_multiple([in_the_book.clone()].into_iter(), lookup("book"));

        for i in 0..100 {
            state.insert_multiple([relay_addr(i)].into_iter(), Source::App);
        }

        assert_eq!(3 + MAX_NOT_OPEN_RELAY_PATHS, state.paths.len());
        for (addr, what) in [
            (open, "an open path"),
            (closed, "the closed path of a connection"),
            (in_the_book, "the relay that another source named"),
        ] {
            assert!(state.paths.contains_key(&addr), "{what} is kept");
        }
        for i in 100 - MAX_NOT_OPEN_RELAY_PATHS..100 {
            assert!(
                state.paths.contains_key(&relay_addr(i)),
                "relay {i} is kept"
            );
        }
    }

    #[test]
    fn test_closed_and_failed_relay_paths_are_bounded() {
        let mut state = RemotePathState::new(Default::default());
        for i in 0..20 {
            state.insert_open_path(relay_addr(i), Source::Connection);
            state.abandoned_path(&relay_addr(i));
        }
        for i in 100..120 {
            state.insert_multiple([relay_addr(i)].into_iter(), Source::App);
            state.abandoned_path(&relay_addr(i));
        }

        let max = MAX_NOT_OPEN_RELAY_PATHS;
        let of_status = |wanted: fn(&PathStatus) -> bool| {
            let states = state.paths.values();
            states.filter(|state| wanted(&state.status)).count()
        };
        let closed = of_status(|status| matches!(status, PathStatus::Inactive(_)));
        let failed = of_status(|status| matches!(status, PathStatus::Unusable));
        assert_eq!((max, max), (closed, failed));
    }

    #[test]
    fn test_insert_open_path() {
        let mut state = RemotePathState::new(Default::default());
        let addr = ip_addr(1000);
        let source = Source::Connection;

        assert!(state.is_empty());

        state.insert_open_path(addr.clone(), source.clone());

        assert!(!state.is_empty());
        assert!(state.paths.contains_key(&addr));
        let path = &state.paths[&addr];
        assert!(matches!(path.status, PathStatus::Open));
        assert_eq!(path.sources.len(), 1);
        assert!(path.sources.contains_key(&source));
    }

    #[test]
    fn test_abandoned_path() {
        let metrics = Arc::new(SocketMetrics::default());
        let mut state = RemotePathState::new(metrics.clone());

        // Test: Open goes to Inactive
        let addr_open = ip_addr(1000);
        state.insert_open_path(addr_open.clone(), Source::Connection);
        assert!(matches!(state.paths[&addr_open].status, PathStatus::Open));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);

        state.abandoned_path(&addr_open);
        assert!(matches!(
            state.paths[&addr_open].status,
            PathStatus::Inactive(_)
        ));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);

        // Test: Inactive stays Inactive
        state.abandoned_path(&addr_open);
        assert!(matches!(
            state.paths[&addr_open].status,
            PathStatus::Inactive(_)
        ));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);

        // Test: Unknown goes to Unusable
        let addr_unknown = ip_addr(2000);
        state.insert_multiple([addr_unknown.clone()].into_iter(), Source::Connection);
        assert!(matches!(
            state.paths[&addr_unknown].status,
            PathStatus::Unknown
        ));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);

        state.abandoned_path(&addr_unknown);
        assert!(matches!(
            state.paths[&addr_unknown].status,
            PathStatus::Unusable
        ));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);

        // Test: Unusable stays Unusable
        state.abandoned_path(&addr_unknown);
        assert!(matches!(
            state.paths[&addr_unknown].status,
            PathStatus::Unusable
        ));
        assert_eq!(metrics.transport_ip_paths_added.get(), 1);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);

        // Test: Unusable can go to open
        state.insert_open_path(addr_unknown.clone(), Source::Connection);
        assert!(matches!(
            state.paths[&addr_unknown].status,
            PathStatus::Open
        ));
        assert_eq!(metrics.transport_ip_paths_added.get(), 2);
        assert_eq!(metrics.transport_ip_paths_removed.get(), 1);
    }

    /// An empty `insert_multiple` must not drain pending resolve requests.
    ///
    /// This reproduces the race where multiple concurrent `connect_with_opts`
    /// calls send `ResolveRemote` messages with empty addrs. The first pushes
    /// a tx, then the second's `insert_multiple([])` used to drain that tx
    /// with `NoResults { errors: [] }`, even though an address lookup was
    /// still in flight and would shortly have resolved it.
    #[test]
    fn empty_insert_does_not_drain_pending() {
        let metrics = Arc::new(SocketMetrics::default());
        let mut state = RemotePathState::new(metrics);

        let (tx, mut rx) = oneshot::channel();
        state.resolve_remote(tx);

        // Second concurrent resolve arrives with empty addrs (no app-provided
        // addresses) while address lookup is still running.
        state.insert_multiple(std::iter::empty(), Source::App);

        assert!(
            rx.try_recv().is_err(),
            "pending tx must stay pending while paths are empty and lookup is in flight"
        );

        // When real addresses arrive, the tx resolves Ok.
        state.insert_multiple([ip_addr(4242)].into_iter(), Source::App);
        let resolved = rx.try_recv().expect("tx should have been woken");
        assert!(resolved.is_ok(), "expected Ok once a path was added");
    }

    /// `address_lookup_finished(Ok(()))` drains pending requests with `NoResults` when no paths are known.
    ///
    /// This is the "lookup done but nothing was found" signal and it must
    /// still reach callers.
    #[test]
    fn address_lookup_finished_empty_emits_no_results() {
        let metrics = Arc::new(SocketMetrics::default());
        let mut state = RemotePathState::new(metrics);

        let (tx, mut rx) = oneshot::channel();
        state.resolve_remote(tx);

        state.address_lookup_finished(Ok(()));

        let resolved = rx.try_recv().expect("tx should have been woken");
        assert!(matches!(
            resolved,
            Err(AddressLookupFailed::NoResults { .. })
        ));
    }

    #[test]
    fn a_named_custom_address_wins_over_a_later_one_of_a_lookup() {
        let mut state = RemotePathState::new(Default::default());
        let custom = |n| transports::Addr::Custom(iroh_base::CustomAddr::from_parts(1, &[n]));
        state.insert_multiple([custom(1)].into_iter(), Source::App);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let lookup = Source::AddressLookup {
            name: "late".to_string(),
        };
        state.insert_multiple([custom(2)].into_iter(), lookup);
        assert_eq!(state.latest_custom_addrs(), vec![&custom(1)]);
    }
}
