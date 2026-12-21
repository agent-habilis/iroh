//! In-memory test transport for testing.
//!
//! This module provides [`TestNetwork`] and [`TestTransport`] for testing
//! using in-memory channels instead of real network transports.

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
    task::Poll,
};

use bytes::Bytes;
use iroh_base::{CustomAddr, EndpointId, TransportAddr};
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::info;

use crate::{
    address_lookup::{AddressLookup, EndpointData, EndpointInfo, Item},
    endpoint::{
        Builder,
        presets::Preset,
        transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit},
    },
};

/// The transport ID used by [`TestNetwork`].
///
/// See `TRANSPORTS.md` for the registry of transport IDs.
pub const TEST_TRANSPORT_ID: u64 = 0x20;

/// An outgoing packet that can be sent across channels.
#[derive(Debug, Clone)]
pub(crate) struct Packet {
    pub(crate) data: Bytes,
    pub(crate) from: CustomAddr,
    pub(crate) to: CustomAddr,
}

/// A test transport for use with [`TestNetwork`].
///
/// Implements [`CustomTransport`] and [`CustomEndpoint`] for testing.
#[derive(Debug, Clone)]
pub struct TestTransport {
    id: EndpointId,
    id_watchable: n0_watcher::Watchable<Vec<CustomAddr>>,
    network: TestNetwork,
}

impl Preset for Arc<TestTransport> {
    /// Configures the builder with this transport and the network's address lookup.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let network = TestNetwork::new();
    /// let transport = network.create_transport(secret_key.public())?;
    /// let ep = Endpoint::builder()
    ///     .secret_key(secret_key)
    ///     .preset(transport)
    ///     .bind()
    ///     .await?;
    /// ```
    fn apply(self, builder: Builder) -> Builder {
        builder
            .add_custom_transport(self.clone())
            .address_lookup(self.network.address_lookup())
    }
}

/// A simulated network for testing custom transports.
///
/// This allows creating multiple [`TestTransport`] instances that can communicate
/// with each other through in-memory channels.
///
/// # Example
///
/// ```ignore
/// use iroh::test_utils::custom_transport::TestNetwork;
///
/// let network = TestNetwork::new();
/// let transport1 = network.create_transport(endpoint_id1)?;
/// let transport2 = network.create_transport(endpoint_id2)?;
/// // transport1 and transport2 can now communicate via the network
/// ```
#[derive(Debug, Clone, Default)]
pub struct TestNetwork {
    inner: Arc<Mutex<TestNetworkInner>>,
    transport_id: Option<u64>,
}

impl TestNetwork {
    /// Creates a new empty test network.
    pub fn new() -> Self {
        Self::default()
    }

    /// A network whose transports have this id, for a test with 2 custom transports.
    #[cfg(test)]
    pub(crate) fn with_transport_id(id: u64) -> Self {
        Self {
            transport_id: Some(id),
            ..Default::default()
        }
    }

    fn transport_id(&self) -> u64 {
        self.transport_id.unwrap_or(TEST_TRANSPORT_ID)
    }

    fn custom_addr(&self, endpoint: EndpointId) -> CustomAddr {
        CustomAddr::from((self.transport_id(), &endpoint.as_bytes()[..]))
    }

    /// Creates an address lookup service for this network.
    pub fn address_lookup(&self) -> impl AddressLookup {
        TestAddrLookup {
            network: self.clone(),
        }
    }

    /// Creates a new test transport for the given endpoint ID.
    ///
    /// Returns an error if the ID already exists in the network.
    pub fn create_transport(&self, id: EndpointId) -> io::Result<Arc<TestTransport>> {
        let id_custom = self.custom_addr(id);
        let mut guard = self.inner.lock().expect("poisoned");
        if guard.channels.contains_key(&id) {
            return Err(io::Error::other("endpoint ID already exists in network"));
        }
        guard.channels.insert(id, mpsc::channel(256));
        drop(guard);
        Ok(Arc::new(TestTransport {
            id_watchable: n0_watcher::Watchable::new(vec![id_custom]),
            network: self.clone(),
            id,
        }))
    }
}

#[derive(Debug)]
struct TestAddrLookup {
    network: TestNetwork,
}

#[derive(Debug, Default)]
struct TestNetworkInner {
    channels: BTreeMap<EndpointId, (mpsc::Sender<Packet>, mpsc::Receiver<Packet>)>,
}

impl AddressLookup for TestAddrLookup {
    fn publish(&self, _data: &EndpointData) {}

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<n0_future::stream::Boxed<Result<Item, crate::address_lookup::Error>>> {
        if self
            .network
            .inner
            .lock()
            .expect("poisoned")
            .channels
            .contains_key(&endpoint_id)
        {
            Some(Box::pin(n0_future::stream::once(Ok(Item::new(
                EndpointInfo {
                    endpoint_id,
                    data: EndpointData::from_iter([TransportAddr::Custom(CustomAddr::from_parts(
                        self.network.transport_id(),
                        endpoint_id.as_bytes(),
                    ))]),
                },
                "test discovery",
                None,
            )))))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
struct TestSender {
    id: EndpointId,
    network: TestNetwork,
}

/// Converts an endpoint ID to a custom address for this test transport.
pub fn to_custom_addr(endpoint: EndpointId) -> CustomAddr {
    CustomAddr::from((TEST_TRANSPORT_ID, &endpoint.as_bytes()[..]))
}

fn try_parse_custom_addr(addr: &CustomAddr, transport_id: u64) -> io::Result<EndpointId> {
    if addr.id() != transport_id {
        return Err(io::Error::other("unexpected transport id"));
    }
    // 1 more byte names a second route to the same endpoint
    let key_bytes: &[u8; 32] = addr
        .data()
        .get(..32)
        .filter(|_| addr.data().len() <= 33)
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| io::Error::other("wrong key length"))?;
    EndpointId::from_bytes(key_bytes).map_err(|_| io::Error::other("KeyParseError"))
}

impl TestSender {
    fn send_sync(&self, dst: &CustomAddr, packets: Vec<Packet>) -> io::Result<()> {
        let to_id = try_parse_custom_addr(dst, self.network.transport_id())?;
        let guard = self.network.inner.lock().expect("poisoned");
        let (s, _) = guard
            .channels
            .get(&to_id)
            .ok_or_else(|| io::Error::other("Unknown endpoint"))?;
        for packet in packets {
            let len = packet.data.len();
            match s.try_send(packet) {
                Ok(_) => info!(
                    "send {} -> {}: sent {} bytes",
                    self.id.fmt_short(),
                    to_id.fmt_short(),
                    len
                ),
                Err(TrySendError::Full(_)) => info!(
                    "send {} -> {}: dropped {} bytes",
                    self.id.fmt_short(),
                    to_id.fmt_short(),
                    len
                ),
                Err(TrySendError::Closed(_)) => return Err(io::Error::other("channel closed")),
            }
        }
        Ok(())
    }

    fn split(
        &self,
        transmit: &Transmit,
        to: &CustomAddr,
        src: Option<&CustomAddr>,
    ) -> impl Iterator<Item = Packet> {
        // a reply leaves from the route that the peer dialed
        let from = src
            .cloned()
            .unwrap_or_else(|| self.network.custom_addr(self.id));
        let to = to.clone();
        let segment_size = transmit.segment_size.unwrap_or(transmit.contents.len());
        transmit
            .contents
            .chunks(segment_size)
            .map(move |slice| Packet {
                from: from.clone(),
                to: to.clone(),
                data: Bytes::copy_from_slice(slice),
            })
    }
}

impl CustomSender for TestSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == self.network.transport_id()
    }

    fn poll_send(
        &self,
        _cx: &mut std::task::Context,
        dst: &CustomAddr,
        src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let packets = self.split(transmit, dst, src).collect();
        Poll::Ready(self.send_sync(dst, packets))
    }
}

impl CustomTransport for TestTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        Ok(Box::new(self.clone()))
    }
}

impl CustomEndpoint for TestTransport {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.id_watchable.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(TestSender {
            id: self.id,
            network: self.network.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(bufs.len(), metas.len(), "non matching bufs & metas");
        assert_eq!(
            bufs.len(),
            recv_infos.len(),
            "non matching bufs & recv_infos"
        );
        let n = bufs.len();
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut guard = self.network.inner.lock().expect("poisoned");
        let Some((_, r)) = guard.channels.get_mut(&self.id) else {
            info!("me: {} not found in channels", self.id.fmt_short());
            return Poll::Ready(Ok(0));
        };
        let mut packets = Vec::new();
        match r.poll_recv_many(cx, &mut packets, n) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(0) => return Poll::Ready(Err(io::Error::other("channel closed"))),
            Poll::Ready(n) => n,
        };
        let mut count = 0;
        for (i, packet) in packets.into_iter().enumerate() {
            let meta = &mut metas[i];
            let buf = &mut bufs[i];
            let recv_info = &mut recv_infos[i];
            if buf.len() < packet.data.len() {
                break;
            }
            let from = try_parse_custom_addr(&packet.from, self.network.transport_id())
                .expect("valid custom addr");
            info!(
                "recv {} -> {}: copying {} bytes",
                from.fmt_short(),
                self.id.fmt_short(),
                packet.data.len()
            );
            buf[..packet.data.len()].copy_from_slice(&packet.data);
            *recv_info = RecvInfo::new(packet.from, Some(packet.to));
            meta.len = packet.data.len();
            meta.stride = packet.data.len();
            count += 1;
        }
        if count > 0 {
            info!("recv {}: filled {count} slots", self.id.fmt_short());
            Poll::Ready(Ok(count))
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    use iroh_relay::RelayMap;
    use n0_error::{Result, StdResultExt};
    use n0_tracing_test::traced_test;

    use super::*;
    use crate::{
        Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr,
        endpoint::{Builder, Connection, PathId, presets, transports::AddrKind},
        protocol::{AcceptError, ProtocolHandler, Router},
        socket::biased_rtt_path_selector::{BiasedRttPathSelector, TransportBias},
        test_utils::run_relay_server,
    };

    const ECHO_ALPN: &[u8] = b"test/echo";

    #[derive(Debug, Clone)]
    struct Echo;

    impl ProtocolHandler for Echo {
        async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                tokio::io::copy(&mut recv, &mut send).await?;
                send.finish()?;
            }
            Ok(())
        }
    }

    /// Configuration for endpoint builder.
    #[derive(Clone, Default)]
    struct EndpointConfig {
        custom_bias: Option<TransportBias>,
        keep_ip: bool,
        relay_map: Option<RelayMap>,
    }

    impl EndpointConfig {
        fn with_custom_bias(mut self, bias: TransportBias) -> Self {
            self.custom_bias = Some(bias);
            self
        }

        fn with_ip(mut self) -> Self {
            self.keep_ip = true;
            self
        }

        fn with_relay(mut self, relay_map: RelayMap) -> Self {
            self.relay_map = Some(relay_map);
            self
        }
    }

    /// Creates a basic endpoint builder with the given secret key and custom transport.
    fn endpoint_builder(
        secret_key: SecretKey,
        transport: Arc<TestTransport>,
        config: EndpointConfig,
    ) -> Builder {
        let relay_mode = match config.relay_map {
            Some(map) => RelayMode::Custom(map),
            None => RelayMode::Disabled,
        };
        let mut builder = Endpoint::builder(presets::N0)
            .secret_key(secret_key)
            .relay_mode(relay_mode)
            .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
            .add_custom_transport(transport);
        if let Some(bias) = config.custom_bias {
            builder = builder.path_selector(Arc::new(
                BiasedRttPathSelector::default()
                    .with_bias(AddrKind::Custom(TEST_TRANSPORT_ID), bias),
            ));
        }
        if !config.keep_ip {
            builder = builder.clear_ip_transports();
        }
        builder
    }

    /// Creates an address with both IP (from endpoint) and custom transport addresses.
    fn mixed_addr(ep: &Endpoint, endpoint_id: EndpointId) -> EndpointAddr {
        let ep_addr = ep.addr();
        let custom_addr = to_custom_addr(endpoint_id);
        EndpointAddr::from_parts(
            endpoint_id,
            ep_addr
                .addrs
                .iter()
                .cloned()
                .chain(std::iter::once(TransportAddr::Custom(custom_addr))),
        )
    }

    /// Creates an address with only the custom transport address.
    fn custom_only_addr(endpoint_id: EndpointId) -> EndpointAddr {
        EndpointAddr::from_parts(
            endpoint_id,
            std::iter::once(TransportAddr::Custom(to_custom_addr(endpoint_id))),
        )
    }

    /// Returns true if the selected path is the custom transport.
    fn is_custom_selected(conn: &crate::endpoint::Connection) -> bool {
        let paths = conn.paths();
        paths.iter().find(|p| p.is_selected()).is_some_and(
            |p| matches!(p.remote_addr(), TransportAddr::Custom(a) if a.id() == TEST_TRANSPORT_ID),
        )
    }

    /// Returns true if either
    /// - we have both IP and custom paths, and the selected path is IP.
    /// - we only have one path
    fn is_ip_selected_from_ip_and_custom(conn: &crate::endpoint::Connection) -> bool {
        let paths = conn.paths();
        let has_ip = paths.iter().any(|p| p.remote_addr().is_ip());
        let has_custom = paths.iter().any(|p| p.remote_addr().is_custom());
        if !has_ip || !has_custom {
            return true;
        }
        paths
            .iter()
            .any(|p| p.is_selected() && p.remote_addr().is_ip())
    }

    /// Returns true if the selected path is a relay transport.
    fn is_relay_selected(conn: &crate::endpoint::Connection) -> bool {
        let paths = conn.paths();
        paths
            .iter()
            .find(|p| p.is_selected())
            .is_some_and(|p| p.is_relay())
    }

    /// Verifies echo works over the connection.
    async fn verify_echo(conn: &crate::endpoint::Connection, msg: &[u8]) -> Result<()> {
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(msg).await.anyerr()?;
        send.finish().anyerr()?;
        let response = recv.read_to_end(100).await.anyerr()?;
        assert_eq!(response, msg);
        Ok(())
    }

    /// Test custom transport only - no IP, no relay, dial by custom address.
    #[tokio::test]
    #[traced_test]
    async fn test_custom_transport_only() -> Result<()> {
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();

        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;

        let ep1 = endpoint_builder(s1, t1, EndpointConfig::default())
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, EndpointConfig::default())
            .bind()
            .await?;
        let router = Router::builder(ep2).accept(ECHO_ALPN, Echo).spawn();

        let conn = ep1
            .connect(custom_only_addr(s2.public()), ECHO_ALPN)
            .await?;

        // Verify exactly one path exists and it's the custom transport
        let paths = conn.paths();
        assert_eq!(paths.len(), 1, "Expected exactly one path");
        assert!(
            is_custom_selected(&conn),
            "Custom transport should be selected"
        );

        verify_echo(&conn, b"custom only").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Test that custom transports can surface a local address per incoming packet.
    #[tokio::test]
    #[traced_test]
    async fn test_custom_transport_local_addr() -> Result<()> {
        use crate::endpoint::LocalTransportAddr;

        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();

        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;

        let ep1 = endpoint_builder(s1, t1, EndpointConfig::default())
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, EndpointConfig::default())
            .alpns(vec![ECHO_ALPN.to_vec()])
            .bind()
            .await?;

        let connect = tokio::spawn({
            let ep1 = ep1.clone();
            let dst = custom_only_addr(s2.public());
            async move { ep1.connect(dst, ECHO_ALPN).await }
        });

        let incoming = ep2.accept().await.expect("incoming");
        assert_eq!(
            incoming.local_addr(),
            LocalTransportAddr::Custom(Some(to_custom_addr(s2.public()))),
        );
        let _conn = incoming.accept().anyerr()?.await.anyerr()?;

        connect.await.anyerr()??;
        Ok(())
    }

    /// Test that custom transport is selected over IP when given an RTT advantage.
    #[tokio::test]
    #[traced_test]
    async fn test_custom_transport_wins_over_ip() -> Result<()> {
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();

        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;

        // Strong RTT advantage for custom transport
        let custom_bias = TransportBias::primary().with_rtt_advantage(Duration::from_secs(10));
        let config = EndpointConfig::default()
            .with_ip()
            .with_custom_bias(custom_bias);

        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let conn = ep1
            .connect(mixed_addr(&ep2, s2.public()), ECHO_ALPN)
            .await?;

        // Wait for paths to settle
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(
            is_custom_selected(&conn),
            "Custom transport should be selected with RTT advantage"
        );

        verify_echo(&conn, b"custom wins").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Test that IP is selected over custom transport when custom has an RTT disadvantage.
    #[tokio::test]
    #[traced_test]
    async fn test_ip_wins_over_custom() -> Result<()> {
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();

        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;

        // Strong RTT disadvantage for custom transport
        let custom_bias = TransportBias::primary().with_rtt_disadvantage(Duration::from_secs(10));
        let config = EndpointConfig::default()
            .with_ip()
            .with_custom_bias(custom_bias);

        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let conn = ep1
            .connect(mixed_addr(&ep2, s2.public()), ECHO_ALPN)
            .await?;

        // Wait for paths to settle
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(
            is_ip_selected_from_ip_and_custom(&conn),
            "IP transport should be selected when custom has RTT disadvantage"
        );

        verify_echo(&conn, b"ip wins").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Test that custom transport (primary) is selected over relay (backup).
    ///
    /// This test first connects using only the relay address, then reconnects with
    /// both relay and custom addresses to verify the custom transport (primary) wins
    /// over the relay (backup).
    #[tokio::test]
    #[traced_test]
    async fn test_custom_transport_wins_over_relay() -> Result<()> {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();

        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;

        // Custom transport is primary by default, relay is backup
        let config = EndpointConfig::default().with_relay(relay_map.clone());

        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;

        // Wait for relay connection to be established
        ep1.online().await;
        ep2.online().await;

        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        // Get all addresses including relay and custom
        let ep2_addr = ep2.addr();
        let custom_addr = to_custom_addr(s2.public());

        // Debug: print ep2 address to see what's available
        eprintln!("ep2 address: {:?}", ep2_addr);

        // Create address with both relay and custom
        let all_addrs = EndpointAddr::from_parts(
            s2.public(),
            ep2_addr
                .addrs
                .iter()
                .cloned()
                .chain(std::iter::once(TransportAddr::Custom(custom_addr))),
        );
        eprintln!("Connecting with all addresses: {:?}", all_addrs);

        // First, connect with relay-only to verify relay works
        let relay_addrs: Vec<_> = ep2_addr
            .addrs
            .iter()
            .filter(|a| matches!(a, TransportAddr::Relay(_)))
            .cloned()
            .collect();
        eprintln!("Relay addresses in ep2_addr: {:?}", relay_addrs);

        // If there are no relay addresses, skip the relay-first test
        if relay_addrs.is_empty() {
            eprintln!(
                "WARNING: No relay addresses found in ep2_addr, skipping relay-first connection test"
            );
        } else {
            // Connect with relay-only address first to verify relay works
            let relay_only_addr = EndpointAddr::from_parts(s2.public(), relay_addrs.into_iter());
            eprintln!("Connecting with relay-only address: {:?}", relay_only_addr);

            let conn = ep1.connect(relay_only_addr, ECHO_ALPN).await?;

            // Wait for relay path to be established
            tokio::time::sleep(Duration::from_millis(200)).await;

            // Debug: print paths after relay-only connect
            let paths = conn.paths();
            eprintln!("Paths after relay-only connect:");
            for path in paths.iter() {
                eprintln!(
                    "  {} selected={} rtt={:?}",
                    path.remote_addr(),
                    path.is_selected(),
                    path.rtt()
                );
            }

            // Verify relay is currently selected
            assert!(
                is_relay_selected(&conn),
                "Relay should be selected after connecting with relay-only address"
            );

            verify_echo(&conn, b"relay test").await?;
            conn.close(0u32.into(), b"done with relay test");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Now connect with all addresses (relay + custom)
        let conn = ep1.connect(all_addrs, ECHO_ALPN).await?;

        // Wait for paths to settle
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Debug: print all paths
        let paths = conn.paths();
        eprintln!("Paths after connecting with all addresses:");
        for path in paths.iter() {
            eprintln!(
                "  {} selected={} rtt={:?}",
                path.remote_addr(),
                path.is_selected(),
                path.rtt()
            );
        }

        // Custom (primary) should win over relay (backup)
        assert!(
            is_custom_selected(&conn),
            "Custom transport (primary) should be selected over relay (backup)"
        );

        verify_echo(&conn, b"custom wins over relay").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A custom transport that drops every packet until `open` is set, as a transport
    /// with no session yet does.
    #[derive(Debug)]
    struct Gate<T> {
        open: Arc<std::sync::atomic::AtomicBool>,
        dropped: Arc<std::sync::atomic::AtomicUsize>,
        targets: Arc<std::sync::Mutex<std::collections::BTreeSet<CustomAddr>>>,
        inner: T,
    }

    impl CustomTransport for Gate<Arc<TestTransport>> {
        fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
            Ok(Box::new(Gate {
                open: self.open.clone(),
                dropped: self.dropped.clone(),
                targets: self.targets.clone(),
                inner: self.inner.bind()?,
            }))
        }
    }

    impl CustomEndpoint for Gate<Box<dyn CustomEndpoint>> {
        fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
            self.inner.watch_local_addrs()
        }

        fn create_sender(&self) -> Arc<dyn CustomSender> {
            Arc::new(Gate {
                open: self.open.clone(),
                dropped: self.dropped.clone(),
                targets: self.targets.clone(),
                inner: self.inner.create_sender(),
            })
        }

        fn poll_recv(
            &mut self,
            cx: &mut std::task::Context,
            bufs: &mut [io::IoSliceMut<'_>],
            metas: &mut [noq_udp::RecvMeta],
            recv_infos: &mut [RecvInfo],
        ) -> std::task::Poll<io::Result<usize>> {
            self.inner.poll_recv(cx, bufs, metas, recv_infos)
        }
    }

    impl CustomSender for Gate<Arc<dyn CustomSender>> {
        fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
            self.inner.is_valid_send_addr(addr)
        }

        fn poll_send(
            &self,
            cx: &mut std::task::Context,
            dst: &CustomAddr,
            src: Option<&CustomAddr>,
            transmit: &Transmit<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.targets.lock().expect("targets").insert(dst.clone());
            if !self.open.load(std::sync::atomic::Ordering::SeqCst) {
                self.dropped
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return std::task::Poll::Ready(Ok(()));
            }
            self.inner.poll_send(cx, dst, src, transmit)
        }
    }

    async fn wait_for(secs: u64, mut done: impl FnMut() -> bool) -> bool {
        tokio::time::timeout(Duration::from_secs(secs), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok()
    }

    fn relay_and_custom(relay: &iroh_base::RelayUrl, id: EndpointId) -> EndpointAddr {
        EndpointAddr::from_parts(
            id,
            [
                TransportAddr::Relay(relay.clone()),
                TransportAddr::Custom(to_custom_addr(id)),
            ],
        )
    }

    /// A custom address that a second connect delivers must become a path of the
    /// connection that already runs over the relay.
    #[tokio::test]
    #[traced_test]
    async fn test_dials_to_a_dead_custom_address_do_not_end_the_path_ids() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            // A short idle timeout, so that an open that has one times out before the next dial.
            let transport_config = crate::endpoint::QuicTransportConfig::builder()
                .default_path_max_idle_timeout(Duration::from_secs(1))
                .initial_rtt(Duration::from_millis(10))
                .build();
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .transport_config(transport_config)
                    .add_custom_transport(Arc::new(Gate {
                        open: open.clone(),
                        dropped: dropped.clone(),
                        targets: Default::default(),
                        inner,
                    }))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        let ended = || conn.stats().frame_tx.path_abandon;
        for turn in 0..8 {
            // A change of the network of the host can come at any time, and it ends the
            // pending open. Force 1, so that the check below always meets it.
            if turn == 1 {
                let before = ended();
                ep1.inner().anyerr()?.force_network_change(true).await;
                ep2.inner().anyerr()?.force_network_change(true).await;
                assert!(wait_for(5, || ended() > before).await, "no network change");
            }
            let before = ended();
            ep1.inner()
                .anyerr()?
                .resolve_remote(relay_and_custom(&relay_url, s2.public()))
                .await
                .anyerr()?
                .anyerr()?;
            // Returns at once when the open of this dial ends. A pending open gives no
            // event, so the good case waits the whole time.
            wait_for(2, || ended() > before).await;
        }
        // An end uses a path id. The network change causes its own ends, no dial can cause them.
        logs_assert(|lines: &[&str]| {
            let ends = lines
                .iter()
                .filter(|l| l.ends_with("path event") && l.contains("Abandoned {"))
                .filter(|l| !l.contains("UnusableAfterNetworkChange"))
                .collect::<Vec<_>>();
            if ends.is_empty() {
                Ok(())
            } else {
                Err(format!("an open to a dead address ended: {ends:#?}"))
            }
        });
        open.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            wait_for(8, || is_custom_selected(&conn)).await,
            "{:?}",
            conn.paths()
        );

        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// 2 endpoints that reach each other over a relay and over a custom transport behind a gate.
    async fn gated_pair(
        relay_map: RelayMap,
        open: Arc<std::sync::atomic::AtomicBool>,
        [client, server]: [crate::endpoint::QuicTransportConfig; 2],
    ) -> Result<(
        Endpoint,
        Endpoint,
        SecretKey,
        Arc<std::sync::atomic::AtomicUsize>,
    )> {
        let network = TestNetwork::new();
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bind = |key: SecretKey, transport_config| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .transport_config(transport_config)
                    .add_custom_transport(Arc::new(Gate {
                        open: open.clone(),
                        dropped: dropped.clone(),
                        targets: Default::default(),
                        inner,
                    }))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate(), client)?.bind().await?;
        let ep2 = bind(s2.clone(), server)?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        Ok((ep1, ep2, s2, dropped))
    }

    fn custom_path_id(conn: &Connection) -> Option<PathId> {
        conn.paths()
            .iter()
            .find(|p| p.remote_addr().is_custom())
            .map(|p| p.id())
    }

    /// noq replaces the pending open after a network change. The replacement must wait for the
    /// transport as long as the first open did.
    #[tokio::test]
    #[traced_test]
    async fn test_a_pending_custom_open_survives_a_network_change() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // A short idle timeout, so that a replacement that has one ends before the gate opens.
        let config = || {
            crate::endpoint::QuicTransportConfig::builder()
                .default_path_max_idle_timeout(Duration::from_secs(1))
                .initial_rtt(Duration::from_millis(10))
                .build()
        };
        let (ep1, ep2, s2, dropped) =
            gated_pair(relay_map, open.clone(), [config(), config()]).await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(relay_and_custom(&relay_url, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(wait_for(5, || dropped.load(std::sync::atomic::Ordering::SeqCst) > 0).await);

        ep1.inner().anyerr()?.force_network_change(true).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        open.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            wait_for(5, || is_custom_selected(&conn)).await,
            "{:?}",
            conn.paths()
        );
        echo_within(&conn, b"after").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    struct CustomAndRelay {
        ep1: Endpoint,
        ep2: Endpoint,
        s2: SecretKey,
        conn: Connection,
        router: Router,
        relay_url: iroh_base::RelayUrl,
        open: Arc<std::sync::atomic::AtomicBool>,
        _relay: Box<dyn std::any::Any + Send>,
    }

    /// A connection with a selected custom path and a relay path.
    async fn custom_and_relay() -> Result<CustomAndRelay> {
        custom_and_relay_with(crate::endpoint::QuicTransportConfig::builder().build()).await
    }

    async fn custom_and_relay_with(
        client: crate::endpoint::QuicTransportConfig,
    ) -> Result<CustomAndRelay> {
        let (relay_map, relay_url, guard) = run_relay_server().await?;
        let open = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let server = crate::endpoint::QuicTransportConfig::builder().build();
        let (ep1, ep2, s2, _) = gated_pair(relay_map, open.clone(), [client, server]).await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let conn = ep1
            .connect(relay_and_custom(&relay_url, s2.public()), ECHO_ALPN)
            .await?;
        assert!(wait_for(5, || is_custom_selected(&conn)).await);
        let has_relay = || conn.paths().iter().any(|p| p.remote_addr().is_relay());
        assert!(wait_for(5, has_relay).await);
        Ok(CustomAndRelay {
            ep1,
            ep2,
            s2,
            conn,
            router,
            relay_url,
            open,
            _relay: Box::new(guard),
        })
    }

    /// The server can open no path: after it ends the custom one, the client opens it again.
    async fn custom_path_returns_after_a_server_network_change(is_major: bool) -> Result<()> {
        let pair = custom_and_relay().await?;
        let old = custom_path_id(&pair.conn);

        pair.ep2
            .inner()
            .anyerr()?
            .force_network_change(is_major)
            .await;

        let returned = || {
            custom_path_id(&pair.conn).is_some_and(|id| Some(id) != old)
                && is_custom_selected(&pair.conn)
        };
        assert!(wait_for(5, returned).await, "{:?}", pair.conn.paths());
        echo_within(&pair.conn, b"after").await?;
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_custom_path_returns_after_a_major_network_change_of_the_server() -> Result<()> {
        custom_path_returns_after_a_server_network_change(true).await
    }

    #[tokio::test]
    #[traced_test]
    async fn test_custom_path_returns_after_a_minor_network_change_of_the_server() -> Result<()> {
        custom_path_returns_after_a_server_network_change(false).await
    }

    /// Breaks the custom path 2 times, so that the reopen after the 2nd one waits 1 s.
    async fn break_custom_path_twice(pair: &CustomAndRelay) -> Result<()> {
        let old = custom_path_id(&pair.conn);
        pair.ep2.inner().anyerr()?.force_network_change(false).await;
        let returned = || custom_path_id(&pair.conn).is_some_and(|id| Some(id) != old);
        assert!(wait_for(5, returned).await, "{:?}", pair.conn.paths());
        pair.ep2.inner().anyerr()?.force_network_change(false).await;
        assert!(wait_for(5, || custom_path_id(&pair.conn).is_none()).await);
        Ok(())
    }

    /// The idle timeout of the path that a dial starts on stays armed when the address of
    /// that path is opened again. A path of a dead address ends for the timeout of its own side.
    #[tokio::test]
    #[traced_test]
    async fn test_the_dial_path_keeps_its_idle_timeout() -> Result<()> {
        let client = crate::endpoint::QuicTransportConfig::builder()
            .default_path_keep_alive_interval(Duration::from_millis(500))
            .default_path_max_idle_timeout(Duration::from_secs(2))
            .build();
        let pair = custom_and_relay_with(client).await?;
        let old = custom_path_id(&pair.conn);
        let server = pair.conn.remote_id().fmt_short().to_string();

        pair.open.store(false, std::sync::atomic::Ordering::SeqCst);
        let ended = || custom_path_id(&pair.conn) != old;
        assert!(wait_for(10, ended).await, "{:?}", pair.conn.paths());

        logs_assert(|lines: &[&str]| {
            let client_span = format!("RemoteStateActor{{remote={server}");
            if lines.iter().any(|l| {
                l.contains(&client_span)
                    && l.contains("reason: TimedOut")
                    && l.ends_with("path event")
            }) {
                Ok(())
            } else {
                Err("the client did not end the path for its own timeout".into())
            }
        });
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// An outage that the client sees first. It ends the path for its own timeout, and the
    /// server, which has a longer one, can open no path.
    #[tokio::test]
    #[traced_test]
    async fn test_custom_path_returns_after_the_client_timed_it_out() -> Result<()> {
        let client = crate::endpoint::QuicTransportConfig::builder()
            .default_path_keep_alive_interval(Duration::from_millis(500))
            .default_path_max_idle_timeout(Duration::from_secs(2))
            .build();
        let pair = custom_and_relay_with(client).await?;
        let old = custom_path_id(&pair.conn);
        let server = pair.conn.remote_id().fmt_short().to_string();

        pair.open.store(false, std::sync::atomic::Ordering::SeqCst);
        let ended = || custom_path_id(&pair.conn) != old;
        assert!(wait_for(10, ended).await, "{:?}", pair.conn.paths());
        pair.open.store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(
            wait_for(10, || is_custom_selected(&pair.conn)).await,
            "{:?}",
            pair.conn.paths()
        );
        logs_assert(|lines: &[&str]| {
            let client_span = format!("RemoteStateActor{{remote={server}");
            if lines.iter().any(|l| {
                l.contains(&client_span)
                    && l.contains("reason: TimedOut")
                    && l.ends_with("path event")
            }) {
                Ok(())
            } else {
                Err("the client did not end the path for its own timeout".into())
            }
        });
        echo_within(&pair.conn, b"after").await?;
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A custom address that is dead for 20 s, longer than the 10 challenges that fill the
    /// initial congestion window of an unvalidated path: its open must complete when the
    /// address works again.
    #[tokio::test]
    #[traced_test]
    async fn test_a_custom_open_that_waited_through_an_outage_completes() -> Result<()> {
        let client = crate::endpoint::QuicTransportConfig::builder()
            .default_path_keep_alive_interval(Duration::from_millis(500))
            .default_path_max_idle_timeout(Duration::from_secs(2))
            .build();
        let pair = custom_and_relay_with(client).await?;
        let old = custom_path_id(&pair.conn);

        pair.open.store(false, std::sync::atomic::Ordering::SeqCst);
        let ended = || custom_path_id(&pair.conn) != old;
        assert!(wait_for(10, ended).await, "{:?}", pair.conn.paths());
        tokio::time::sleep(Duration::from_secs(20)).await;
        pair.open.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            wait_for(15, || is_custom_selected(&pair.conn)).await,
            "{:?}",
            pair.conn.paths()
        );
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_a_removed_custom_address_is_not_opened_again() -> Result<()> {
        let pair = custom_and_relay().await?;
        break_custom_path_twice(&pair).await?;

        pair.ep1
            .remove_endpoint_addr(custom_only_addr(pair.s2.public()))
            .await;

        let opened = wait_for(2, || custom_path_id(&pair.conn).is_some()).await;
        assert!(!opened, "{:?}", pair.conn.paths());
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The reopen of an older address must not give up the pending open of a newer one.
    #[tokio::test]
    #[traced_test]
    async fn test_a_reopen_does_not_replace_a_newer_custom_address() -> Result<()> {
        let pair = custom_and_relay().await?;
        break_custom_path_twice(&pair).await?;
        let abandoned = pair.conn.stats().frame_tx.path_abandon;

        // Nothing answers on the newer address, so its open stays pending.
        let newer = EndpointAddr::from_parts(
            pair.s2.public(),
            [
                TransportAddr::Relay(pair.relay_url.clone()),
                TransportAddr::Custom(to_custom_addr(SecretKey::generate().public())),
            ],
        );
        pair.ep1
            .inner()
            .anyerr()?
            .resolve_remote(newer)
            .await
            .anyerr()?
            .anyerr()?;
        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(pair.conn.stats().frame_tx.path_abandon, abandoned);
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A peer that ends each new custom path at once.
    #[tokio::test]
    #[traced_test]
    async fn test_reopens_of_a_custom_path_that_keeps_breaking_are_limited() -> Result<()> {
        let pair = custom_and_relay().await?;
        info!("the path starts to break");
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            pair.ep2.inner().anyerr()?.force_network_change(false).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // At 0, 1 and 3 s.
        logs_assert(|lines: &[&str]| {
            let opens = lines
                .iter()
                .skip_while(|l| !l.contains("the path starts to break"))
                .filter(|l| l.contains("custom path opened"))
                .count();
            if opens <= 4 {
                Ok(())
            } else {
                Err(format!("{opens} opens in 5 s"))
            }
        });
        assert!(
            wait_for(10, || is_custom_selected(&pair.conn)).await,
            "{:?}",
            pair.conn.paths()
        );
        echo_within(&pair.conn, b"after").await?;
        pair.conn.close(0u32.into(), b"done");
        pair.router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_late_custom_address_becomes_a_path_of_a_relay_connection() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let config = EndpointConfig::default().with_relay(relay_map);
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        // no address lookup of the test network: it would give the custom address at once
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        assert!(!is_custom_selected(&held), "paths: {:?}", held.paths());

        let second = ep1
            .connect(relay_and_custom(&relay_url, s2.public()), ECHO_ALPN)
            .await?;
        assert!(
            wait_for(10, || is_custom_selected(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        second.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The custom transport has no session at the first dial. A dial made when the session
    /// exists must give the connection that already runs the custom path.
    #[tokio::test]
    #[traced_test]
    async fn test_custom_path_opens_when_the_transport_starts_to_work() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(Arc::new(Gate {
                        open: open.clone(),
                        dropped: dropped.clone(),
                        targets: Default::default(),
                        inner,
                    }))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let conn = ep1
            .connect(relay_and_custom(&relay_url, s2.public()), ECHO_ALPN)
            .await?;
        assert!(
            wait_for(10, || dropped.load(std::sync::atomic::Ordering::SeqCst) > 0).await,
            "no datagram of the first open reached the closed transport"
        );
        assert!(!is_custom_selected(&conn), "paths: {:?}", conn.paths());
        open.store(true, std::sync::atomic::Ordering::SeqCst);
        // the same address as before: the dial is what says that it can be used now
        let second = ep1
            .connect(relay_and_custom(&relay_url, s2.public()), ECHO_ALPN)
            .await?;
        assert!(
            wait_for(14, || is_custom_selected(&conn)).await,
            "paths: {:?}",
            conn.paths()
        );
        second.close(0u32.into(), b"done");
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Prefers IP while `ip_usable` is set. Once it is cleared, it prefers a custom
    /// path over the relay.
    #[derive(Debug)]
    struct IpUntilCut {
        ip_usable: Arc<std::sync::atomic::AtomicBool>,
    }

    impl crate::socket::remote_map::PathSelector for IpUntilCut {
        fn select(
            &self,
            ctx: &crate::socket::remote_map::PathSelectionContext<'_>,
        ) -> crate::socket::remote_map::PathSelection {
            let ip_usable = self.ip_usable.load(std::sync::atomic::Ordering::SeqCst);
            let rank = |path: &crate::socket::remote_map::PathSelectionData<'_>| {
                let tuple = path.network_path();
                if tuple.is_ip() {
                    if ip_usable { Some(0) } else { None }
                } else if matches!(tuple.remote(), crate::socket::transports::Addr::Custom(_)) {
                    Some(1)
                } else {
                    Some(2)
                }
            };
            let best = ctx
                .paths()
                .filter_map(|path| rank(&path).map(|rank| (rank, path)))
                .min_by_key(|(rank, _)| *rank)
                .map(|(_, path)| path);
            let mut selection = crate::socket::remote_map::PathSelection::none();
            if let Some(path) = best {
                selection.set(&path);
            }
            selection
        }
    }

    /// A custom address learned while an IP path is selected must be a path when the
    /// IP path stops being usable.
    #[tokio::test]
    #[traced_test]
    async fn test_late_custom_address_is_used_when_ip_is_lost() -> Result<()> {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ip_usable = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let config = EndpointConfig::default()
            .with_ip()
            .with_relay(relay_map.clone());
        let ep1 = endpoint_builder(s1, t1, config.clone())
            .path_selector(Arc::new(IpUntilCut {
                ip_usable: ip_usable.clone(),
            }))
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let ip_and_relay = EndpointAddr::from_parts(
            s2.public(),
            ep2.addr().addrs.iter().filter(|a| !a.is_custom()).cloned(),
        );
        let conn = ep1.connect(ip_and_relay, ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(mixed_addr(&ep2, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || conn
                .paths()
                .iter()
                .any(|p| p.remote_addr().is_custom()))
            .await,
            "the late custom address did not become a path: {:?}",
            conn.paths()
        );

        ip_usable.store(false, std::sync::atomic::Ordering::SeqCst);
        ep1.network_change().await;
        assert!(
            wait_for(10, || is_custom_selected(&conn)).await,
            "paths: {:?}",
            conn.paths()
        );
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A relay learned after a direct connection exists must become a path of it.
    #[tokio::test]
    #[traced_test]
    async fn test_late_relay_becomes_a_path_of_a_direct_connection() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let config = EndpointConfig::default().with_ip().with_relay(relay_map);
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let ip_only = EndpointAddr::from_parts(
            s2.public(),
            ep2.addr().addrs.iter().filter(|a| a.is_ip()).cloned(),
        );
        let conn = ep1.connect(ip_only, ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(EndpointAddr::new(s2.public()).with_relay_url(relay_url))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || conn
                .paths()
                .iter()
                .any(|p| p.remote_addr().is_relay()))
            .await,
            "paths: {:?}",
            conn.paths()
        );
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A custom path that a connection lost is not opened again on it while another
    /// connection still holds that path: the open fails and uses a path id for good.
    #[tokio::test]
    #[traced_test]
    async fn test_sessions_that_come_and_go_do_not_end_the_path_ids() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            let transport_config = crate::endpoint::QuicTransportConfig::builder()
                .default_path_max_idle_timeout(Duration::from_secs(1))
                .default_path_keep_alive_interval(Duration::from_millis(250))
                .build();
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .transport_config(transport_config)
                    .add_custom_transport(Arc::new(Gate {
                        open: open.clone(),
                        dropped: Default::default(),
                        targets: Default::default(),
                        inner,
                    }))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let first = ep1.connect(relay_only.clone(), ECHO_ALPN).await?;
        let second = ep1.connect(relay_only, ECHO_ALPN).await?;
        for session in 0..8 {
            open.store(true, std::sync::atomic::Ordering::SeqCst);
            ep1.inner()
                .anyerr()?
                .resolve_remote(relay_and_custom(&relay_url, s2.public()))
                .await
                .anyerr()?
                .anyerr()?;
            assert!(
                wait_for(10, || is_custom_selected(&first)
                    && is_custom_selected(&second))
                .await,
                "session {session}: {:?} {:?}",
                first.paths(),
                second.paths()
            );
            open.store(false, std::sync::atomic::Ordering::SeqCst);
            let custom = |conn: &crate::endpoint::Connection| {
                conn.paths().iter().any(|p| p.remote_addr().is_custom())
            };
            assert!(
                wait_for(10, || !custom(&first) && !custom(&second)).await,
                "session {session} did not end: {:?} {:?}",
                first.paths(),
                second.paths()
            );
        }
        first.close(0u32.into(), b"done");
        second.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Keeps the relay selected while a custom path exists, so that a new connection sends its
    /// Initial to the relay only.
    #[derive(Debug)]
    struct RelayFirst;

    impl crate::socket::remote_map::PathSelector for RelayFirst {
        fn select(
            &self,
            ctx: &crate::socket::remote_map::PathSelectionContext<'_>,
        ) -> crate::socket::remote_map::PathSelection {
            let mut selection = crate::socket::remote_map::PathSelection::none();
            if let Some(path) = ctx.paths().min_by_key(|path| {
                !matches!(
                    path.network_path().remote(),
                    crate::socket::transports::Addr::Relay(..)
                )
            }) {
                selection.set(&path);
            }
            selection
        }
    }

    /// A connection made after the custom address was learned, born on the relay, with a dial
    /// that names the relay only. `open` says whether the custom transport delivers.
    async fn new_relay_connection_after_a_learned_custom_address(
        relay_map: RelayMap,
        relay_url: iroh_base::RelayUrl,
        open: bool,
    ) -> Result<(
        Connection,
        Connection,
        Arc<std::sync::atomic::AtomicUsize>,
        Router,
        Endpoint,
    )> {
        let network = TestNetwork::new();
        let gate = Arc::new(std::sync::atomic::AtomicBool::new(open));
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(Arc::new(Gate {
                        open: gate.clone(),
                        dropped: dropped.clone(),
                        targets: Default::default(),
                        inner,
                    }))
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only.clone(), ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(relay_and_custom(&relay_url, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        // the queued opens of that dial are done: a later dial must get no path from them
        tokio::time::sleep(Duration::from_secs(2)).await;
        let second = ep1.connect(relay_only, ECHO_ALPN).await?;
        Ok((held, second, dropped, router, ep1))
    }

    fn has_custom_path(conn: &Connection) -> bool {
        conn.paths().iter().any(|p| p.remote_addr().is_custom())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_new_relay_connection_opens_a_known_custom_address() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let (held, second, _dropped, router, _ep1) =
            new_relay_connection_after_a_learned_custom_address(relay_map, relay_url, true).await?;
        assert!(
            wait_for(10, || has_custom_path(&second)).await,
            "paths: {:?}",
            second.paths()
        );
        second.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The cost of an address that nothing answers: the connection works, it loses no path id
    /// to it, and the challenges slow down.
    #[tokio::test]
    #[traced_test]
    async fn test_dead_custom_address_costs_a_new_connection_little() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let (held, second, dropped, router, ep1) =
            new_relay_connection_after_a_learned_custom_address(relay_map, relay_url, false)
                .await?;
        let sent = || dropped.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let before = sent();
        let start = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let count = sent() - before;
        // a busy machine stretches the sleep, so the limit follows the time that passed
        let elapsed = start.elapsed();
        println!("N2 datagrams to the dead address, 2 connections: {count} in {elapsed:?}");
        assert!(
            count as f64 <= 2.0 * elapsed.as_secs_f64(),
            "{count} datagrams in {elapsed:?}"
        );
        assert!(!has_custom_path(&second), "paths: {:?}", second.paths());
        // a network change gives up each custom path, so 1 abandon for each change is right
        let abandoned = second.stats().frame_tx.path_abandon;
        let dialer = format!("id={}", ep1.id().fmt_short());
        logs_assert(|lines: &[&str]| {
            let changes = lines
                .iter()
                .filter(|line| line.contains(&dialer) && line.contains("link change detected"))
                .count() as u64;
            (abandoned <= changes)
                .then_some(())
                .ok_or(format!("{abandoned} abandons, {changes} network changes"))
        });
        verify_echo(&second, b"still good").await?;
        second.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A new connection of a pair with a direct path opens 1 backup path per custom
    /// transport, and IP stays selected.
    #[tokio::test]
    #[traced_test]
    async fn test_new_direct_connection_opens_a_custom_backup() -> Result<()> {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let config = EndpointConfig::default().with_ip().with_relay(relay_map);
        // IP stays the selected path: a faster custom path would be a legal selection, and the
        // next dial would follow it.
        let ip_usable = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let ep1 = endpoint_builder(s1, t1, config.clone())
            .path_selector(Arc::new(IpUntilCut { ip_usable }))
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let ip_and_relay = EndpointAddr::from_parts(
            s2.public(),
            ep2.addr().addrs.iter().filter(|a| !a.is_custom()).cloned(),
        );
        let held = ep1.connect(ip_and_relay.clone(), ECHO_ALPN).await?;
        assert!(
            wait_for(10, || held
                .paths()
                .iter()
                .any(|p| p.is_selected() && p.remote_addr().is_ip()))
            .await,
            "paths: {:?}",
            held.paths()
        );
        ep1.inner()
            .anyerr()?
            .resolve_remote(mixed_addr(&ep2, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        // the queued opens of that dial are done: a later dial must get no path from them
        tokio::time::sleep(Duration::from_secs(2)).await;
        let second = ep1.connect(ip_and_relay, ECHO_ALPN).await?;
        assert!(
            wait_for(10, || has_custom_path(&second)).await,
            "paths: {:?}",
            second.paths()
        );
        let custom_paths = second
            .paths()
            .iter()
            .filter(|p| p.remote_addr().is_custom())
            .count();
        assert_eq!(custom_paths, 1, "paths: {:?}", second.paths());
        assert!(
            second
                .paths()
                .iter()
                .any(|p| p.is_selected() && p.remote_addr().is_ip()),
            "paths: {:?}",
            second.paths()
        );
        second.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A connection that a dial opens after the custom address is known survives the loss of
    /// the IP path, as the connection that was open before does. No relay is reachable, so the
    /// custom backup is the only path left.
    #[tokio::test]
    #[traced_test]
    async fn test_new_direct_connection_survives_ip_loss_on_its_custom_backup() -> Result<()> {
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ip_usable = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let config = EndpointConfig::default().with_ip();
        let ep1 = endpoint_builder(s1, t1, config.clone())
            .path_selector(Arc::new(IpUntilCut {
                ip_usable: ip_usable.clone(),
            }))
            .bind()
            .await?;
        // The server answers on its own selected path, so it leaves IP too.
        let ep2 = endpoint_builder(s2.clone(), t2, config)
            .path_selector(Arc::new(IpUntilCut {
                ip_usable: ip_usable.clone(),
            }))
            .bind()
            .await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let ip_only = EndpointAddr::from_parts(
            s2.public(),
            ep2.addr().addrs.iter().filter(|a| a.is_ip()).cloned(),
        );
        let held = ep1.connect(ip_only.clone(), ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(mixed_addr(&ep2, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        let second = ep1.connect(ip_only, ECHO_ALPN).await?;
        verify_echo(&second, b"ip is up").await?;
        // The custom path needs IP to open: cut IP only after the path has received a datagram.
        assert!(
            wait_for(10, || second
                .paths()
                .iter()
                .any(
                    |p| p.remote_addr().is_custom() && p.stats().udp_rx.datagrams > 0
                ))
            .await,
            "paths: {:?}",
            second.paths()
        );

        crate::socket::transports::CUT_IP.set(true);
        ip_usable.store(false, std::sync::atomic::Ordering::SeqCst);
        ep1.network_change().await;
        ep2.network_change().await;
        // Both ends keep the dead IP path until it times out, about 15 s later.
        tokio::time::timeout(Duration::from_secs(40), verify_echo(&second, b"ip is lost"))
            .await
            .anyerr()??;
        assert!(is_custom_selected(&second), "paths: {:?}", second.paths());
        crate::socket::transports::CUT_IP.set(false);
        second.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A remote can have many addresses of 1 custom transport. A new connection tries 1 of them,
    /// so that they do not use up the path ids that an IP path needs.
    #[tokio::test]
    #[traced_test]
    async fn test_many_dead_custom_addresses_leave_room_for_an_ip_path() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let targets = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(Arc::new(Gate {
                        targets: targets.clone(),
                        open: Default::default(),
                        dropped: Default::default(),
                        inner,
                    })),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let dead =
            (0..20).map(|_| TransportAddr::Custom(to_custom_addr(SecretKey::generate().public())));
        ep1.inner()
            .anyerr()?
            .resolve_remote(EndpointAddr::from_parts(
                s2.public(),
                dead.chain([TransportAddr::Relay(relay_url.clone())]),
            ))
            .await
            .anyerr()?
            .anyerr()?;
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        let ip = wait_for(15, || conn.paths().iter().any(|p| p.remote_addr().is_ip())).await;
        // the Initial of the handshake went to each known address: count what comes after it
        targets.lock().expect("targets").clear();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let tried = targets.lock().expect("targets").len();
        println!("N2 dead addresses tried after the handshake: {tried}, IP path: {ip}");
        assert!(tried <= 1, "{tried} addresses of 1 transport tried");
        assert!(ip, "no IP path: {:?}", conn.paths());
        verify_echo(&conn, b"still good").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Each dial that names a new address of 1 custom transport takes a path id while nothing
    /// answers it. The address of another transport, named last, must still become a path.
    #[tokio::test]
    #[traced_test]
    async fn test_dials_that_name_new_dead_addresses_leave_path_ids() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let dead_network = TestNetwork::new();
        let live_network = TestNetwork::with_transport_id(TEST_TRANSPORT_ID + 1);
        let bind = |key: SecretKey| {
            let dead = dead_network.create_transport(key.public())?;
            let live = live_network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(Arc::new(Gate {
                        targets: Default::default(),
                        open: Default::default(),
                        dropped: Default::default(),
                        inner: dead,
                    }))
                    .add_custom_transport(live)
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        let dial = async |custom: CustomAddr| {
            let addr = EndpointAddr::from_parts(
                s2.public(),
                [
                    TransportAddr::Relay(relay_url.clone()),
                    TransportAddr::Custom(custom),
                ],
            );
            ep1.inner()
                .anyerr()?
                .resolve_remote(addr)
                .await
                .anyerr()?
                .anyerr()?;
            n0_error::Ok(())
        };
        for _ in 0..10 {
            dial(to_custom_addr(SecretKey::generate().public())).await?;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        dial(live_network.custom_addr(s2.public())).await?;
        let named = std::time::Instant::now();
        let live = wait_for(30, || {
            held.paths().iter().any(|p| {
                matches!(p.remote_addr(), TransportAddr::Custom(a) if a.id() == TEST_TRANSPORT_ID + 1)
            })
        })
        .await;
        println!(
            "N2 live address after 10 dead ones: {live} after {:?}",
            named.elapsed()
        );
        assert!(live, "paths: {:?}", held.paths());
        verify_echo(&held, b"still good").await?;
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// 2 routes of 1 transport are named in turns before either can answer. The rule replaces
    /// each pending open with the next one, and must not starve a good route.
    #[tokio::test]
    #[traced_test]
    async fn test_routes_named_in_turns_end_with_one_established() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        // closed while the routes are named, so that no open is established in between
        let gate = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(Arc::new(Gate {
                        targets: Default::default(),
                        open: gate.clone(),
                        dropped: Default::default(),
                        inner,
                    }))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        for route in [1u8, 2, 1, 2] {
            let mut data = s2.public().as_bytes().to_vec();
            data.push(route);
            let addr = EndpointAddr::from_parts(
                s2.public(),
                [
                    TransportAddr::Relay(relay_url.clone()),
                    TransportAddr::Custom(CustomAddr::from((TEST_TRANSPORT_ID, &data[..]))),
                ],
            );
            ep1.inner()
                .anyerr()?
                .resolve_remote(addr)
                .await
                .anyerr()?
                .anyerr()?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        gate.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            wait_for(30, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        verify_echo(&held, b"still good").await?;
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A path that was abandoned leaves no entry behind, also when the same address is opened
    /// again, round after round.
    #[tokio::test]
    #[traced_test]
    async fn test_reopen_rounds_keep_no_entry_of_an_abandoned_path() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s2 = SecretKey::generate();
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        for round in 0..50 {
            ep1.inner()
                .anyerr()?
                .resolve_remote(relay_and_custom(&relay_url, s2.public()))
                .await
                .anyerr()?
                .anyerr()?;
            assert!(
                wait_for(10, || has_custom_path(&held)).await,
                "round {round}: no custom path: {:?}",
                held.paths()
            );
            let id = held
                .paths()
                .iter()
                .find(|path| path.remote_addr().is_custom())
                .map(|path| path.id())
                .expect("the custom path");
            held.noq()
                .path(id)
                .expect("the custom path of noq")
                .close()
                .anyerr()?;
            assert!(
                wait_for(10, || !has_custom_path(&held)).await,
                "round {round}: the path stays"
            );
        }
        logs_assert(|lines: &[&str]| {
            let sizes = lines
                .iter()
                .filter_map(|line| line.split("custom_opens=").nth(1))
                .filter_map(|rest| rest.split_whitespace().next()?.parse::<usize>().ok())
                .collect::<Vec<_>>();
            match sizes.iter().max() {
                Some(&max) if max <= 1 && sizes.len() >= 50 => Ok(()),
                max => Err(format!("{} opens, at most {max:?} entries", sizes.len())),
            }
        });
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A UDP forwarder in front of `server`: a new address at which the peer is reachable.
    async fn udp_forwarder(server: std::net::SocketAddr) -> Result<std::net::SocketAddr> {
        use tokio::net::UdpSocket;
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.anyerr()?);
        let address = front.local_addr().anyerr()?;
        tokio::spawn(async move {
            let mut backs = std::collections::HashMap::<_, Arc<UdpSocket>>::new();
            let mut buf = vec![0u8; 65535];
            while let Ok((len, client)) = front.recv_from(&mut buf).await {
                if let std::collections::hash_map::Entry::Vacant(entry) = backs.entry(client) {
                    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
                    back.connect(server).await.expect("connect");
                    let (from, to) = (back.clone(), front.clone());
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65535];
                        while let Ok(len) = from.recv(&mut buf).await {
                            to.send_to(&buf[..len], client).await.ok();
                        }
                    });
                    entry.insert(back);
                }
                backs[&client].send(&buf[..len]).await.ok();
            }
        });
        Ok(address)
    }

    async fn opens_as_a_path(
        mut events: crate::endpoint::PathEventStream,
        address: &TransportAddr,
    ) -> bool {
        use n0_future::StreamExt;
        tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(event) = events.next().await {
                if let crate::endpoint::PathEvent::Opened { remote_addr, .. } = event
                    && remote_addr == *address
                {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    }

    enum LateAddress {
        Ip,
        /// A late IP address on connections that both sides configured for 12 paths.
        IpWithTwelvePaths,
        TwoIps,
        /// 2 late IP addresses that the peer adds without a wait between them.
        TwoIpsAtTheSameTime,
        /// A late IP address, then the peer moves to the relay that the join named first. The
        /// relay of the join was closed for the IP address, and must become a path.
        IpThenOldRelayHome,
        Relay,
    }

    /// 1 live relay and 6 relays that nothing answers are named at the dial and again after it.
    /// The late address is learned after `redials` dials and `settle`, and must be a path
    /// within `within`.
    async fn late_address_after_a_join_with_dead_relays(
        kind: LateAddress,
        redials: usize,
        settle: Duration,
        within: Duration,
    ) -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let (late_map, late_url, _late_guard) = run_relay_server().await?;
        let mut dead = Vec::new();
        for _ in 0..6 {
            dead.push(run_relay_server().await?);
        }
        let twelve_paths = matches!(kind, LateAddress::IpWithTwelvePaths);
        let bind = |key: SecretKey| {
            let mut builder = Endpoint::builder(presets::N0)
                .secret_key(key)
                .relay_mode(RelayMode::Custom(relay_map.clone()))
                .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify());
            if twelve_paths {
                builder = builder.transport_config(
                    crate::endpoint::QuicTransportConfig::builder()
                        .max_concurrent_multipath_paths(12)
                        .build(),
                );
            }
            builder.bind()
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate()).await?;
        let ep2 = bind(s2.clone()).await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let mut ladder = vec![TransportAddr::Relay(relay_url.clone())];
        ladder.extend(
            dead.iter()
                .map(|(_, url, _)| TransportAddr::Relay(url.clone())),
        );
        let named = EndpointAddr::from_parts(s2.public(), ladder.clone());
        let conn = ep1.connect(named.clone(), ECHO_ALPN).await?;
        let dial = async |addr: EndpointAddr| {
            ep1.inner()
                .anyerr()?
                .resolve_remote(addr)
                .await
                .anyerr()?
                .anyerr()?;
            n0_error::Ok(())
        };
        for _ in 0..redials {
            dial(named.clone()).await?;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        tokio::time::sleep(settle).await;

        let mut also = None;
        let (late, events) = match kind {
            LateAddress::Ip
            | LateAddress::IpWithTwelvePaths
            | LateAddress::TwoIps
            | LateAddress::TwoIpsAtTheSameTime
            | LateAddress::IpThenOldRelayHome => {
                let port = ep2
                    .bound_sockets()
                    .into_iter()
                    .find(|addr| addr.is_ipv4())
                    .expect("an IPv4 socket")
                    .port();
                let late =
                    udp_forwarder(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await?;
                let events = conn.path_events();
                if matches!(kind, LateAddress::TwoIpsAtTheSameTime) {
                    let second =
                        udp_forwarder(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await?;
                    let events2 = conn.path_events();
                    tokio::join!(ep2.add_external_addr(late), ep2.add_external_addr(second));
                    also = Some((TransportAddr::Ip(second), events2));
                } else {
                    ep2.add_external_addr(late).await;
                }
                if matches!(kind, LateAddress::TwoIps) {
                    let second =
                        udp_forwarder(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await?;
                    let events2 = conn.path_events();
                    ep2.add_external_addr(second).await;
                    also = Some((TransportAddr::Ip(second), events2));
                }
                (TransportAddr::Ip(late), events)
            }
            LateAddress::Relay => {
                let config = late_map.get(&late_url).expect("a relay config");
                ep2.insert_relay(late_url.clone(), config).await;
                ep2.remove_relay(&relay_url).await;
                assert!(
                    wait_for(10, || ep2.addr().relay_urls().any(|url| *url == late_url)).await,
                    "the peer did not move to the late relay: {:?}",
                    ep2.addr()
                );
                let late = TransportAddr::Relay(late_url.clone());
                let events = conn.path_events();
                ladder.push(late.clone());
                dial(EndpointAddr::from_parts(s2.public(), ladder)).await?;
                (late, events)
            }
        };
        assert!(
            tokio::time::timeout(within, opens_as_a_path(events, &late))
                .await
                .unwrap_or(false),
            "paths: {:?}",
            conn.paths()
        );
        if let Some((second, events2)) = also {
            assert!(
                tokio::time::timeout(within, opens_as_a_path(events2, &second))
                    .await
                    .unwrap_or(false),
                "second address, paths: {:?}",
                conn.paths()
            );
        }
        if matches!(kind, LateAddress::IpThenOldRelayHome) {
            let (map, url, _) = &dead[0];
            let config = map.get(url).expect("a relay config");
            let events = conn.path_events();
            ep2.insert_relay(url.clone(), config).await;
            ep2.remove_relay(&relay_url).await;
            assert!(
                wait_for(10, || ep2.addr().relay_urls().any(|u| u == url)).await,
                "the peer did not move to the relay: {:?}",
                ep2.addr()
            );
            dial(named.clone()).await?;
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(20),
                    opens_as_a_path(events, &TransportAddr::Relay(url.clone()))
                )
                .await
                .unwrap_or(false),
                "the evicted relay did not become a path: {:?}",
                conn.paths()
            );
        }
        verify_echo(&conn, b"still good").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// 2 late addresses in a row are both paths at once.
    #[tokio::test]
    #[traced_test]
    async fn test_two_late_ip_addresses_are_paths_at_once_after_a_join_with_dead_relays()
    -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::TwoIps,
            1,
            Duration::ZERO,
            Duration::from_secs(5),
        )
        .await
    }

    /// Each late address gets a path id, also when the peer adds both without a wait between them.
    #[tokio::test]
    #[traced_test]
    async fn test_two_late_ip_addresses_added_at_the_same_time_are_paths_at_once_after_a_join_with_dead_relays()
    -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::TwoIpsAtTheSameTime,
            1,
            Duration::ZERO,
            Duration::from_secs(5),
        )
        .await
    }

    /// A relay that was evicted for a late address is opened again, and is a path when its
    /// peer answers.
    #[tokio::test]
    #[traced_test]
    async fn test_evicted_relay_becomes_a_path_when_its_peer_answers() -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::IpThenOldRelayHome,
            1,
            Duration::ZERO,
            Duration::from_secs(5),
        )
        .await?;
        assert!(logs_contain("evicted a pending relay path"));
        Ok(())
    }

    /// A peer with a relay and no direct address gives no trigger: no relay path is evicted.
    #[tokio::test]
    #[traced_test]
    async fn test_relay_only_peer_loses_no_relay_path_after_a_join_with_dead_relays() -> Result<()>
    {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let mut dead = Vec::new();
        for _ in 0..6 {
            dead.push(run_relay_server().await?);
        }
        let bind = |key: SecretKey| {
            Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Custom(relay_map.clone()))
                .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                .bind()
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate()).await?;
        let ep2 = bind(s2.clone()).await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let mut ladder = vec![TransportAddr::Relay(relay_url.clone())];
        ladder.extend(
            dead.iter()
                .map(|(_, url, _)| TransportAddr::Relay(url.clone())),
        );
        let named = EndpointAddr::from_parts(s2.public(), ladder);
        let conn = ep1.connect(named.clone(), ECHO_ALPN).await?;
        // The dial names the relays before the connection exists. A second dial opens them on it.
        ep1.inner()
            .anyerr()?
            .resolve_remote(named)
            .await
            .anyerr()?
            .anyerr()?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let pending = ep1
            .inner()
            .anyerr()?
            .pending_relay_opens(s2.public())
            .await
            .expect("an actor for the remote");
        assert!(!logs_contain("evicted a pending relay path"));
        assert!(
            pending >= 1,
            "no relay open is pending: the test proves nothing"
        );
        verify_echo(&conn, b"still good").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_late_ip_address_becomes_a_path_after_a_join_with_dead_relays() -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::Ip,
            10,
            Duration::from_secs(10),
            Duration::from_secs(30),
        )
        .await
    }

    /// The dead relays of a join do not hold the last path id: a late address that is not a
    /// relay is a path at once, not when the dead opens time out.
    #[tokio::test]
    #[traced_test]
    async fn test_late_ip_address_is_a_path_at_once_after_a_join_with_dead_relays() -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::Ip,
            1,
            Duration::ZERO,
            Duration::from_secs(5),
        )
        .await
    }

    /// Both sides allow 12 paths, so the dead opens of a join leave ids free: the late address
    /// opens without the eviction of a pending relay.
    #[tokio::test]
    #[traced_test]
    async fn test_late_ip_address_evicts_no_relay_when_the_negotiated_paths_are_not_used()
    -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::IpWithTwelvePaths,
            1,
            Duration::ZERO,
            Duration::from_secs(5),
        )
        .await?;
        assert!(!logs_contain("evicted a pending relay path"));
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_late_relay_becomes_a_path_after_a_join_with_dead_relays() -> Result<()> {
        late_address_after_a_join_with_dead_relays(
            LateAddress::Relay,
            10,
            Duration::from_secs(10),
            Duration::from_secs(30),
        )
        .await
    }

    /// A lookup that answers for 1 endpoint with many relays that nothing answers.
    #[derive(Debug, Clone)]
    struct DeadRelayLookup {
        id: EndpointId,
        count: u16,
    }

    impl AddressLookup for DeadRelayLookup {
        fn publish(&self, _data: &EndpointData) {}

        fn resolve(
            &self,
            endpoint_id: EndpointId,
        ) -> Option<n0_future::stream::Boxed<Result<Item, crate::address_lookup::Error>>> {
            (endpoint_id == self.id).then(|| {
                let data = EndpointData::from_iter((0..self.count).map(|k| {
                    let url = format!("https://127.0.0.1:{}", 9 + k);
                    TransportAddr::Relay(url.parse().expect("a relay url"))
                }));
                let info = EndpointInfo { endpoint_id, data };
                Box::pin(n0_future::stream::once(Ok(Item::new(info, "dead", None)))) as _
            })
        }
    }

    /// A lookup that returns 8 relays that nothing answers must leave a path id for an
    /// address that a dial or the peer names later.
    #[tokio::test]
    #[traced_test]
    async fn test_dead_lookup_relays_leave_a_path_id_for_a_late_address() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let s2 = SecretKey::generate();
        let lookup = DeadRelayLookup {
            id: s2.public(),
            count: 8,
        };
        let bind = |key: SecretKey| {
            Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Custom(relay_map.clone()))
                .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                .address_lookup(lookup.clone())
                .bind()
        };
        let ep1 = bind(SecretKey::generate()).await?;
        let ep2 = bind(s2.clone()).await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url);
        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let port = ep2
            .bound_sockets()
            .into_iter()
            .find(|addr| addr.is_ipv4())
            .expect("an IPv4 socket")
            .port();
        let late = udp_forwarder(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await?;
        let events = conn.path_events();
        ep2.add_external_addr(late).await;
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                opens_as_a_path(events, &TransportAddr::Ip(late))
            )
            .await
            .unwrap_or(false),
            "paths: {:?}",
            conn.paths()
        );
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    fn custom_only(id: EndpointId) -> EndpointAddr {
        EndpointAddr::from_parts(id, [TransportAddr::Custom(to_custom_addr(id))])
    }

    /// The known custom address of a remote is opened on each new relay connection. A removed
    /// one is not.
    #[tokio::test]
    #[traced_test]
    async fn test_a_new_connection_does_not_open_a_removed_custom_address() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let config = EndpointConfig::default().with_relay(relay_map);
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());

        let held = ep1
            .connect(relay_and_custom(&relay_url, s2.public()), ECHO_ALPN)
            .await?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "{:?}",
            held.paths()
        );
        ep1.remove_endpoint_addr(custom_only(s2.public())).await;
        assert!(
            wait_for(10, || !has_custom_path(&held)).await,
            "{:?}",
            held.paths()
        );
        verify_echo(&held, b"held").await?;

        let next = ep1.connect(relay_only, ECHO_ALPN).await?;
        assert!(
            !wait_for(3, || has_custom_path(&next)).await,
            "{:?}",
            next.paths()
        );
        assert!(!has_custom_path(&held), "{:?}", held.paths());

        held.close(0u32.into(), b"done");
        next.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The only path of a connection stays, even if its address is removed.
    #[tokio::test]
    #[traced_test]
    async fn test_a_removed_address_keeps_the_last_path_of_a_connection() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let config = EndpointConfig::default().with_relay(relay_map);
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());

        let conn = ep1.connect(relay_only.clone(), ECHO_ALPN).await?;
        ep1.remove_endpoint_addr(relay_only).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            conn.paths().iter().any(|p| p.remote_addr().is_relay()),
            "{:?}",
            conn.paths()
        );
        verify_echo(&conn, b"still here").await?;

        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Of 2 connections, the one with another path closes the removed one at once. The other
    /// keeps it until a dial names the relay, which then becomes its path.
    #[tokio::test]
    #[traced_test]
    async fn test_a_kept_path_closes_when_another_path_is_established() -> Result<()> {
        kept_path(false).await
    }

    /// A removed address that is named again before the second path comes stays.
    #[tokio::test]
    #[traced_test]
    async fn test_a_kept_path_stays_if_its_address_is_named_again() -> Result<()> {
        kept_path(true).await
    }

    /// An echo on a connection that lost its last path can wait for a long time.
    async fn echo_within(conn: &Connection, msg: &[u8]) -> Result<()> {
        match tokio::time::timeout(Duration::from_secs(10), verify_echo(conn, msg)).await {
            Ok(result) => result,
            Err(_) => panic!("no echo in 10 s: {:?}", conn.paths()),
        }
    }

    async fn kept_path(named_again: bool) -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let config = EndpointConfig::default().with_relay(relay_map);
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let has_relay_path =
            |conn: &Connection| conn.paths().iter().any(|p| p.remote_addr().is_relay());

        // The dial of `double` comes first: a dial that names the relay opens it on each
        // connection. Without `double`, no other open of the address takes it out of the kept set.
        let double = if named_again {
            None
        } else {
            let double = ep1
                .connect(relay_and_custom(&relay_url, s2.public()), ECHO_ALPN)
                .await?;
            assert!(
                wait_for(10, || has_custom_path(&double) && has_relay_path(&double)).await,
                "{:?}",
                double.paths()
            );
            Some(double)
        };

        let single = ep1.connect(custom_only(s2.public()), ECHO_ALPN).await?;
        echo_within(&single, b"single").await?;
        assert!(!has_relay_path(&single), "{:?}", single.paths());

        ep1.remove_endpoint_addr(custom_only(s2.public())).await;
        if let Some(double) = &double {
            assert!(
                wait_for(10, || !has_custom_path(double)).await,
                "{:?}",
                double.paths()
            );
        }
        assert!(has_custom_path(&single), "{:?}", single.paths());

        let relay = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let named = if named_again {
            relay_and_custom(&relay_url, s2.public())
        } else {
            relay
        };
        ep1.inner()
            .anyerr()?
            .resolve_remote(named)
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || has_relay_path(&single)).await,
            "{:?}",
            single.paths()
        );
        let gone = wait_for(3, || !has_custom_path(&single)).await;
        assert_eq!(gone, !named_again, "{:?}", single.paths());
        echo_within(&single, b"after").await?;

        single.close(0u32.into(), b"done");
        if let Some(double) = double {
            double.close(0u32.into(), b"done");
        }
        tokio::time::timeout(Duration::from_secs(10), router.shutdown())
            .await
            .anyerr()?
            .anyerr()?;
        Ok(())
    }

    /// A connection has 13 path ids and each open takes 1. A removed path gives its id back, so
    /// 30 rounds of add and remove do not end them.
    #[tokio::test]
    #[traced_test]
    async fn test_added_and_removed_addresses_do_not_end_the_path_ids() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let config = EndpointConfig::default().with_relay(relay_map);
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());

        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        for round in 0..30 {
            ep1.inner()
                .anyerr()?
                .resolve_remote(relay_and_custom(&relay_url, s2.public()))
                .await
                .anyerr()?
                .anyerr()?;
            assert!(
                wait_for(10, || has_custom_path(&conn)).await,
                "round {round}: no custom path: {:?}",
                conn.paths()
            );
            for path in conn.paths().iter().filter(|p| p.remote_addr().is_custom()) {
                info!(round, path_id = %path.id(), "custom path");
            }
            ep1.remove_endpoint_addr(custom_only(s2.public())).await;
            assert!(
                wait_for(10, || !has_custom_path(&conn)).await,
                "round {round}: the path stays"
            );
        }

        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// An open that is not answered yet must not bring a removed address back.
    #[tokio::test]
    #[traced_test]
    async fn test_a_removed_pending_custom_path_does_not_come_back() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(Arc::new(Gate {
                        open: open.clone(),
                        dropped: dropped.clone(),
                        targets: Default::default(),
                        inner,
                    }))
                    .clear_ip_transports(),
            )
        };
        let s2 = SecretKey::generate();
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());

        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        // An open before the remote issued ids for it waits, and sends nothing.
        verify_echo(&conn, b"ids").await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let sent = conn.stats().frame_tx.path_challenge;
        ep1.inner()
            .anyerr()?
            .resolve_remote(relay_and_custom(&relay_url, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(5, || conn.stats().frame_tx.path_challenge > sent).await,
            "the open is not sent"
        );
        ep1.remove_endpoint_addr(custom_only(s2.public())).await;
        open.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !wait_for(3, || has_custom_path(&conn)).await,
            "{:?}",
            conn.paths()
        );
        assert!(
            conn.stats().frame_tx.path_abandon > 0,
            "the pending path is not closed"
        );
        verify_echo(&conn, b"relay").await?;

        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Answers when it gets a permit, as a slow lookup does.
    #[derive(Debug, Clone)]
    struct HeldLookup {
        answer: Arc<tokio::sync::Semaphore>,
        addrs: Vec<SocketAddr>,
    }

    impl AddressLookup for HeldLookup {
        fn resolve(
            &self,
            endpoint_id: EndpointId,
        ) -> Option<n0_future::stream::Boxed<Result<Item, crate::address_lookup::Error>>> {
            let data = EndpointData::from_iter(self.addrs.iter().copied().map(TransportAddr::Ip));
            let item = Item::new(EndpointInfo { endpoint_id, data }, "held lookup", None);
            let answer = self.answer.clone();
            Some(Box::pin(n0_future::stream::once_future(async move {
                answer.acquire().await.expect("open").forget();
                Ok(item)
            })))
        }
    }

    /// Removes an address while a lookup that gives it runs, then lets the lookup answer.
    /// Returns whether the address is known after that.
    async fn known_after_a_late_lookup_answer(named_again: bool) -> Result<bool> {
        let old: SocketAddr = "127.0.0.1:1111".parse().anyerr()?;
        let new: SocketAddr = "127.0.0.1:2222".parse().anyerr()?;
        let marker: SocketAddr = "127.0.0.1:3333".parse().anyerr()?;
        let lookup = HeldLookup {
            answer: Arc::new(tokio::sync::Semaphore::new(0)),
            addrs: vec![old, marker],
        };
        let ep = Endpoint::builder(presets::Minimal)
            .address_lookup(lookup.clone())
            .bind()
            .await?;
        let remote = SecretKey::generate().public();
        async fn name(ep: &Endpoint, remote: EndpointId, addr: SocketAddr) -> Result<()> {
            ep.inner()
                .anyerr()?
                .resolve_remote(EndpointAddr::new(remote).with_ip_addr(addr))
                .await
                .anyerr()?
                .anyerr()?;
            Ok(())
        }
        name(&ep, remote, new).await?;
        ep.remove_endpoint_addr(EndpointAddr::new(remote).with_ip_addr(old))
            .await;
        if named_again {
            name(&ep, remote, old).await?;
        }
        lookup.answer.add_permits(1);

        let known = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let info = ep.remote_info(remote).await.expect("the remote");
                let knows = |addr| info.addrs().any(|a| a.addr() == &TransportAddr::Ip(addr));
                if knows(marker) {
                    break knows(old);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;
        ep.close().await;
        Ok(known)
    }

    #[tokio::test]
    #[traced_test]
    async fn test_a_running_lookup_does_not_bring_a_removed_address_back() -> Result<()> {
        assert!(!known_after_a_late_lookup_answer(false).await?);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_an_address_named_again_during_a_lookup_is_known() -> Result<()> {
        assert!(known_after_a_late_lookup_answer(true).await?);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_an_added_address_becomes_a_path_without_a_dial() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let config = EndpointConfig::default().with_relay(relay_map);
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let ep1 = endpoint_builder(s1.clone(), t1, config.clone())
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());

        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;
        assert!(!has_custom_path(&conn), "{:?}", conn.paths());
        ep1.add_endpoint_addr(custom_only(s2.public()))
            .await
            .anyerr()?;
        assert!(
            wait_for(10, || has_custom_path(&conn)).await,
            "{:?}",
            conn.paths()
        );
        assert!(
            ep1.add_endpoint_addr(custom_only(s1.public()))
                .await
                .is_err()
        );

        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A lookup that knows the custom address of 1 endpoint only from the time it is published.
    #[derive(Debug, Clone)]
    struct LateLookup {
        published: Arc<std::sync::atomic::AtomicBool>,
        id: EndpointId,
        addr: CustomAddr,
        asked: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AddressLookup for LateLookup {
        fn publish(&self, _data: &EndpointData) {}

        fn resolve(
            &self,
            endpoint_id: EndpointId,
        ) -> Option<n0_future::stream::Boxed<Result<Item, crate::address_lookup::Error>>> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let known =
                endpoint_id == self.id && self.published.load(std::sync::atomic::Ordering::SeqCst);
            known.then(|| {
                let data = EndpointData::from_iter([TransportAddr::Custom(self.addr.clone())]);
                let info = EndpointInfo { endpoint_id, data };
                Box::pin(n0_future::stream::once(Ok(Item::new(info, "late", None)))) as _
            })
        }
    }

    /// The pair signalled over the relay, so the relay is selected. The session address is then
    /// only in the lookup. A dial by id alone must still find it.
    #[tokio::test]
    #[traced_test]
    async fn test_dial_by_id_with_a_relay_selected_asks_the_lookup() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(s2.public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        published.store(true, std::sync::atomic::Ordering::SeqCst);
        // longer than the pause between 2 lookups of a remote
        tokio::time::sleep(Duration::from_secs(2)).await;
        let by_id = ep1
            .connect(EndpointAddr::new(s2.public()), ECHO_ALPN)
            .await?;
        assert!(
            wait_for(10, || has_custom_path(&by_id)).await,
            "paths: {:?}",
            by_id.paths()
        );
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths of the held connection: {:?}",
            held.paths()
        );
        by_id.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The dial named a custom address, and the lookup has another one of the same transport.
    #[tokio::test]
    #[traced_test]
    async fn test_a_lookup_result_does_not_replace_a_named_custom_address() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(SecretKey::generate().public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(relay_and_custom(&relay_url, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        published.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(6)).await;
        ep1.inner()
            .anyerr()?
            .resolve_remote(EndpointAddr::new(s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|l| l.contains("custom path opened"))
                .count()
            {
                1 => Ok(()),
                n => Err(format!("{n} custom paths opened")),
            }
        });
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A path that this side closed has no reopen. A lookup that still has its address opens it.
    #[tokio::test]
    #[traced_test]
    async fn test_a_lookup_opens_a_known_address_whose_path_was_closed() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(s2.public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        ep1.inner()
            .anyerr()?
            .resolve_remote(relay_and_custom(&relay_url, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        let custom = held
            .paths()
            .iter()
            .find(|p| p.remote_addr().is_custom())
            .map(|p| p.id())
            .anyerr()?;
        held.noq().path(custom).anyerr()?.close().anyerr()?;
        assert!(
            wait_for(10, || !has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        published.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!has_custom_path(&held), "paths: {:?}", held.paths());
        ep1.inner()
            .anyerr()?
            .resolve_remote(EndpointAddr::new(s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The address appears just after a lookup ended. The next dial must still get it soon.
    #[tokio::test]
    #[traced_test]
    async fn test_a_dial_inside_the_lookup_pause_still_finds_a_new_address() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(s2.public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        published.store(true, std::sync::atomic::Ordering::SeqCst);
        ep1.inner()
            .anyerr()?
            .resolve_remote(EndpointAddr::new(s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A pair on the relay dials often, and a lookup can be a DHT query.
    #[tokio::test]
    #[traced_test]
    async fn test_many_dials_on_the_relay_ask_the_lookup_seldom() -> Result<()> {
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(s2.public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let relay_only = EndpointAddr::new(s2.public()).with_relay_url(relay_url.clone());
        let held = ep1.connect(relay_only, ECHO_ALPN).await?;
        let before = lookup.asked.load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..100 {
            ep1.inner()
                .anyerr()?
                .resolve_remote(EndpointAddr::new(s2.public()))
                .await
                .anyerr()?
                .anyerr()?;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let lookups = lookup.asked.load(std::sync::atomic::Ordering::SeqCst) - before;
        println!("lookups for 100 dials in 10 s: {lookups}");
        assert!(
            (2..=15).contains(&lookups),
            "{lookups} lookups for 100 dials"
        );
        assert!(!has_custom_path(&held), "paths: {:?}", held.paths());
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A TCP link to a relay that can go dead: the sockets stay open and nothing passes.
    async fn relay_link(
        relay: &iroh_base::RelayUrl,
        dead: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<iroh_base::RelayUrl> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = format!("127.0.0.1:{}", relay.port().std_context("port")?);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .anyerr()?;
        let port = listener.local_addr().anyerr()?.port();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = tokio::net::TcpStream::connect(&target).await else {
                    break;
                };
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                for (mut from, mut to) in [(client_read, server_write), (server_read, client_write)]
                {
                    let dead = dead.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n @ 1..) = from.read(&mut buf).await {
                            if dead.load(std::sync::atomic::Ordering::SeqCst) {
                                std::future::pending::<()>().await;
                            }
                            if to.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });
        format!("https://127.0.0.1:{port}").parse().anyerr()
    }

    /// The relay link is dead, but still selected for a remote with a live connection. A new dial
    /// must get through on the custom address.
    #[tokio::test]
    #[traced_test]
    async fn test_a_dial_over_a_dead_selected_relay_uses_the_custom_address() -> Result<()> {
        let (_, direct_url, _guard) = run_relay_server().await?;
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let relay_url = relay_link(&direct_url, dead.clone()).await?;
        let relay_map = RelayMap::from(relay_url.clone());
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(s2.public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let named = EndpointAddr::new(s2.public())
            .with_relay_url(relay_url.clone())
            .with_addrs([TransportAddr::Custom(to_custom_addr(s2.public()))]);
        let held = ep1.connect(named, ECHO_ALPN).await?;
        assert!(
            wait_for(10, || has_custom_path(&held)).await,
            "paths: {:?}",
            held.paths()
        );
        // the case needs the relay to be selected when the link dies
        assert!(
            wait_for(10, || held
                .paths()
                .iter()
                .any(|p| p.is_selected() && p.is_relay()))
            .await,
            "paths: {:?}",
            held.paths()
        );
        dead.store(true, std::sync::atomic::Ordering::SeqCst);
        let dial = async {
            let conn = ep1
                .connect(EndpointAddr::new(s2.public()), ECHO_ALPN)
                .await?;
            echo_within(&conn, b"over the custom address").await?;
            n0_error::Ok(conn)
        };
        let conn = tokio::time::timeout(Duration::from_secs(8), dial)
            .await
            .std_context("the dial took more than 8 s")??;
        conn.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[derive(Debug, Clone)]
    struct CountingEcho(Arc<std::sync::atomic::AtomicUsize>);

    impl ProtocolHandler for CountingEcho {
        async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Echo.accept(connection).await
        }
    }

    /// With a live relay the server gets the same Initial on 2 paths.
    #[tokio::test]
    #[traced_test]
    async fn test_an_initial_on_relay_and_custom_makes_one_connection() -> Result<()> {
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = SecretKey::generate();
        let lookup = LateLookup {
            published: published.clone(),
            id: s2.public(),
            addr: to_custom_addr(s2.public()),
            asked: Default::default(),
        };
        let bind = |key: SecretKey| {
            let inner = network.create_transport(key.public())?;
            n0_error::Ok(
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                    .add_custom_transport(inner)
                    .address_lookup(lookup.clone())
                    .path_selector(Arc::new(RelayFirst))
                    .clear_ip_transports(),
            )
        };
        let ep1 = bind(SecretKey::generate())?.bind().await?;
        let ep2 = bind(s2.clone())?.bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone())
            .accept(ECHO_ALPN, CountingEcho(accepted.clone()))
            .spawn();

        let named = EndpointAddr::new(s2.public())
            .with_relay_url(relay_url.clone())
            .with_addrs([TransportAddr::Custom(to_custom_addr(s2.public()))]);
        let held = ep1.connect(named, ECHO_ALPN).await?;
        assert!(
            wait_for(10, || held
                .paths()
                .iter()
                .any(|p| p.is_selected() && p.is_relay()))
            .await,
            "paths: {:?}",
            held.paths()
        );
        let conn = ep1
            .connect(EndpointAddr::new(s2.public()), ECHO_ALPN)
            .await?;
        echo_within(&conn, b"hello").await?;
        assert!(logs_contain("copying the Initial to the custom addresses"));
        // the second copy arrives after the handshake of the first one started
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
        logs_assert(|lines| {
            let bad = lines.iter().find(|line| {
                (line.contains(" WARN ") && !line.contains("Insecure TLS config"))
                    || (line.contains(" ERROR ") && !line.contains("Endpoint dropped without"))
            });
            match bad {
                Some(line) => Err(line.to_string()),
                None => Ok(()),
            }
        });
        conn.close(0u32.into(), b"done");
        held.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        ep1.close().await;
        Ok(())
    }

    /// A custom address that a dial names late becomes a backup path of a direct pair. A new
    /// connection of such a pair opens none.
    #[tokio::test]
    #[traced_test]
    async fn test_late_custom_address_opens_as_backup_while_ip_selected() -> Result<()> {
        let network = TestNetwork::new();
        let s1 = SecretKey::generate();
        let s2 = SecretKey::generate();
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;

        // Strong RTT disadvantage for custom transport
        let custom_bias = TransportBias::primary().with_rtt_disadvantage(Duration::from_secs(10));
        let config = EndpointConfig::default()
            .with_ip()
            .with_custom_bias(custom_bias);
        let ep1 = endpoint_builder(s1, t1, config.clone()).bind().await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();

        let ip_only = EndpointAddr::from_parts(
            s2.public(),
            ep2.addr().addrs.iter().filter(|a| a.is_ip()).cloned(),
        );
        let conn = ep1.connect(ip_only, ECHO_ALPN).await?;
        assert!(
            conn.paths()
                .iter()
                .any(|p| p.is_selected() && p.remote_addr().is_ip()),
            "IP path is selected first"
        );

        ep1.inner()
            .anyerr()?
            .resolve_remote(mixed_addr(&ep2, s2.public()))
            .await
            .anyerr()?
            .anyerr()?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !conn.paths().iter().any(|p| p.remote_addr().is_custom()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the custom path opens");
        assert!(
            conn.paths()
                .iter()
                .any(|p| p.is_selected() && p.remote_addr().is_ip()),
            "IP stays selected, paths: {:?}",
            conn.paths()
        );

        verify_echo(&conn, b"ip stays").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    fn custom_addr(transport_id: u64, endpoint: EndpointId) -> CustomAddr {
        CustomAddr::from((transport_id, &endpoint.as_bytes()[..]))
    }

    const LOW_ID: u64 = TEST_TRANSPORT_ID;

    const HIGH_ID: u64 = TEST_TRANSPORT_ID + 1;

    /// Two endpoints that each have two custom transports.
    ///
    /// The transport with `HIGH_ID` has a 10 s RTT advantage over the one with `LOW_ID`.
    struct TwoCustom {
        ep1: Endpoint,
        router: Router,
        id2: EndpointId,
    }

    impl TwoCustom {
        async fn new() -> Result<Self> {
            let low_network = TestNetwork::with_transport_id(LOW_ID);
            let high_network = TestNetwork::with_transport_id(HIGH_ID);
            let build = |secret_key: SecretKey| {
                let low = low_network.create_transport(secret_key.public())?;
                let high = high_network.create_transport(secret_key.public())?;
                let selector = BiasedRttPathSelector::default().with_bias(
                    AddrKind::Custom(HIGH_ID),
                    TransportBias::primary().with_rtt_advantage(Duration::from_secs(10)),
                );
                n0_error::Ok(
                    Endpoint::builder(presets::N0)
                        .secret_key(secret_key)
                        .relay_mode(RelayMode::Disabled)
                        .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                        .add_custom_transport(low)
                        .add_custom_transport(high)
                        .path_selector(Arc::new(selector))
                        .clear_ip_transports(),
                )
            };
            let s2 = SecretKey::generate();
            let ep1 = build(SecretKey::generate())?.bind().await?;
            let ep2 = build(s2.clone())?.bind().await?;
            let router = Router::builder(ep2).accept(ECHO_ALPN, Echo).spawn();
            Ok(Self {
                ep1,
                router,
                id2: s2.public(),
            })
        }

        fn addr(&self, transport_ids: &[u64]) -> EndpointAddr {
            EndpointAddr::from_parts(
                self.id2,
                transport_ids
                    .iter()
                    .map(|id| TransportAddr::Custom(custom_addr(*id, self.id2))),
            )
        }

        /// Learns the addresses without opening a connection, because a new connection
        /// runs the path selector and would hide a missing path.
        async fn learn(&self, transport_ids: &[u64]) -> Result<()> {
            self.ep1
                .inner()
                .anyerr()?
                .resolve_remote(self.addr(transport_ids))
                .await
                .anyerr()?
                .anyerr()?;
            Ok(())
        }
    }

    fn is_custom_id_selected(conn: &Connection, id: u64) -> bool {
        conn.paths().iter().any(|p| {
            p.is_selected() && matches!(p.remote_addr(), TransportAddr::Custom(a) if a.id() == id)
        })
    }

    /// A connection selected on a low-bias custom transport must open and select the
    /// high-bias custom transport once its address is learned later.
    #[tokio::test]
    #[traced_test]
    async fn test_late_high_bias_custom_transport_wins_over_selected_custom() -> Result<()> {
        let t = TwoCustom::new().await?;
        let conn = t.ep1.connect(t.addr(&[LOW_ID]), ECHO_ALPN).await?;
        assert!(
            is_custom_id_selected(&conn, LOW_ID),
            "low-bias path is selected first"
        );

        t.learn(&[LOW_ID, HIGH_ID]).await?;

        let promoted = tokio::time::timeout(Duration::from_secs(5), async {
            while !is_custom_id_selected(&conn, HIGH_ID) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            promoted.is_ok(),
            "high-bias custom path must become selected, paths: {:?}",
            conn.paths()
        );

        verify_echo(&conn, b"late high bias").await?;
        conn.close(0u32.into(), b"done");
        t.router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A late low-bias address must not displace the selected high-bias path.
    /// The cost is a backup path on the low-bias transport.
    #[tokio::test]
    #[traced_test]
    async fn test_late_low_bias_custom_transport_stays_backup() -> Result<()> {
        let t = TwoCustom::new().await?;
        let conn = t.ep1.connect(t.addr(&[HIGH_ID]), ECHO_ALPN).await?;
        assert!(
            is_custom_id_selected(&conn, HIGH_ID),
            "high-bias path is selected first"
        );

        t.learn(&[LOW_ID, HIGH_ID]).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;

        assert!(
            is_custom_id_selected(&conn, HIGH_ID),
            "high-bias path stays selected, paths: {:?}",
            conn.paths()
        );
        assert_eq!(
            conn.paths().len(),
            2,
            "the low-bias path is open as a backup, paths: {:?}",
            conn.paths()
        );

        verify_echo(&conn, b"low bias is backup").await?;
        conn.close(0u32.into(), b"done");
        t.router.shutdown().await.anyerr()?;
        Ok(())
    }
}
