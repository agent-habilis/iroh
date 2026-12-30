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
#[derive(Debug, Clone)]
pub struct TestNetwork {
    inner: Arc<Mutex<TestNetworkInner>>,
    transport_id: u64,
}

impl Default for TestNetwork {
    fn default() -> Self {
        Self::with_transport_id(TEST_TRANSPORT_ID)
    }
}

impl TestNetwork {
    /// Creates a new empty test network.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new empty test network whose transport uses `transport_id`.
    ///
    /// Two endpoints can use two networks with different IDs to have two custom transports.
    pub fn with_transport_id(transport_id: u64) -> Self {
        Self {
            inner: Default::default(),
            transport_id,
        }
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
        let id_custom = custom_addr(self.transport_id, id);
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
                        self.network.transport_id,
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
    custom_addr(TEST_TRANSPORT_ID, endpoint)
}

fn custom_addr(transport_id: u64, endpoint: EndpointId) -> CustomAddr {
    CustomAddr::from((transport_id, &endpoint.as_bytes()[..]))
}

fn try_parse_custom_addr(transport_id: u64, addr: &CustomAddr) -> io::Result<EndpointId> {
    if addr.id() != transport_id {
        return Err(io::Error::other("unexpected transport id"));
    }
    let key_bytes: &[u8; 32] = addr
        .data()
        .try_into()
        .map_err(|_| io::Error::other("wrong key length"))?;
    EndpointId::from_bytes(key_bytes).map_err(|_| io::Error::other("KeyParseError"))
}

impl TestSender {
    fn send_sync(&self, dst: &CustomAddr, packets: Vec<Packet>) -> io::Result<()> {
        let to_id = try_parse_custom_addr(self.network.transport_id, dst)?;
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

    fn split(&self, transmit: &Transmit) -> impl Iterator<Item = Packet> {
        let from = custom_addr(self.network.transport_id, self.id);
        let segment_size = transmit.segment_size.unwrap_or(transmit.contents.len());
        transmit
            .contents
            .chunks(segment_size)
            .map(move |slice| Packet {
                from: from.clone(),
                data: Bytes::copy_from_slice(slice),
            })
    }
}

impl CustomSender for TestSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == self.network.transport_id
    }

    fn poll_send(
        &self,
        _cx: &mut std::task::Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let packets = self.split(transmit).collect();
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
            let from = try_parse_custom_addr(self.network.transport_id, &packet.from)
                .expect("valid custom addr");
            info!(
                "recv {} -> {}: copying {} bytes",
                from.fmt_short(),
                self.id.fmt_short(),
                packet.data.len()
            );
            buf[..packet.data.len()].copy_from_slice(&packet.data);
            *recv_info = RecvInfo::new(
                packet.from,
                Some(custom_addr(self.network.transport_id, self.id)),
            );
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
    use std::{
        sync::{
            Arc,
            atomic::{AtomicIsize, Ordering},
        },
        time::Duration,
    };

    use iroh_relay::RelayMap;
    use n0_error::{Result, StdResultExt};
    use n0_future::StreamExt;
    use n0_tracing_test::traced_test;
    use tokio::time::Instant;

    use super::*;
    use crate::{
        Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr,
        endpoint::{
            Builder, Connection, ConnectionError, QuicTransportConfig, Side, presets,
            transports::AddrKind,
        },
        protocol::{AcceptError, ProtocolHandler, Router},
        socket::{
            MAX_MULTIPATH_PATHS,
            biased_rtt_path_selector::{BiasedRttPathSelector, TransportBias},
        },
        test_utils::run_relay_server,
    };

    const ECHO_ALPN: &[u8] = b"test/echo";

    #[derive(Debug, Clone)]
    struct Echo;

    impl ProtocolHandler for Echo {
        async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
            let (mut send, mut recv) = connection.accept_bi().await?;
            tokio::io::copy(&mut recv, &mut send).await?;
            send.finish()?;
            connection.closed().await;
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

    /// A custom address learned while an IP path is selected must not open a path:
    /// holepunching handles that pair.
    #[tokio::test]
    #[traced_test]
    async fn test_late_custom_address_not_opened_while_ip_selected() -> Result<()> {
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
        tokio::time::sleep(Duration::from_secs(1)).await;

        assert!(
            !conn.paths().iter().any(|p| p.remote_addr().is_custom()),
            "no custom path is opened while IP is selected, paths: {:?}",
            conn.paths()
        );

        verify_echo(&conn, b"ip stays").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Prefers IP while `ip_usable` is set. Once it is cleared, it prefers a custom
    /// path over the relay, as `BiasedRttPathSelector` does by default.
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

    /// A custom address learned while an IP path is selected opens no path. When the
    /// IP path stops being usable and the relay is selected, the custom address must
    /// open then, or the pair stays on the relay for as long as it lives.
    #[tokio::test]
    #[traced_test]
    async fn test_late_custom_address_opens_when_ip_is_lost() -> Result<()> {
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
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            !conn.paths().iter().any(|p| p.remote_addr().is_custom()),
            "no custom path is opened while IP is selected, paths: {:?}",
            conn.paths()
        );

        // The IP path stops being usable: the selector moves to the relay, and the
        // network change makes it run.
        ip_usable.store(false, std::sync::atomic::Ordering::SeqCst);
        ep1.network_change().await;

        let opened = tokio::time::timeout(Duration::from_secs(10), async {
            while !is_custom_selected(&conn) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            opened.is_ok(),
            "the custom path opens once IP is lost, paths: {:?}",
            conn.paths()
        );

        verify_echo(&conn, b"custom after ip").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A transport that sends `left` more datagrams to `peer`, then none, and then it receives nothing.
    #[derive(Debug, Clone)]
    struct FallsSilent {
        inner: Arc<TestTransport>,
        peer: CustomAddr,
        // Each sender of the transport counts.
        left: Arc<AtomicIsize>,
    }

    impl CustomSender for FallsSilent {
        fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
            self.inner.create_sender().is_valid_send_addr(addr)
        }

        fn poll_send(
            &self,
            cx: &mut std::task::Context,
            dst: &CustomAddr,
            src: Option<&CustomAddr>,
            transmit: &Transmit<'_>,
        ) -> Poll<io::Result<()>> {
            if *dst == self.peer && self.left.fetch_sub(1, Ordering::Relaxed) <= 0 {
                return Poll::Ready(Ok(()));
            }
            self.inner.create_sender().poll_send(cx, dst, src, transmit)
        }
    }

    impl CustomTransport for FallsSilent {
        fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
            Ok(Box::new(self.clone()))
        }
    }

    impl CustomEndpoint for FallsSilent {
        fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
            self.inner.watch_local_addrs()
        }

        fn create_sender(&self) -> Arc<dyn CustomSender> {
            Arc::new(self.clone())
        }

        fn poll_recv(
            &mut self,
            cx: &mut std::task::Context,
            bufs: &mut [io::IoSliceMut<'_>],
            metas: &mut [noq_udp::RecvMeta],
            recv_infos: &mut [RecvInfo],
        ) -> Poll<io::Result<usize>> {
            let mut inner = (*self.inner).clone();
            loop {
                let received = std::task::ready!(inner.poll_recv(cx, bufs, metas, recv_infos));
                if received.is_err() || self.left.load(Ordering::Relaxed) > 0 {
                    return Poll::Ready(received);
                }
            }
        }
    }

    /// Connects over the relay and opens a path on the custom transport, where the client falls
    /// silent: the server sees the path, and no side validates it.
    ///
    /// Only the endpoint on `short` has a short path idle timeout. Returns whether that end of the
    /// connection abandons the path that does not open.
    async fn a_path_with_no_answer_ends_on(short: Side) -> Result<bool> {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let (s1, s2) = (SecretKey::generate(), SecretKey::generate());
        let silent = FallsSilent {
            inner: network.create_transport(s1.public())?,
            peer: to_custom_addr(s2.public()),
            left: Arc::new(AtomicIsize::new(1)),
        };
        let t2 = network.create_transport(s2.public())?;
        let config = |side| {
            let builder = QuicTransportConfig::builder();
            if side == short {
                builder.default_path_max_idle_timeout(Duration::from_secs(1))
            } else {
                builder
            }
            .build()
        };
        let endpoint = |key| {
            Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Custom(relay_map.clone()))
                .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                .clear_ip_transports()
        };
        let client = endpoint(s1)
            .add_custom_transport(Arc::new(silent))
            .transport_config(config(Side::Client))
            .bind()
            .await?;
        let server = endpoint(s2.clone())
            .add_custom_transport(t2)
            .transport_config(config(Side::Server))
            .alpns(vec![ECHO_ALPN.to_vec()])
            .bind()
            .await?;
        client.online().await;
        server.online().await;

        let relay_only = EndpointAddr::from_parts(
            s2.public(),
            server.addr().addrs.into_iter().filter(|a| a.is_relay()),
        );
        let accepting = async {
            server
                .accept()
                .await
                .expect("an open endpoint")
                .await
                .anyerr()
        };
        let (dialed, accepted) = tokio::join!(client.connect(relay_only, ECHO_ALPN), accepting);
        let (dialed, accepted) = (dialed?, accepted?);
        let conn = match short {
            Side::Client => &dialed,
            Side::Server => &accepted,
        };
        let mut events = conn.noq_connection().path_events();

        let resolved = client
            .inner()
            .anyerr()?
            .resolve_remote(custom_only_addr(s2.public()))
            .await;
        resolved.anyerr()?.anyerr()?;
        let ended = tokio::time::timeout(Duration::from_secs(8), async {
            while let Some(event) = events.next().await {
                if matches!(event, Ok(noq::PathEvent::Abandoned { .. })) {
                    return true;
                }
            }
            false
        })
        .await;
        assert!(
            dialed.close_reason().is_none() && is_relay_selected(&dialed),
            "the connection stays on the relay"
        );
        client.close().await;
        server.close().await;
        Ok(ended.unwrap_or(false))
    }

    /// A path that does not open has the path idle timeout too, on the client and on the server.
    #[tokio::test]
    #[traced_test]
    async fn test_path_that_does_not_open_idles_out() -> Result<()> {
        for side in [Side::Client, Side::Server] {
            assert!(
                a_path_with_no_answer_ends_on(side).await?,
                "{side:?}: the path that does not open stays"
            );
        }
        Ok(())
    }

    /// Paths that do not open give their places to a path that opens.
    #[tokio::test]
    #[traced_test]
    async fn test_paths_that_do_not_open_give_their_places_back() -> Result<()> {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let (s1, s2) = (SecretKey::generate(), SecretKey::generate());
        let t1 = network.create_transport(s1.public())?;
        let t2 = network.create_transport(s2.public())?;
        let config = EndpointConfig::default().with_relay(relay_map);
        let short = QuicTransportConfig::builder()
            .default_path_max_idle_timeout(Duration::from_secs(1))
            .build();
        let ep1 = endpoint_builder(s1, t1, config.clone())
            .transport_config(short)
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let relay_only = EndpointAddr::from_parts(
            s2.public(),
            ep2.addr().addrs.into_iter().filter(|a| a.is_relay()),
        );
        let conn = ep1.connect(relay_only, ECHO_ALPN).await?;

        let mut silent = Vec::new();
        for _ in 0..MAX_MULTIPATH_PATHS {
            let nobody = SecretKey::generate().public();
            network.create_transport(nobody)?;
            silent.push(TransportAddr::Custom(to_custom_addr(nobody)));
        }
        let silent = EndpointAddr::from_parts(s2.public(), silent);
        for addr in [silent, custom_only_addr(s2.public())] {
            let resolved = ep1.inner().anyerr()?.resolve_remote(addr).await;
            resolved.anyerr()?.anyerr()?;
        }
        let opened = tokio::time::timeout(Duration::from_secs(10), async {
            while !is_custom_selected(&conn) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            opened.is_ok(),
            "the path that answers opens, paths: {:?}",
            conn.paths()
        );
        verify_echo(&conn, b"after the silent ones").await?;
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A connection whose only path is idle opens a path to its relay, and to no other address.
    #[tokio::test]
    #[traced_test]
    async fn test_an_idle_only_path_opens_the_relay_path() -> Result<()> {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let network = TestNetwork::new();
        let (s1, s2) = (SecretKey::generate(), SecretKey::generate());
        let t2 = network.create_transport(s2.public())?;
        let nobody = SecretKey::generate().public();
        network.create_transport(nobody)?;
        let sent_to_nobody = || {
            let network = network.inner.lock().expect("poisoned");
            network.channels[&nobody].1.len()
        };
        let left = Arc::new(AtomicIsize::new(isize::MAX));
        let silent = FallsSilent {
            inner: network.create_transport(s1.public())?,
            peer: to_custom_addr(s2.public()),
            left: left.clone(),
        };
        let quick = QuicTransportConfig::builder()
            .default_path_max_idle_timeout(Duration::from_secs(1))
            .default_path_keep_alive_interval(Duration::from_millis(200))
            .build();
        let config = EndpointConfig::default().with_relay(relay_map.clone());
        let ep1 = Endpoint::builder(presets::Minimal)
            .secret_key(s1)
            .relay_mode(RelayMode::Custom(relay_map))
            .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
            .clear_ip_transports()
            .add_custom_transport(Arc::new(silent))
            .transport_config(quick)
            .bind()
            .await?;
        let ep2 = endpoint_builder(s2.clone(), t2, config).bind().await?;
        ep1.online().await;
        ep2.online().await;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let mut addr = mixed_addr(&ep2, s2.public());
        addr.addrs
            .insert(TransportAddr::Custom(to_custom_addr(nobody)));
        let conn = ep1.connect(addr, ECHO_ALPN).await?;

        let relay_path = || conn.paths().iter().find(|p| p.is_relay()).map(|p| p.id());
        let opened = tokio::time::timeout(Duration::from_secs(5), async {
            while relay_path().is_none() || !is_custom_selected(&conn) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(opened.await.is_ok(), "2 paths, paths: {:?}", conn.paths());
        let relay = relay_path().and_then(|id| conn.noq_connection().path(id));
        relay.expect("an open path").close().anyerr()?;
        // More than the idle timeout, and the path to nobody ends too.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(relay_path(), None, "the only path is not idle");

        let before = sent_to_nobody();
        left.store(0, Ordering::Relaxed);
        let echo = verify_echo(&conn, b"over the relay");
        let echoed = tokio::time::timeout(Duration::from_secs(10), echo).await;
        echoed.anyerr()??;
        assert!(is_relay_selected(&conn), "paths: {:?}", conn.paths());
        assert_eq!(sent_to_nobody(), before, "only the relay is tried again");
        conn.close(0u32.into(), b"done");
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The only path of a connection stays when it is idle, and it does not hold the connection: when
    /// the peer is silent, the connection ends at its own idle timeout.
    #[tokio::test]
    #[traced_test]
    async fn test_a_connection_with_an_idle_only_path_ends_at_its_own_idle_timeout() -> Result<()> {
        let network = TestNetwork::new();
        let (s1, s2) = (SecretKey::generate(), SecretKey::generate());
        let left = Arc::new(AtomicIsize::new(isize::MAX));
        let silent = FallsSilent {
            inner: network.create_transport(s1.public())?,
            peer: to_custom_addr(s2.public()),
            left: left.clone(),
        };
        let idle = Duration::from_secs(6);
        let config = QuicTransportConfig::builder()
            .default_path_max_idle_timeout(idle / 2)
            .default_path_keep_alive_interval(Duration::from_millis(200))
            .max_idle_timeout(Some(idle.try_into().anyerr()?))
            .build();
        let endpoint = |key: SecretKey| {
            Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
        };
        let ep1 = endpoint(s1)
            .add_custom_transport(Arc::new(silent))
            .transport_config(config)
            .bind()
            .await?;
        let ep2 = endpoint(s2.clone())
            .add_custom_transport(network.create_transport(s2.public())?)
            .bind()
            .await?;
        let router = Router::builder(ep2.clone()).accept(ECHO_ALPN, Echo).spawn();
        let conn = ep1
            .connect(custom_only_addr(s2.public()), ECHO_ALPN)
            .await?;
        verify_echo(&conn, b"the peer answers").await?;

        left.store(0, Ordering::Relaxed);
        let silent_since = Instant::now();
        tokio::time::sleep(idle * 3 / 4).await;
        assert_eq!(conn.paths().len(), 1, "the only path stays");
        assert!(conn.close_reason().is_none(), "the connection is open");

        let closed = tokio::time::timeout(idle * 3, conn.closed()).await;
        assert!(
            matches!(closed, Ok(ConnectionError::TimedOut)),
            "the end of the connection: {closed:?}"
        );
        let after = silent_since.elapsed();
        assert!(
            after < idle + Duration::from_secs(2),
            "the connection ended {after:?} after the peer fell silent"
        );
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// A client with 1 IP address and a server with none, connected over the custom transport.
    async fn connected_with_no_direct_path() -> Result<(Endpoint, Endpoint, Connection, Connection)>
    {
        let network = TestNetwork::new();
        let endpoint = |key: SecretKey| -> Result<Builder> {
            let transport = network.create_transport(key.public())?;
            Ok(Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Disabled)
                .alpns(vec![ECHO_ALPN.to_vec()])
                .clear_ip_transports()
                .add_custom_transport(transport))
        };
        let client = endpoint(SecretKey::generate())?
            .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
            .anyerr()?
            .bind()
            .await?;
        let server = endpoint(SecretKey::generate())?.bind().await?;
        let (dialed, accepted) = connect(&client, &server).await?;
        Ok((client, server, dialed, accepted))
    }

    async fn connect(client: &Endpoint, server: &Endpoint) -> Result<(Connection, Connection)> {
        let accepting = async {
            server
                .accept()
                .await
                .expect("an open endpoint")
                .await
                .anyerr()
        };
        let dialing = client.connect(custom_only_addr(server.id()), ECHO_ALPN);
        let (dialed, accepted) = tokio::join!(dialing, accepting);
        Ok((dialed?, accepted?))
    }

    /// The seconds from now at which `client` tries to get a direct path, from 1 s to `limit` s.
    async fn tries_in(limit: u64, client: &Endpoint) -> Vec<u64> {
        let tries = || client.metrics().socket.holepunch_attempts.get();
        // Each look is between two full seconds.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut at = Vec::new();
        let mut before = tries();
        for second in 1..=limit {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = tries();
            assert!(now <= before + 1, "more than 1 try at {second} s");
            if now > before {
                at.push(second);
            }
            before = now;
        }
        at
    }

    /// The time between two tries for a direct path doubles from 5 s up to 1 minute.
    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_the_tries_for_a_direct_path_have_a_back_off() -> Result<()> {
        let (client, _server, _dialed, _accepted) = connected_with_no_direct_path().await?;
        assert_eq!(tries_in(200, &client).await, [5, 15, 35, 75, 135, 195]);
        Ok(())
    }

    /// A new connection does not wait for the back-off of the one before it.
    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_a_new_connection_starts_the_tries_again() -> Result<()> {
        let (client, server, dialed, _accepted) = connected_with_no_direct_path().await?;
        tokio::time::sleep(Duration::from_secs(42)).await;
        dialed.close(0u32.into(), b"done");
        let (_dialed, _accepted) = connect(&client, &server).await?;
        assert_eq!(tries_in(12, &client).await, [5]);
        Ok(())
    }

    /// A new address of the remote does not wait for the back-off of the addresses before it.
    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_a_new_address_starts_the_tries_again() -> Result<()> {
        let (client, _server, _dialed, accepted) = connected_with_no_direct_path().await?;
        tokio::time::sleep(Duration::from_secs(42)).await;
        let nobody = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).anyerr()?;
        let accepted = accepted.noq_connection();
        accepted
            .add_nat_traversal_address(nobody.local_addr().anyerr()?)
            .anyerr()?;
        assert_eq!(tries_in(12, &client).await, [5]);
        Ok(())
    }

    /// A connection that loses its direct path gets one again soon.
    #[tokio::test]
    #[traced_test]
    async fn test_a_direct_path_that_ends_is_followed_by_a_new_one() -> Result<()> {
        let network = TestNetwork::new();
        let endpoint = |key: SecretKey| -> Result<Builder> {
            let transport = network.create_transport(key.public())?;
            Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Disabled)
                .alpns(vec![ECHO_ALPN.to_vec()])
                .clear_ip_transports()
                .add_custom_transport(transport)
                .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
                .anyerr()
        };
        let client = endpoint(SecretKey::generate())?.bind().await?;
        let server = endpoint(SecretKey::generate())?.bind().await?;
        let dialing = Instant::now();
        let (dialed, _accepted) = connect(&client, &server).await?;
        let direct = || {
            let paths = dialed.paths();
            paths
                .iter()
                .filter(|p| p.is_ip())
                .map(|p| p.id())
                .collect::<Vec<_>>()
        };
        let until = async |is_direct: bool, limit: Instant| {
            let changed = async {
                while direct().is_empty() == is_direct {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout_at(limit, changed).await.is_ok()
        };
        let second_check = dialing + Duration::from_secs(15);
        assert!(
            until(true, second_check).await,
            "the connection gets a direct path"
        );
        // The first check, after 5 s, is over. The second one comes 15 s after the connection.
        tokio::time::sleep(Duration::from_secs(6)).await;
        for id in direct() {
            let path = dialed.noq_connection().path(id).expect("an open path");
            path.close().anyerr()?;
        }
        assert!(
            until(false, second_check).await,
            "the direct path ends, paths: {:?}",
            dialed.paths()
        );
        assert!(
            until(true, second_check).await,
            "a new direct path before the second check, paths: {:?}",
            dialed.paths()
        );
        Ok(())
    }

    /// A client and a server with no IP address, connected over the custom transport.
    async fn connected_with_no_address() -> Result<(Endpoint, Endpoint, Connection, Connection)> {
        let network = TestNetwork::new();
        let endpoint = || -> Result<Builder> {
            let key = SecretKey::generate();
            let transport = network.create_transport(key.public())?;
            Ok(Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .relay_mode(RelayMode::Disabled)
                .alpns(vec![ECHO_ALPN.to_vec()])
                .clear_ip_transports()
                .add_custom_transport(transport))
        };
        let client = endpoint()?.bind().await?;
        let server = endpoint()?.bind().await?;
        let (dialed, accepted) = connect(&client, &server).await?;
        Ok((client, server, dialed, accepted))
    }

    /// An endpoint with no local address has nothing to offer for a direct path, so it does not try.
    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_there_is_no_try_for_a_direct_path_without_a_local_address() -> Result<()> {
        let (client, _server, _dialed, _accepted) = connected_with_no_address().await?;
        assert_eq!(tries_in(200, &client).await, [0; 0]);
        Ok(())
    }

    /// The first local address starts a try at once, however long the endpoint had none.
    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_the_first_local_address_starts_a_try_at_once() -> Result<()> {
        let (client, _server, _dialed, _accepted) = connected_with_no_address().await?;
        // The next check of the back-off is far away.
        tokio::time::sleep(Duration::from_secs(80)).await;
        let tries = || client.metrics().socket.holepunch_attempts.get();
        let before = tries();
        let nobody = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).anyerr()?;
        client
            .add_external_addr(nobody.local_addr().anyerr()?)
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(tries() - before, 1);
        assert_eq!(tries_in(12, &client).await, [5]);
        Ok(())
    }
}
