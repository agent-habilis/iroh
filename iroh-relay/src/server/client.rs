//! The server-side representation of an ongoing client relaying connection.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use iroh_base::EndpointId;
use n0_error::{e, stack_error};
use n0_future::{SinkExt, StreamExt};
use rand::RngExt;
use time::{Date, OffsetDateTime};
use tokio::{
    sync::{
        mpsc::{self, error::TrySendError},
        watch,
    },
    time::MissedTickBehavior,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tracing::{Instrument, debug, trace, warn};

use crate::{
    PingTracker,
    defaults::timeouts::SERVER_WRITE_TIMEOUT,
    http::ProtocolVersion,
    protos::{
        relay::{
            ClientToRelayMsg, Datagrams, PER_CLIENT_SEND_QUEUE_DEPTH, PING_INTERVAL,
            RelayToClientMsg, Status,
        },
        streams::BytesStreamSink,
    },
    server::{
        ConnectionId, MAX_QUEUED_BYTES_PER_CLIENT, OnDisconnectGuard,
        clients::Clients,
        metrics::Metrics,
        streams::{RecvError as RelayRecvError, RelayedStream, SendError as RelaySendError},
    },
};

/// Bytes counted in the queue of 1 client and in the total, until dropped.
#[derive(Debug)]
struct Reservation {
    client: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    len: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.client.fetch_sub(self.len, Ordering::Relaxed);
        self.total.fetch_sub(self.len, Ordering::Relaxed);
    }
}

/// A request to write a dataframe to a Client
#[derive(Debug, Clone)]
pub(super) struct Packet {
    /// The sender of the packet
    src: EndpointId,
    /// The data packet bytes.
    data: Datagrams,
    /// `None` only in tests that fill the queue by hand.
    _reserved: Option<Arc<Reservation>>,
}

/// Configuration for a client connection.
///
/// Generic over the stream type to support different WebSocket implementations.
#[derive(Debug)]
#[non_exhaustive]
pub struct Config<S> {
    /// Reports the disconnect once the connection ends.
    ///
    /// Also the owner of this connection's [`EndpointId`] and [`ConnectionId`].
    pub guard: OnDisconnectGuard,
    /// The relayed stream connection
    pub stream: RelayedStream<S>,
    /// Write timeout for the client connection
    pub write_timeout: Duration,
    /// Channel capacity for internal message queues
    pub channel_capacity: usize,
    /// Protocol version negotiated for this client
    pub protocol_version: ProtocolVersion,
    /// Optional signal to inform the client when it is being rate-limited.
    ///
    /// When set, the connection actor notifies the client once with a
    /// [`Status::RateLimited`] message when the rate-limited counter first
    /// becomes non-zero.
    pub(crate) rate_limited: Option<watch::Receiver<u64>>,
}

impl<S> Config<S> {
    /// Creates a new config with sensible default values for `write_timeout` and `channel_capacity`.
    ///
    /// The endpoint and connection ids are taken from `guard`.
    pub fn new(
        guard: OnDisconnectGuard,
        stream: RelayedStream<S>,
        protocol_version: ProtocolVersion,
    ) -> Self {
        Self {
            guard,
            stream,
            protocol_version,
            write_timeout: SERVER_WRITE_TIMEOUT,
            channel_capacity: PER_CLIENT_SEND_QUEUE_DEPTH,
            rate_limited: None,
        }
    }
}

/// The [`Server`] side representation of a [`Client`]'s connection.
///
/// [`Server`]: crate::server::Server
/// [`Client`]: crate::client::Client
#[derive(Debug)]
pub(super) struct Client {
    /// Identity of the connected peer.
    endpoint_id: EndpointId,
    /// Connection identifier.
    connection_id: ConnectionId,
    /// Used to close the connection loop.
    done: CancellationToken,
    /// Actor handle.
    handle: AbortOnDropHandle<()>,
    /// Channel to send packets intended for the client.
    packet_queue: mpsc::Sender<Packet>,
    /// Datagram bytes in `packet_queue`.
    queued: Arc<AtomicUsize>,
    /// Datagram bytes in the queues of all clients.
    queued_total: Arc<AtomicUsize>,
    /// The most bytes in `queued_total`.
    queued_limit: usize,
    /// Channel to send non-packet messages to the client.
    message_queue: mpsc::Sender<RelayToClientMsg>,
    /// Relay protocol version negotiated for this client.
    protocol_version: ProtocolVersion,
}

impl Client {
    /// Creates a client from a connection & starts a read and write loop to handle io to and from
    /// the client
    ///
    /// The `guard` is moved into the connection actor and reports the disconnect to access
    /// control once the connection ends.
    ///
    /// Call [`Client::shutdown`] to close the read and write loops before dropping the [`Client`]
    pub(super) fn new<S>(config: Config<S>, clients: &Clients, metrics: Arc<Metrics>) -> Client
    where
        S: BytesStreamSink + Send + 'static,
    {
        let Config {
            guard,
            stream,
            write_timeout,
            channel_capacity,
            protocol_version,
            rate_limited,
        } = config;
        let endpoint_id = guard.endpoint_id;
        let connection_id = guard.connection_id;

        let (packet_send_queue_s, packet_send_queue_r) = mpsc::channel(channel_capacity);
        let (message_send_queue_s, message_send_queue_r) = mpsc::channel(channel_capacity);
        let done = CancellationToken::new();

        let actor = Actor {
            stream,
            timeout: write_timeout,
            packet_send_queue: packet_send_queue_r,
            message_send_queue: message_send_queue_r,
            guard,
            clients: clients.clone(),
            client_counter: ClientCounter::default(),
            ping_tracker: PingTracker::default(),
            protocol_version,
            rate_limited,
            metrics,
        };

        // start io loop
        let io_done = done.clone();
        let handle = tokio::task::spawn(actor.run(io_done).instrument(tracing::info_span!(
            "client-connection-actor",
            remote_endpoint = %endpoint_id.fmt_short(),
            connection_id = %connection_id
        )));

        Client {
            endpoint_id,
            connection_id,
            handle: AbortOnDropHandle::new(handle),
            done,
            packet_queue: packet_send_queue_s,
            queued: Arc::default(),
            queued_total: clients.queued_total(),
            queued_limit: clients.send_queue_bytes(),
            message_queue: message_send_queue_s,
            protocol_version,
        }
    }

    pub(super) fn connection_id(&self) -> ConnectionId {
        self.connection_id
    }

    /// Shutdown the reader and writer loops and closes the connection.
    ///
    /// Any shutdown errors will be logged as warnings.
    pub(super) async fn shutdown(self) {
        self.start_shutdown();
        if let Err(e) = self.handle.await {
            warn!(
                remote_endpoint = %self.endpoint_id.fmt_short(),
                "error closing actor loop: {e:#?}",
            );
        };
    }

    /// Starts the process of shutdown.
    pub(super) fn start_shutdown(&self) {
        self.done.cancel();
    }

    pub(super) fn try_send_packet(
        &self,
        src: EndpointId,
        data: Datagrams,
    ) -> Result<(), TrySendError<Packet>> {
        let len = data.contents.len();
        let before = self.queued.fetch_add(len, Ordering::Relaxed);
        let total_before = self.queued_total.fetch_add(len, Ordering::Relaxed);
        let mut packet = Packet {
            src,
            data,
            _reserved: Some(Arc::new(Reservation {
                client: self.queued.clone(),
                total: self.queued_total.clone(),
                len,
            })),
        };
        // An empty queue takes 1 packet whatever the total, so that slow
        // receivers cannot stop the traffic of the others.
        let over =
            before + len > MAX_QUEUED_BYTES_PER_CLIENT || total_before + len > self.queued_limit;
        if before > 0 && over {
            return Err(TrySendError::Full(packet));
        }
        // The queued datagram holds a buffer of its own, so that the counted bytes equal the
        // memory that the queue holds.
        packet.data.contents = bytes::Bytes::copy_from_slice(&packet.data.contents);
        self.packet_queue.try_send(packet)
    }

    /// Packets that the connection did not take from the queue.
    #[cfg(test)]
    pub(super) fn packets_waiting(&self) -> usize {
        self.packet_queue.max_capacity() - self.packet_queue.capacity()
    }

    pub(super) fn try_send_peer_gone(
        &self,
        key: EndpointId,
    ) -> Result<(), TrySendError<RelayToClientMsg>> {
        self.message_queue
            .try_send(RelayToClientMsg::EndpointGone(key))
    }

    pub(super) fn try_send_health(
        &self,
        status: Status,
    ) -> Result<(), TrySendError<RelayToClientMsg>> {
        let message = match self.protocol_version {
            ProtocolVersion::V2 | ProtocolVersion::V3 => RelayToClientMsg::Status(status),
            ProtocolVersion::V1 => RelayToClientMsg::Health {
                problem: status.to_string(),
            },
        };
        self.message_queue.try_send(message)
    }
}

/// Completes when `rx` observes the connection being rate-limited.
///
/// Pends forever when `rx` is `None`, i.e. when no rate-limit signal is configured.
async fn rate_limited_signal(rx: &mut Option<watch::Receiver<u64>>) -> bool {
    match rx {
        Some(rx) => match rx.changed().await {
            Ok(()) => *rx.borrow_and_update() > 0,
            // The sender lives inside this actor's stream, so it cannot drop while
            // the actor runs. Report not limited to be safe.
            Err(_) => false,
        },
        None => std::future::pending().await,
    }
}

/// Error when handling an incoming frame from a client.
#[stack_error(derive, add_meta, from_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum HandleFrameError {
    #[error(transparent)]
    ForwardPacket { source: ForwardPacketError },
    #[error("Stream terminated")]
    StreamTerminated {},
    #[error(transparent)]
    Recv { source: RelayRecvError },
    #[error(transparent)]
    Send { source: WriteFrameError },
}

/// Error when writing a frame to a client.
#[stack_error(derive, add_meta, from_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum WriteFrameError {
    #[error(transparent)]
    Stream { source: RelaySendError },
    #[error(transparent)]
    Timeout {
        #[error(std_err)]
        source: tokio::time::error::Elapsed,
    },
}

/// Run error
#[stack_error(derive, add_meta)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum RunError {
    #[error(transparent)]
    ForwardPacket {
        #[error(from)]
        source: ForwardPacketError,
    },
    #[error("Flush")]
    Flush { source: WriteFrameError },
    #[error(transparent)]
    HandleFrame {
        #[error(from)]
        source: HandleFrameError,
    },
    #[error("Failed to send packet")]
    PacketSend { source: WriteFrameError },
    #[error("Handle was dropped")]
    HandleDropped {},
    #[error("Writing a frame failed")]
    WriteFrame { source: WriteFrameError },
    #[error("Tick flush")]
    TickFlush { source: WriteFrameError },
}

/// Whether the error says that the client went away: its connection reset, broke, or ended in the
/// middle of a frame or a handshake. The client chose to leave or died, and the relay can do
/// nothing about it, so the end of its connection is not a fault of the relay. Every other error
/// stays a warning.
pub(super) fn client_went_away(error: &impl n0_error::StackError) -> bool {
    use std::io::ErrorKind;

    use n0_error::AnyError;

    use crate::protos::handshake;

    let io_went_away = |io: &std::io::Error| {
        matches!(
            io.kind(),
            ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
        )
    };

    error.stack().any(|source| {
        // The io error of the socket sits inside an `AnyError`, which a plain downcast of the
        // chain does not open.
        let io = source.downcast_ref::<std::io::Error>().or_else(|| {
            source
                .downcast_ref::<AnyError>()
                .and_then(|any| any.downcast_ref::<std::io::Error>())
        });
        if let Some(io) = io {
            return io_went_away(io);
        }
        if let Some(ws) = source
            .downcast_ref::<AnyError>()
            .and_then(|any| any.downcast_ref::<tokio_websockets::Error>())
        {
            return matches!(ws, tokio_websockets::Error::Io(io) if io_went_away(io));
        }
        matches!(
            source.downcast_ref::<handshake::Error>(),
            Some(handshake::Error::UnexpectedEnd { .. })
        )
    })
}

/// Manages all the reads and writes to this client. It periodically sends a `KEEP_ALIVE`
/// message to the client to keep the connection alive.
///
/// Call `run` to manage the input and output to and from the connection and the server.
/// Once it hits its first write error or error receiving off a channel,
/// it errors on return.
/// If writes do not complete in the given `timeout`, it will also error.
///
/// On the "write" side, the [`Actor`] can send the client:
///  - a KEEP_ALIVE frame
///  - a PEER_GONE frame to inform the client that a peer they have previously sent messages to
///    is gone from the network
///  - packets from other peers
///
/// On the "read" side, it can:
///     - receive a ping and write a pong back
///     to speak to the endpoint ID associated with that client.
#[derive(Debug)]
struct Actor<S> {
    /// IO Stream to talk to the client
    stream: RelayedStream<S>,
    /// Maximum time we wait to complete a write to the client
    timeout: Duration,
    /// Receiver for packets to be sent to the client.
    packet_send_queue: mpsc::Receiver<Packet>,
    /// Receiver for non-packet messages to be sent to the client.
    message_send_queue: mpsc::Receiver<RelayToClientMsg>,
    /// Reports the disconnect to access control when dropped.
    ///
    /// Also the owner of this connection's [`EndpointId`] and [`ConnectionId`].
    guard: OnDisconnectGuard,
    /// Reference to the other connected clients.
    clients: Clients,
    /// Statistics about the connected clients
    client_counter: ClientCounter,
    ping_tracker: PingTracker,
    /// Relay protocol version negotiated for this client.
    protocol_version: ProtocolVersion,
    /// Optional signal counting how often the connection has been rate-limited.
    rate_limited: Option<watch::Receiver<u64>>,
    metrics: Arc<Metrics>,
}

impl<S> Actor<S>
where
    S: BytesStreamSink,
{
    async fn run(mut self, done: CancellationToken) {
        // Note the accept and disconnects metrics must be in a pair.  Technically the
        // connection is accepted long before this in the HTTP server, but it is clearer to
        // handle the metric here.
        self.metrics.accepts.inc();
        if self.client_counter.update(self.guard.endpoint_id()) {
            self.metrics.unique_client_keys.inc();
        }
        match self.run_inner(done).await {
            Err(e) if client_went_away(&e) => {
                debug!("client went away: {e:#}, exiting");
            }
            Err(e) => {
                warn!("actor errored {e:#}, exiting");
            }
            Ok(()) => {
                debug!("actor finished, exiting");
            }
        }

        self.clients.unregister(self.guard, &self.metrics);
        self.metrics.disconnects.inc();
    }

    async fn run_inner(&mut self, done: CancellationToken) -> Result<(), RunError> {
        // Add some jitter to ping pong interactions, to avoid all pings being sent at the same time
        let next_interval = || {
            let random_secs = rand::rng().random_range(1..=5);
            Duration::from_secs(random_secs) + PING_INTERVAL
        };

        let mut ping_interval = tokio::time::interval(next_interval());
        // ticks immediately
        ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ping_interval.tick().await;

        let mut rate_limit_notified = false;

        loop {
            tokio::select! {
                biased;

                _ = done.cancelled() => {
                    trace!("actor loop cancelled, exiting");
                    // final flush
                    self.flush()
                        .await
                        .map_err(|err| e!(RunError::Flush, err))?;
                    break;
                }
                limited = rate_limited_signal(&mut self.rate_limited), if !rate_limit_notified => {
                    // Notify the client once per connection.
                    // V1 clients are not notified.
                    rate_limit_notified = true;
                    if limited && self.protocol_version >= ProtocolVersion::V2 {
                        debug!("connection is rate-limited, notifying client");
                        self.write_frame(RelayToClientMsg::Status(Status::RateLimited))
                            .await
                            .map_err(|err| e!(RunError::WriteFrame, err))?;
                    }
                }
                maybe_frame = self.stream.next() => {
                    let Some(frame) = maybe_frame else {
                        trace!("client closed the stream, exiting");
                        break;
                    };
                    self
                        .handle_frame(frame)
                        .await?;
                    // reset the ping interval, we just received a message
                    ping_interval.reset();
                }
                // Second priority, sending regular packets
                packet = self.packet_send_queue.recv() => {
                    let packet = packet.ok_or_else(|| e!(RunError::HandleDropped))?;
                    self.send_packet(packet)
                        .await
                        .map_err(|err| e!(RunError::PacketSend, err))?;
                }
                // Last priority, sending other message
                message = self.message_send_queue.recv() => {
                    let message = message.ok_or_else(|| e!(RunError::HandleDropped))?;
                    trace!("send {message:?}");
                    self.write_frame(message)
                        .await
                        .map_err(|err| e!(RunError::WriteFrame, err))?;
                }
                _ = self.ping_tracker.timeout() => {
                    trace!("pong timed out");
                    break;
                }
                _ = ping_interval.tick() => {
                    trace!("keep alive ping");
                    // new interval
                    ping_interval.reset_after(next_interval());
                    let data = self.ping_tracker.new_ping();
                    self.write_frame(RelayToClientMsg::Ping(data))
                        .await
                        .map_err(|err| e!(RunError::WriteFrame, err))?;
                }
            }

            self.flush()
                .await
                .map_err(|err| e!(RunError::TickFlush, err))?;
        }
        Ok(())
    }

    /// Writes the given frame to the connection.
    ///
    /// Errors if the send does not happen within the `timeout` duration
    async fn write_frame(&mut self, frame: RelayToClientMsg) -> Result<(), WriteFrameError> {
        tokio::time::timeout(self.timeout, self.stream.send(frame)).await??;
        Ok(())
    }

    /// Flushes the connection.
    ///
    /// Errors if the flush does not happen within the `timeout` duration
    async fn flush(&mut self) -> Result<(), WriteFrameError> {
        tokio::time::timeout(self.timeout, self.stream.flush()).await??;
        Ok(())
    }

    /// Writes contents to the client in a `RECV_PACKET` frame.
    ///
    /// Errors if the send does not happen within the `timeout` duration
    /// Does not flush.
    async fn send_raw(&mut self, packet: Packet) -> Result<(), WriteFrameError> {
        let remote_endpoint_id = packet.src;
        let datagrams = packet.data;

        if let Ok(len) = datagrams.contents.len().try_into() {
            self.metrics.bytes_sent.inc_by(len);
        }
        self.write_frame(RelayToClientMsg::Datagrams {
            remote_endpoint_id,
            datagrams,
        })
        .await
    }

    async fn send_packet(&mut self, packet: Packet) -> Result<(), WriteFrameError> {
        trace!("send packet");
        match self.send_raw(packet).await {
            Ok(()) => {
                self.metrics.send_packets_sent.inc();
                Ok(())
            }
            // If a packet exceeds the max packet size, that is an issue
            // with the sender, not the receiver. Don't drop the connection
            // to the receiver, just drop the packet.
            Err(WriteFrameError::Stream {
                source: RelaySendError::ExceedsMaxPacketSize { size, .. },
                ..
            }) => {
                debug!(size, "dropping packet: exceeds max packet size");
                self.metrics.send_packets_dropped.inc();
                Ok(())
            }
            Err(err) => {
                self.metrics.send_packets_dropped.inc();
                Err(err)
            }
        }
    }

    /// Handles frame read results.
    async fn handle_frame(
        &mut self,
        frame: Result<ClientToRelayMsg, RelayRecvError>,
    ) -> Result<(), HandleFrameError> {
        trace!(?frame, "handle incoming frame");
        let frame = frame?;

        match frame {
            ClientToRelayMsg::Datagrams {
                dst_endpoint_id: dst_key,
                datagrams,
            } => {
                let packet_len = datagrams.contents.len();
                if let Err(err @ ForwardPacketError { .. }) =
                    self.handle_frame_send_packet(dst_key, datagrams)
                {
                    debug!("failed to handle send packet frame: {err:#}");
                }
                self.metrics.bytes_recv.inc_by(packet_len as u64);
            }
            ClientToRelayMsg::Ping(data) => {
                self.metrics.got_ping.inc();
                // TODO: add rate limiter
                self.write_frame(RelayToClientMsg::Pong(data)).await?;
                self.metrics.sent_pong.inc();
            }
            ClientToRelayMsg::Pong(data) => {
                self.ping_tracker.pong_received(data);
            }
        }
        Ok(())
    }

    fn handle_frame_send_packet(
        &self,
        dst: EndpointId,
        data: Datagrams,
    ) -> Result<(), ForwardPacketError> {
        self.metrics.send_packets_recv.inc();
        self.clients
            .send_packet(dst, data, self.guard.endpoint_id(), &self.metrics)?;

        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum SendError {
    Full,
    Closed,
}

/// Error returned when forwarding a packet to a client fails.
///
/// This error occurs when the relay server cannot deliver a packet to its intended
/// recipient, typically due to the client's send queue being full or the client
/// disconnecting.
#[stack_error(derive, add_meta)]
#[error("failed to forward packet: {reason:?}")]
pub struct ForwardPacketError {
    pub(crate) reason: SendError,
}

/// Tracks how many unique endpoints have been seen during the last day.
#[derive(Debug)]
struct ClientCounter {
    clients: HashSet<EndpointId>,
    last_clear_date: Date,
}

impl Default for ClientCounter {
    fn default() -> Self {
        Self {
            clients: HashSet::new(),
            last_clear_date: OffsetDateTime::now_utc().date(),
        }
    }
}

impl ClientCounter {
    fn check_and_clear(&mut self) {
        let today = OffsetDateTime::now_utc().date();
        if today != self.last_clear_date {
            self.clients.clear();
            self.last_clear_date = today;
        }
    }

    /// Marks this endpoint as seen, returns whether it is new today or not.
    fn update(&mut self, client: EndpointId) -> bool {
        self.check_and_clear();
        self.clients.insert(client)
    }
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;
    use n0_error::{Result, StdResultExt, bail_any};
    use n0_future::Stream;
    use n0_tracing_test::traced_test;
    use rand::SeedableRng;
    use tracing::info;

    use super::*;
    use crate::{
        client::conn::Conn,
        http::ProtocolVersion,
        protos::{
            common::FrameType,
            relay::{MAX_PACKET_SIZE, Status},
            streams::WsBytesFramed,
        },
        server::streams::{MaybeTlsStream, RateLimited, ServerRelayedStream},
    };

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
                    bail_any!(
                        "Unexpected frame, got {:?}, but expected {:?}",
                        frame.typ(),
                        frame_type
                    );
                }
                Ok(frame)
            }
            Some(Err(err)) => Err(err).anyerr(),
            None => bail_any!("Unexpected EOF, expected frame {frame_type:?}"),
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn test_client_actor_basic() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

        let (send_queue_s, send_queue_r) = mpsc::channel(10);
        let (message_s, message_r) = mpsc::channel(10);

        let endpoint_id = SecretKey::from_bytes(&rng.random()).public();
        let (io, io_rw) = tokio::io::duplex(1024);
        let mut io_rw = Conn::test(io_rw, Default::default());
        let stream = RelayedStream::test(io);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        let actor = Actor {
            stream,
            timeout: Duration::from_secs(1),
            packet_send_queue: send_queue_r,
            message_send_queue: message_r,
            guard: OnDisconnectGuard::empty(endpoint_id),
            clients: clients.clone(),
            client_counter: ClientCounter::default(),
            ping_tracker: PingTracker::default(),
            protocol_version: ProtocolVersion::V2,
            rate_limited: None,
            metrics,
        };

        let done = CancellationToken::new();
        let io_done = done.clone();
        let handle = tokio::task::spawn(async move { actor.run(io_done).await });

        // Write tests
        println!("-- write");
        let data = b"hello world!";

        // send packet
        println!("  send packet");
        let packet = Packet {
            src: endpoint_id,
            data: Datagrams::from(&data[..]),
            _reserved: None,
        };
        send_queue_s
            .send(packet.clone())
            .await
            .std_context("send")?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut io_rw)
            .await
            .anyerr()?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: endpoint_id,
                datagrams: data.to_vec().into()
            }
        );

        // send peer_gone
        println!("send peer gone");
        message_s
            .send(RelayToClientMsg::EndpointGone(endpoint_id))
            .await
            .std_context("send")?;
        let frame = recv_frame(FrameType::EndpointGone, &mut io_rw)
            .await
            .anyerr()?;
        assert_eq!(frame, RelayToClientMsg::EndpointGone(endpoint_id));

        // Read tests
        println!("--read");

        // send ping, expect pong
        let data = b"pingpong";
        io_rw.send(ClientToRelayMsg::Ping(*data)).await?;

        // recv pong
        println!(" recv pong");
        let frame = recv_frame(FrameType::Pong, &mut io_rw).await?;
        assert_eq!(frame, RelayToClientMsg::Pong(*data));

        let target = SecretKey::from_bytes(&rng.random()).public();

        // send packet
        println!("  send packet");
        let data = b"hello world!";
        io_rw
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: target,
                datagrams: Datagrams::from(data),
            })
            .await
            .std_context("send")?;

        done.cancel();
        handle.await.std_context("join")?;
        Ok(())
    }

    fn test_client_builder(
        key: EndpointId,
        protocol_version: ProtocolVersion,
    ) -> (Config<WsBytesFramed<RateLimited<MaybeTlsStream>>>, Conn) {
        let (server, client) = tokio::io::duplex(1024);
        let guard = OnDisconnectGuard::empty(key);
        let mut config = Config::new(guard, ServerRelayedStream::test(server), protocol_version);
        config.write_timeout = Duration::from_secs(1);
        config.channel_capacity = 10;
        (config, Conn::test(client, protocol_version))
    }

    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn actor_exits_when_client_leaves_pongs_unread() -> Result {
        let key = SecretKey::from_bytes(&[1u8; 32]).public();
        let (server, client) = tokio::io::duplex(1024);
        let mut config = Config::new(
            OnDisconnectGuard::empty(key),
            ServerRelayedStream::test(server),
            ProtocolVersion::V2,
        );
        config.write_timeout = Duration::from_secs(1);
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(config, metrics.clone());

        let mut ws = tokio_websockets::ClientBuilder::new().take_over(client);
        for _ in 0..64 {
            ws.send(tokio_websockets::Message::ping(vec![0u8; 125]))
                .await
                .ok();
        }
        let pong = ClientToRelayMsg::Pong([0u8; 8]).to_bytes().freeze();
        ws.send(tokio_websockets::Message::binary(pong)).await.ok();

        tokio::time::timeout(PING_INTERVAL - Duration::from_secs(1), async {
            while metrics.disconnects.get() == 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .std_context("actor still running")?;

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn shutdown_completes_while_client_leaves_pongs_unread() -> Result {
        let key = SecretKey::from_bytes(&[2u8; 32]).public();
        let (server, client) = tokio::io::duplex(1024);
        let mut config = Config::new(
            OnDisconnectGuard::empty(key),
            ServerRelayedStream::test(server),
            ProtocolVersion::V2,
        );
        config.write_timeout = Duration::from_secs(1);
        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(config, metrics.clone());

        let mut ws = tokio_websockets::ClientBuilder::new().take_over(client);
        for _ in 0..12 {
            ws.send(tokio_websockets::Message::ping(vec![0u8; 125]))
                .await
                .ok();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(metrics.disconnects.get(), 0);

        tokio::time::timeout(Duration::from_secs(10), clients.shutdown())
            .await
            .std_context("shutdown waits on the client")?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_client_v1_protocol() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, mut a_rw) = test_client_builder(a_key, ProtocolVersion::V1);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        // Verify basic packet delivery works with V1.
        let data = b"hello world v1!";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_client_v2_protocol() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, mut a_rw) = test_client_builder(a_key, ProtocolVersion::V2);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        // Verify basic packet delivery works with V2.
        let data = b"hello world v2!";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        clients.shutdown().await;
        Ok(())
    }

    /// A packet that cannot be encoded is dropped and the connection stays usable.
    #[tokio::test]
    #[traced_test]
    async fn test_unsendable_packet_is_dropped() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, mut a_rw) = test_client_builder(a_key, ProtocolVersion::V2);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        // Does not fit into a frame once the frame header is added.
        let too_large = vec![0u8; MAX_PACKET_SIZE];
        clients.send_packet(a_key, Datagrams::from(&too_large[..]), b_key, &metrics)?;

        // The next packet still arrives.
        let data = b"still here";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );
        assert_eq!(metrics.send_packets_dropped.get(), 1);

        clients.shutdown().await;
        Ok(())
    }

    /// Test for versioned protocol: v1 client should receive V1Health frame.
    #[tokio::test]
    #[traced_test]
    async fn test_duplicate_endpoint_v1_receives_v1health() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42u64);
        let key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_first, mut first_rw) = test_client_builder(key, ProtocolVersion::V1);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_first, metrics.clone());

        // Register a second client with the same endpoint ID.
        // The first client should receive a V1Health message.
        let (builder_second, _second_rw) = test_client_builder(key, ProtocolVersion::V1);
        clients.register(builder_second, metrics.clone());

        let frame = recv_frame(FrameType::Health, &mut first_rw).await?;
        assert!(
            matches!(frame, RelayToClientMsg::Health { .. }),
            "expected V1Health frame for V1 client, got {frame:?}"
        );

        clients.shutdown().await;
        Ok(())
    }

    /// Test for versioned protocol: v2 client should receive V2Health frame.
    #[tokio::test]
    #[traced_test]
    async fn test_duplicate_endpoint_v2_receives_health() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42u64);
        let key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_first, mut first_rw) = test_client_builder(key, ProtocolVersion::V2);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_first, metrics.clone());

        // Register a second client with the same endpoint ID.
        // The first client should receive a Health message (V2 frame).
        let (builder_second, _second_rw) = test_client_builder(key, ProtocolVersion::V2);
        clients.register(builder_second, metrics.clone());

        let frame = recv_frame(FrameType::Status, &mut first_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Status(Status::SameEndpointIdConnected)
        );

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_rate_limit() -> Result {
        const LIMIT: u32 = 50;
        const MAX_FRAMES: u32 = 100;

        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

        // Build the rate limited stream.
        let (io_read, io_write) = tokio::io::duplex((LIMIT * MAX_FRAMES) as _);
        let mut frame_writer = Conn::test(io_write, Default::default());
        // Rate limiter allowing LIMIT bytes/s
        let (mut stream, _limited) = RelayedStream::test_limited(io_read, LIMIT / 10, LIMIT)?;

        // Prepare a frame to send, assert its size.
        let data = Datagrams::from(b"hello world!!!!!");
        let target = SecretKey::from_bytes(&rng.random()).public();
        let frame = ClientToRelayMsg::Datagrams {
            dst_endpoint_id: target,
            datagrams: data.clone(),
        };
        let frame_len = frame.to_bytes().len();
        assert_eq!(frame_len, LIMIT as usize);

        // Send a frame, it should arrive.
        info!("-- send packet");
        frame_writer.send(frame.clone()).await.std_context("send")?;
        frame_writer.flush().await.std_context("flush")?;
        let recv_frame = tokio::time::timeout(Duration::from_millis(500), stream.next())
            .await
            .expect("timeout")
            .expect("option")
            .expect("ok");
        assert_eq!(recv_frame, frame);

        // Next frame does not arrive.
        info!("-- send packet");
        frame_writer.send(frame.clone()).await.std_context("send")?;
        frame_writer.flush().await.std_context("flush")?;
        let res = tokio::time::timeout(Duration::from_millis(100), stream.next()).await;
        assert!(res.is_err(), "expecting a timeout");
        info!("-- timeout happened");

        // Wait long enough.
        info!("-- sleep");
        tokio::time::sleep(Duration::from_secs(1)).await;

        // Frame arrives.
        let recv_frame = tokio::time::timeout(Duration::from_millis(500), stream.next())
            .await
            .expect("timeout")
            .expect("option")
            .expect("ok");
        assert_eq!(recv_frame, frame);

        Ok(())
    }

    /// A client whose connection is rate-limited receives a [`Status::RateLimited`] notice.
    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn test_rate_limit_notice() -> Result {
        const LIMIT: u32 = 50;

        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let key = SecretKey::from_bytes(&rng.random()).public();
        let target = SecretKey::from_bytes(&rng.random()).public();

        let (server_io, client_io) = tokio::io::duplex(4096);
        // Rate limiter allowing LIMIT bytes/s with a burst size below a single frame.
        let (stream, limited) = ServerRelayedStream::test_limited(server_io, LIMIT / 10, LIMIT)?;
        let mut config = Config::new(OnDisconnectGuard::empty(key), stream, ProtocolVersion::V2);
        config.write_timeout = Duration::from_secs(1);
        config.channel_capacity = 10;
        config.rate_limited = Some(limited);
        let mut conn = Conn::test(client_io, ProtocolVersion::V2);

        let clients = Clients::default();
        clients.register(config, Arc::new(Metrics::default()));

        // A single frame larger than the burst size trips the rate limiter.
        conn.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: target,
            datagrams: Datagrams::from(b"hello world!!!!!"),
        })
        .await?;

        let frame = recv_frame(FrameType::Status, &mut conn).await?;
        assert_eq!(frame, RelayToClientMsg::Status(Status::RateLimited));

        clients.shutdown().await;
        Ok(())
    }

    /// A stream that fails its first read with `error`, as the socket of a client that is gone
    /// does, and ends after it.
    struct FailsOnRead(Option<std::io::Error>);

    impl Stream for FailsOnRead {
        type Item = Result<bytes::Bytes, crate::protos::streams::StreamError>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(
                self.0
                    .take()
                    // The stream of the server reports the error of its WebSocket, which holds the io
                    // error of the socket.
                    .map(|error| {
                        Err(n0_error::AnyError::from_std(tokio_websockets::Error::Io(
                            error,
                        )))
                    }),
            )
        }
    }

    impl n0_future::Sink<bytes::Bytes> for FailsOnRead {
        type Error = crate::protos::streams::StreamError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            _item: bytes::Bytes,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A stream that never has a frame to read, and fails each flush with `kind`, as the socket
    /// of a client that is gone does.
    struct FailsOnFlush(std::io::ErrorKind);

    impl Stream for FailsOnFlush {
        type Item = Result<bytes::Bytes, crate::protos::streams::StreamError>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    impl n0_future::Sink<bytes::Bytes> for FailsOnFlush {
        type Error = crate::protos::streams::StreamError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            _item: bytes::Bytes,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Err(n0_error::AnyError::from_std(
                tokio_websockets::Error::Io(std::io::Error::from(self.0)),
            )))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Runs the actor of a client on `stream` until it exits.
    async fn run_client_with_stream(stream: FailsOnRead) {
        run_client(stream, CancellationToken::new(), None).await;
    }

    /// Runs the actor of a client on `stream` until it exits. The actor has `message` to send
    /// when it starts.
    async fn run_client<S>(stream: S, done: CancellationToken, message: Option<RelayToClientMsg>)
    where
        S: Stream<Item = Result<bytes::Bytes, crate::protos::streams::StreamError>>
            + n0_future::Sink<bytes::Bytes, Error = crate::protos::streams::StreamError>
            + Unpin
            + Send
            + 'static,
    {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let (_send_queue_s, send_queue_r) = mpsc::channel(10);
        let (message_s, message_r) = mpsc::channel(10);
        if let Some(message) = message {
            message_s.send(message).await.expect("the queue has room");
        }
        let endpoint_id = SecretKey::from_bytes(&rng.random()).public();
        let actor = Actor {
            stream: RelayedStream::new(stream, crate::KeyCache::test()),
            timeout: Duration::from_secs(1),
            packet_send_queue: send_queue_r,
            message_send_queue: message_r,
            guard: OnDisconnectGuard::empty(endpoint_id),
            clients: Clients::default(),
            client_counter: ClientCounter::default(),
            ping_tracker: PingTracker::default(),
            protocol_version: ProtocolVersion::V2,
            rate_limited: None,
            metrics: Arc::new(Metrics::default()),
        };
        actor.run(done).await;
    }

    /// Runs the actor of a client whose stream fails its first read with `error`.
    async fn run_client_whose_read_fails(error: std::io::Error) {
        run_client_with_stream(FailsOnRead(Some(error))).await;
    }

    /// A client that resets, breaks or cuts its connection went away. It chose to, or it died, and
    /// the relay can do nothing about it, so the exit of its actor is not a warning.
    #[tokio::test]
    #[traced_test]
    async fn a_client_that_resets_its_connection_is_not_a_warning() {
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            run_client_whose_read_fails(std::io::Error::from(kind)).await;
        }
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .find(|line| line.contains(" WARN ") && line.contains("actor errored"))
            {
                Some(line) => Err(format!("a client that went away is a warning: {line}")),
                None => Ok(()),
            }
        });
    }

    /// A client that is gone can also show it first in a flush: the final flush of the actor,
    /// or the flush after a frame. Neither is a warning.
    #[tokio::test]
    #[traced_test]
    async fn a_client_that_is_gone_at_a_flush_is_not_a_warning() {
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
        ] {
            let done = CancellationToken::new();
            done.cancel();
            run_client(FailsOnFlush(kind), done, None).await;
            run_client(
                FailsOnFlush(kind),
                CancellationToken::new(),
                Some(RelayToClientMsg::Status(Status::RateLimited)),
            )
            .await;
        }
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .find(|line| line.contains(" WARN ") && line.contains("actor errored"))
            {
                Some(line) => Err(format!("a client that went away is a warning: {line}")),
                None => Ok(()),
            }
        });
    }

    /// Any other error at a flush is a fault that the relay must say.
    #[tokio::test]
    #[traced_test]
    async fn another_error_at_a_flush_stays_a_warning() {
        let done = CancellationToken::new();
        done.cancel();
        run_client(
            FailsOnFlush(std::io::ErrorKind::PermissionDenied),
            done,
            None,
        )
        .await;
        logs_assert(|lines: &[&str]| {
            if lines
                .iter()
                .any(|line| line.contains(" WARN ") && line.contains("actor errored"))
            {
                Ok(())
            } else {
                Err("an error of a flush was not logged as a warning".to_owned())
            }
        });
    }

    /// Any other error of the stream is a fault that the relay must say.
    #[tokio::test]
    #[traced_test]
    async fn another_error_of_the_stream_stays_a_warning() {
        run_client_whose_read_fails(std::io::Error::other("a corrupt frame")).await;
        logs_assert(|lines: &[&str]| {
            if lines
                .iter()
                .any(|line| line.contains(" WARN ") && line.contains("actor errored"))
            {
                Ok(())
            } else {
                Err("an error of the stream was not logged as a warning".to_owned())
            }
        });
    }

    /// A client that closes its stream left in order.
    #[tokio::test]
    #[traced_test]
    async fn a_client_that_closes_its_stream_is_not_a_warning() {
        run_client_with_stream(FailsOnRead(None)).await;
        logs_assert(
            |lines: &[&str]| match lines.iter().find(|line| line.contains(" WARN ")) {
                Some(line) => Err(format!("a closed stream is a warning: {line}")),
                None => Ok(()),
            },
        );
    }
}
