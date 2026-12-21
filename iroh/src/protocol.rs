//! Tools for spawning an accept loop that routes incoming requests to the right protocol.
//!
//! ## Example
//!
//! ```no_run
//! # #[cfg(with_crypto_provider)]
//! # use iroh::{
//! #     endpoint::{BindError, presets},
//! #     protocol::Router,
//! #     Endpoint,
//! # };
//! # use iroh::{
//! #     endpoint::Connection,
//! #     protocol::{AcceptError, ProtocolHandler},
//! # };
//! #
//! # #[cfg(with_crypto_provider)]
//! # async fn test_compile() -> Result<(), BindError> {
//! let endpoint = Endpoint::bind(presets::N0).await?;
//!
//! let router = Router::builder(endpoint).accept(b"/my/alpn", Echo).spawn();
//! # Ok(())
//! # }
//!
//! // The protocol definition:
//! #[derive(Debug, Clone)]
//! struct Echo;
//!
//! impl ProtocolHandler for Echo {
//!     async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
//!         let (mut send, mut recv) = connection.accept_bi().await?;
//!
//!         // Echo any bytes received back directly.
//!         let bytes_sent = tokio::io::copy(&mut recv, &mut send).await?;
//!
//!         send.finish()?;
//!         connection.closed().await;
//!
//!         Ok(())
//!     }
//! }
//! ```
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use n0_error::{AnyError, e, stack_error};
use n0_future::{
    join_all,
    task::{self, AbortOnDropHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, field::Empty, info_span, trace, warn};

use crate::{
    Endpoint,
    endpoint::{
        Accepting, AlpnError, ConnectingError, Connection, ConnectionError, RemoteEndpointIdError,
        TransportErrorCode, quic,
    },
};

/// The built router.
///
/// Construct this using [`Router::builder`].
///
/// When dropped, this will abort listening the tasks, so make sure to store it.
///
/// Even with this abort-on-drop behaviour, it's recommended to call and await
/// [`Router::shutdown`] before ending the process.
///
/// As an example for graceful shutdown, e.g. for tests or CLI tools,
/// wait for [`tokio::signal::ctrl_c()`]:
///
/// ```no_run
/// # #[cfg(with_crypto_provider)]
/// # {
/// # use std::sync::Arc;
/// # use n0_error::StdResultExt;
/// # use iroh::{endpoint::{Connecting, presets}, protocol::{ProtocolHandler, Router}, Endpoint, EndpointAddr};
/// #
/// # async fn test_compile() -> n0_error::Result<()> {
/// let endpoint = Endpoint::bind(presets::N0).await?;
///
/// let router = Router::builder(endpoint)
///     // .accept(&ALPN, <something>)
///     .spawn();
///
/// // wait until the user wants to
/// tokio::signal::ctrl_c().await.std_context("ctrl+c")?;
/// router.shutdown().await.std_context("shutdown")?;
/// # Ok(())
/// # }
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Router {
    endpoint: Endpoint,
    // `Router` needs to be `Clone + Send`, and we need to `task.await` in its `shutdown()` impl.
    task: Arc<Mutex<Option<AbortOnDropHandle<()>>>>,
    cancel_token: CancellationToken,
}

/// Builder for creating a [`Router`] for accepting protocols.
#[derive(derive_more::Debug)]
pub struct RouterBuilder {
    endpoint: Endpoint,
    protocols: ProtocolMap,
    #[debug(skip)]
    incoming_filter: Option<IncomingFilter>,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources, std_sources)]
#[non_exhaustive]
pub enum AcceptError {
    #[error(transparent)]
    Connecting {
        source: crate::endpoint::ConnectingError,
    },
    #[error(transparent)]
    Connection {
        source: crate::endpoint::ConnectionError,
    },
    #[error(transparent)]
    MissingRemoteEndpointId { source: RemoteEndpointIdError },
    #[error("Not allowed.")]
    NotAllowed {},
    #[error(transparent)]
    User { source: AnyError },
}

impl AcceptError {
    /// Creates a new user error from an arbitrary error type.
    // TODO(Frando): Rename to `from_std`
    #[track_caller]
    pub fn from_err<T: std::error::Error + Send + Sync + 'static>(value: T) -> Self {
        e!(AcceptError::User {
            source: AnyError::from_std(value)
        })
    }

    /// Creates a new user error from an arbitrary boxed error.
    #[track_caller]
    pub fn from_boxed(value: Box<dyn std::error::Error + Send + Sync>) -> Self {
        e!(AcceptError::User {
            source: AnyError::from_std_box(value)
        })
    }
}

impl From<std::io::Error> for AcceptError {
    fn from(err: std::io::Error) -> Self {
        Self::from_err(err)
    }
}

impl From<quic::ClosedStream> for AcceptError {
    fn from(err: quic::ClosedStream) -> Self {
        Self::from_err(err)
    }
}

/// Verdict from a [`IncomingFilter`] for an incoming connection.
///
/// The filter can accept the connection, send a retry token to validate
/// the source address, actively refuse the connection, or silently drop it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IncomingFilterOutcome {
    /// Accept the connection.
    Accept,
    /// Tell the remote to retry with a token (a QUIC `RETRY` packet).
    ///
    /// What this does depends on the connection type:
    ///
    /// - **Direct (UDP) connections**: this is QUIC source address
    ///   validation. If the socket address was spoofed, the retry token is
    ///   sent to the spoofed address, so we never hear from the attacker
    ///   again. If the address was real, the client repeats the connection
    ///   attempt with the token, and the next [`Incoming`] for that flow has
    ///   [`Incoming::remote_addr_validated`] set to `true`. The token is
    ///   bound to the source address.
    ///
    /// - **Relay connections**: there is no source address to validate
    ///   (the relay already vouches for the packet origin), so the
    ///   "validation" itself has no security meaning. However, the retry
    ///   still imposes a real cost on the client: an extra round trip
    ///   through the relay plus the work of sending a fresh ClientHello
    ///   with the token. This filters out adversarial clients that
    ///   don't bother to handle retry tokens, and adds latency before
    ///   we get to the more expensive part of the handshake. The next
    ///   [`Incoming`] for that flow will also have
    ///   [`Incoming::remote_addr_validated`] set to `true`, but again,
    ///   that just means the client cooperated with the retry.
    ///
    /// In short: for direct connections, `Retry` is address validation;
    /// for relay connections, it is a cost-imposition mechanism.
    ///
    /// [`Incoming`]: crate::endpoint::Incoming
    /// [`Incoming::remote_addr_validated`]: crate::endpoint::Incoming::remote_addr_validated
    Retry,
    /// Actively refuse the connection. The remote will receive a
    /// CONNECTION_REFUSED error immediately.
    Reject,
    /// Ignore the connection entirely. The remote gets no response and will
    /// eventually time out.
    Ignore,
}

/// Filter predicate used for early filtering of incoming connections before the handshake completes.
///
/// See [`RouterBuilder::incoming_filter`] for more details.
pub type IncomingFilter =
    Arc<dyn Fn(&crate::endpoint::Incoming) -> IncomingFilterOutcome + Send + Sync + 'static>;

/// Handler for incoming connections.
///
/// A router accepts connections for arbitrary ALPN protocols.
///
/// With this trait, you can handle incoming connections for any protocol.
///
/// Implement this trait on a struct that should handle incoming connections.
/// The protocol handler must then be registered on the endpoint for an ALPN protocol with
/// [`crate::protocol::RouterBuilder::accept`].
///
/// See the [module documentation](crate::protocol) for an example.
pub trait ProtocolHandler: Send + Sync + std::fmt::Debug + 'static {
    /// Optional interception point to handle the `Accepting` state.
    ///
    /// Can be implemented as `async fn on_accepting(&self, accepting: Accepting) -> Result<Connection>`.
    ///
    /// Typically, this method is used as an early interception point to accept
    /// or reject a connection.
    ///
    /// However, this method can also be used to implement the accept side of a
    /// 0-RTT connection.
    ///
    /// ## 0-RTT
    ///
    /// `ProtocolHandler::on_accepting` allows you to take over the connection
    /// state machine early in the handshake processes, by calling [`Accepting::into_0rtt`].
    ///
    /// When working with 0-RTT, you may want to implement all of your protocol
    /// logic in `on_accepting`. This is fine because `on_accepting` can handle
    /// long-running processes. In this case, the [`ProtocolHandler::accept`] method
    /// can simply return `Ok(())`.
    fn on_accepting(
        &self,
        accepting: Accepting,
    ) -> impl Future<Output = Result<Connection, AcceptError>> + Send {
        async move {
            let conn = accepting.await?;
            Ok(conn)
        }
    }

    /// Handle an incoming connection.
    ///
    /// Can be implemented as `async fn accept(&self, connection: Connection) -> Result<()>`.
    ///
    /// The returned future runs on a freshly spawned tokio task so it can be long-running. Once
    /// `accept()` returns, the connection is dropped. This means that it will be closed
    /// if there are no other clones of the connection.  If there is a protocol error, you
    /// can use [`Connection::close`] to send an error code to the remote peer. Returning
    /// an `Err<AcceptError>` will also drop the connection and log a warning, but no
    /// dedicated error code will be sent to the peer, so it's recommended to explicitly
    /// close the connection within your accept handler.
    ///
    /// When [`Router::shutdown`] is called, no further connections will be accepted, and
    /// the futures returned by [`Self::accept`] will be aborted after the future returned
    /// from [`ProtocolHandler::shutdown`] completes.
    fn accept(
        &self,
        connection: Connection,
    ) -> impl Future<Output = Result<(), AcceptError>> + Send;

    /// Called when the router shuts down.
    ///
    /// Can be implemented as `async fn shutdown(&self)`.
    ///
    /// This is called from [`Router::shutdown`]. The returned future is awaited before
    /// the router closes the endpoint.
    fn shutdown(&self) -> impl Future<Output = ()> + Send {
        async move {}
    }
}

impl<T: ProtocolHandler> ProtocolHandler for Arc<T> {
    async fn on_accepting(&self, accepting: Accepting) -> Result<Connection, AcceptError> {
        self.as_ref().on_accepting(accepting).await
    }

    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.as_ref().accept(conn).await
    }

    async fn shutdown(&self) {
        self.as_ref().shutdown().await
    }
}

impl<T: ProtocolHandler> ProtocolHandler for Box<T> {
    async fn on_accepting(&self, accepting: Accepting) -> Result<Connection, AcceptError> {
        self.as_ref().on_accepting(accepting).await
    }

    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.as_ref().accept(conn).await
    }

    async fn shutdown(&self) {
        self.as_ref().shutdown().await
    }
}

impl<T: ProtocolHandler> From<T> for Box<dyn DynProtocolHandler> {
    fn from(value: T) -> Self {
        Box::new(value)
    }
}

/// A dyn-compatible version of [`ProtocolHandler`] that returns boxed futures.
///
/// Any type that implements [`ProtocolHandler`] automatically also implements [`DynProtocolHandler`].
/// There is a also [`From`] impl to turn any type that implements [`ProtocolHandler`] into a
/// `Box<dyn DynProtocolHandler>`.
//
// We are not using [`n0_future::boxed::BoxFuture] because we don't need a `'static` bound
// on these futures.
pub trait DynProtocolHandler: Send + Sync + std::fmt::Debug + 'static {
    /// See [`ProtocolHandler::on_accepting`].
    fn on_accepting(
        &self,
        accepting: Accepting,
    ) -> Pin<Box<dyn Future<Output = Result<Connection, AcceptError>> + Send + '_>> {
        Box::pin(async move {
            let conn = accepting.await?;
            Ok(conn)
        })
    }

    /// See [`ProtocolHandler::accept`].
    fn accept(
        &self,
        connection: Connection,
    ) -> Pin<Box<dyn Future<Output = Result<(), AcceptError>> + Send + '_>>;

    /// See [`ProtocolHandler::shutdown`].
    fn shutdown(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {})
    }
}

impl<P: ProtocolHandler> DynProtocolHandler for P {
    fn accept(
        &self,
        connection: Connection,
    ) -> Pin<Box<dyn Future<Output = Result<(), AcceptError>> + Send + '_>> {
        Box::pin(<Self as ProtocolHandler>::accept(self, connection))
    }

    fn on_accepting(
        &self,
        accepting: Accepting,
    ) -> Pin<Box<dyn Future<Output = Result<Connection, AcceptError>> + Send + '_>> {
        Box::pin(<Self as ProtocolHandler>::on_accepting(self, accepting))
    }

    fn shutdown(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(<Self as ProtocolHandler>::shutdown(self))
    }
}

/// A typed map of protocol handlers, mapping them from ALPNs.
#[derive(Debug, Default)]
pub(crate) struct ProtocolMap {
    /// List of ALPNs in insertion order.
    alpns: Vec<Vec<u8>>,
    /// Map of protocol handlers by ALPN.
    map: HashMap<Vec<u8>, Box<dyn DynProtocolHandler>>,
}

impl ProtocolMap {
    /// Returns the registered protocol handler for an ALPN as a [`Arc<dyn ProtocolHandler>`].
    pub(crate) fn get(&self, alpn: &[u8]) -> Option<&dyn DynProtocolHandler> {
        self.map.get(alpn).map(|p| &**p)
    }

    /// Inserts a protocol handler.
    pub(crate) fn insert(&mut self, alpn: Vec<u8>, handler: Box<dyn DynProtocolHandler>) {
        self.alpns.push(alpn.clone());
        self.map.insert(alpn, handler);
    }

    /// Returns an iterator of all registered ALPN protocol identifiers.
    pub(crate) fn alpns(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.alpns.iter()
    }

    /// Shuts down all protocol handlers.
    ///
    /// Calls and awaits [`ProtocolHandler::shutdown`] for all registered handlers concurrently.
    pub(crate) async fn shutdown(&self) {
        let handlers = self.map.values().map(|p| p.shutdown());
        join_all(handlers).await;
    }
}

impl Router {
    /// Creates a new [`Router`] using given [`Endpoint`].
    pub fn builder(endpoint: Endpoint) -> RouterBuilder {
        RouterBuilder::new(endpoint)
    }

    /// Returns the [`Endpoint`] stored in this router.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Checks if the router is already shutdown.
    pub fn is_shutdown(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    /// Shuts down the accept loop cleanly.
    ///
    /// When this function returns, all [`ProtocolHandler`]s will be shutdown and
    /// `Endpoint::close` will have been called.
    ///
    /// If already shutdown, it returns `Ok`.
    ///
    /// If some [`ProtocolHandler`] panicked in the accept loop, this will propagate
    /// that panic into the result here.
    pub async fn shutdown(&self) -> Result<(), n0_future::task::JoinError> {
        if self.is_shutdown() {
            return Ok(());
        }

        // Trigger shutdown of the main run task by activating the cancel token.
        self.cancel_token.cancel();

        // Wait for the main task to terminate.

        // MutexGuard is not held across await point
        let task = self.task.lock().expect("poisoned").take();
        if let Some(task) = task {
            task.await?;
        }

        Ok(())
    }
}

impl RouterBuilder {
    /// Creates a new router builder using given [`Endpoint`].
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            protocols: ProtocolMap::default(),
            incoming_filter: None,
        }
    }

    /// Sets a filter that decides whether to accept an incoming connection before the
    /// TLS handshake completes.
    ///
    /// The filter is called with the raw [`Incoming`] for each connection attempt
    /// and returns an [`IncomingFilterOutcome`] that determines what happens next.
    ///
    /// Implementers have full access to the [`Incoming`] and can use any of its
    /// methods (including [`Incoming::decrypt`]) to make their decision. Note that
    /// `decrypt()` is relatively expensive, so filters should reject based on
    /// cheaper signals (e.g. remote address) first.
    ///
    /// [`Incoming`]: crate::endpoint::Incoming
    /// [`Incoming::decrypt`]: crate::endpoint::Incoming::decrypt
    pub fn incoming_filter(mut self, filter: IncomingFilter) -> Self {
        self.incoming_filter = Some(filter);
        self
    }

    /// Configures the router to accept the [`ProtocolHandler`] when receiving a connection
    /// with this `alpn`.
    ///
    /// `handler` can either be a type that implements [`ProtocolHandler`] or a
    /// [`Box<dyn DynProtocolHandler>`].
    ///
    /// The protocols registered on the router are passed to [`Endpoint::set_alpns`] in the order
    /// of the calls to [`Self::accept`]. Ordering matters for protocol negotiation. When an incoming
    /// connection offers multiple ALPNs, the first matching ALPN will be chosen. This means that
    /// your preferred protocol should be registered first on the router builder.
    ///
    /// [`Box<dyn DynProtocolHandler>`]: DynProtocolHandler
    pub fn accept(
        mut self,
        alpn: impl AsRef<[u8]>,
        handler: impl Into<Box<dyn DynProtocolHandler>>,
    ) -> Self {
        self.protocols
            .insert(alpn.as_ref().to_vec(), handler.into());
        self
    }

    /// Returns the [`Endpoint`] stored in this builder.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Spawns an accept loop and returns a handle to it encapsulated as the [`Router`].
    #[must_use = "Router aborts when dropped, use Router::shutdown to shut the router down cleanly"]
    pub fn spawn(self) -> Router {
        // Update the endpoint with our alpns.
        let alpns = self
            .protocols
            .alpns()
            .map(|alpn| alpn.to_vec())
            .collect::<Vec<_>>();

        let protocols = Arc::new(self.protocols);
        let incoming_filter = self.incoming_filter;
        self.endpoint.set_alpns(alpns);

        let mut join_set = JoinSet::new();
        let endpoint = self.endpoint.clone();

        // Our own shutdown works with a cancellation token.
        let cancel = CancellationToken::new();
        let cancel_token = cancel.clone();
        let in_a_row = Arc::new(AtomicUsize::default());

        let run_loop_fut = async move {
            // Make sure to cancel the token, if this future ever exits.
            let _cancel_guard = cancel_token.clone().drop_guard();
            // We create a separate cancellation token to stop any `ProtocolHandler::accept` futures
            // that are still running after `ProtocolHandler::shutdown` was called.
            let handler_cancel_token = CancellationToken::new();

            loop {
                tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => {
                        break;
                    },
                    // handle task terminations and quit on panics.
                    Some(res) = join_set.join_next() => {
                        match res {
                            Err(outer) => {
                                if outer.is_panic() {
                                    error!("Task panicked: {outer:?}");
                                    break;
                                } else if outer.is_cancelled() {
                                    trace!("Task cancelled: {outer:?}");
                                } else {
                                    error!("Task failed: {outer:?}");
                                    break;
                                }
                            }
                            Ok(Some(())) => {
                                trace!("Task finished");
                            }
                            Ok(None) => {
                                trace!("Task cancelled");
                            }
                        }
                    },

                    // handle incoming p2p connections.
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else {
                            break; // Endpoint is closed.
                        };

                        if let Some(filter) = &incoming_filter {
                            match filter(&incoming) {
                                IncomingFilterOutcome::Accept => {}
                                IncomingFilterOutcome::Retry => {
                                    if incoming.remote_addr_validated() {
                                        debug!(
                                            "filter returned Retry for an already validated connection",
                                        );
                                    }
                                    if let Err(err) = incoming.retry() {
                                        err.into_incoming().refuse();
                                    }
                                    continue;
                                }
                                IncomingFilterOutcome::Reject => {
                                    incoming.refuse();
                                    continue;
                                }
                                IncomingFilterOutcome::Ignore => {
                                    incoming.ignore();
                                    continue;
                                }
                            }
                        }

                        let protocols = protocols.clone();
                        let endpoint = endpoint.clone();
                        let in_a_row = in_a_row.clone();
                        let shutdown = cancel_token.clone();
                        let token = handler_cancel_token.child_token();
                        let span = info_span!("router.accept", me=%endpoint.id().fmt_short(), remote=Empty, alpn=Empty);
                        join_set.spawn(async move {
                            token.run_until_cancelled(handle_connection(incoming, protocols, endpoint, in_a_row, shutdown)).await
                        }.instrument(span));
                    },
                }
            }

            // A panic of a handler ends the loop without a cancel. The shutdown hooks must see a
            // router that is shut down.
            cancel_token.cancel();
            // We first shutdown the protocol handlers to give them a chance to close connections gracefully.
            protocols.shutdown().await;
            // We now cancel the remaining `ProtocolHandler::accept` futures.
            handler_cancel_token.cancel();
            // Now we close the endpoint. This will force-close all connections that are not yet closed.
            endpoint.close().await;
            // Finally, we abort the remaining accept tasks. This should be a noop because we already cancelled
            // the futures above.
            tracing::debug!("Shutting down remaining tasks");
            join_set.abort_all();
            while let Some(res) = join_set.join_next().await {
                match res {
                    Err(err) if err.is_panic() => error!("Task panicked: {err:?}"),
                    _ => {}
                }
            }
        };
        let task = task::spawn(run_loop_fut.instrument(tracing::Span::current()));
        let task = AbortOnDropHandle::new(task);

        Router {
            endpoint: self.endpoint,
            task: Arc::new(Mutex::new(Some(task))),
            cancel_token: cancel,
        }
    }
}

/// Logs at debug level if `orderly`, and at warn level otherwise.
macro_rules! log_unless_orderly {
    ($orderly:expr, $($arg:tt)+) => {
        if $orderly {
            debug!($($arg)+)
        } else {
            warn!($($arg)+)
        }
    };
}

/// Whether the remote caused the end of a connection attempt, and this endpoint stays healthy.
///
/// The remote can close, or go silent. Neither is a fault of this endpoint, and it cannot act on
/// them. All other errors need a warning, because they point to a fault or a misconfiguration:
/// for example a bad certificate, an ALPN that the dialer and this endpoint do not agree on, or a
/// failure of this endpoint. A close that the remote sends with a transport error code is a
/// report of a fault of this endpoint, so it stays a warning. Two TLS alerts from the remote are
/// not: `bad_certificate` and `unknown_ca` say that the remote chose not to trust this endpoint,
/// as a probe of another mesh on a shared port does, and this endpoint cannot act on that choice.
/// The other alerts can report a fault of this endpoint, such as a handshake signature that the
/// remote cannot verify, so they stay a warning.
fn is_orderly_end(err: &ConnectionError) -> bool {
    match err {
        ConnectionError::TimedOut
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::Reset => true,
        // `APPLICATION_ERROR` carries an application close that the remote sent before the
        // handshake was done: a close in an Initial or a Handshake packet cannot name the app code.
        ConnectionError::ConnectionClosed(close) => {
            close.error_code == TransportErrorCode::NO_ERROR
                || close.error_code == TransportErrorCode::APPLICATION_ERROR
                || is_untrusted_endpoint_alert(close.error_code)
        }
        _ => false,
    }
}

/// Whether a transport error code carries the TLS alert of a remote that does not trust the
/// certificate of this endpoint: `bad_certificate` (42, a different endpoint id) or `unknown_ca`
/// (48, an issuer that the remote does not know). See RFC 9001 section 4.8.
fn is_untrusted_endpoint_alert(code: TransportErrorCode) -> bool {
    code == TransportErrorCode::crypto(42) || code == TransportErrorCode::crypto(48)
}

/// Like [`is_orderly_end`], for the errors of the handshake that wrap a [`ConnectionError`].
fn is_orderly_accept_end(err: &AcceptError) -> bool {
    match err {
        AcceptError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        }
        | AcceptError::Connection { source, .. } => is_orderly_end(source),
        _ => false,
    }
}

/// Like [`is_orderly_end`], for the error of the read of the ALPN of the handshake. The close of
/// this endpoint ends that read too, see [`is_endpoint_closed_end`].
fn is_orderly_alpn_end(err: &AlpnError, endpoint: &Endpoint) -> bool {
    match err {
        AlpnError::ConnectionError { source, .. } => {
            is_orderly_end(source) || is_own_close(source, endpoint)
        }
        _ => false,
    }
}

/// Whether the end of the handshake is the close of this endpoint, which has started. The app
/// closed it on purpose, and the handshake task sees the close a moment before the router cancels
/// it.
fn is_endpoint_closed_end(err: &AcceptError, endpoint: &Endpoint) -> bool {
    match err {
        AcceptError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        }
        | AcceptError::Connection { source, .. } => is_own_close(source, endpoint),
        // The remote state of the endpoint stops only while the endpoint closes (see the doc of
        // `conn_from_noq_conn`), so a handshake that meets the stop is a handshake that the close
        // ended. Outside a close it points to a fault, and it stays a warning.
        AcceptError::Connecting {
            source: ConnectingError::InternalConsistencyError { .. },
            ..
        } => endpoint.close_has_started(),
        _ => false,
    }
}

/// Whether `err` is the close of `endpoint`, which has started.
fn is_own_close(err: &ConnectionError, endpoint: &Endpoint) -> bool {
    matches!(err, ConnectionError::LocallyClosed) && endpoint.close_has_started()
}

/// Counts the error of `Incoming::accept`.
///
/// `TimedOut` is not an end that the remote caused: the remote can have gone silent, or the
/// Initial can have waited in the queue of this endpoint for longer than the idle timeout. This
/// endpoint cannot tell which.
fn count_accept_end(err: &ConnectionError, endpoint: &Endpoint, in_a_row: &AtomicUsize) {
    if matches!(err, ConnectionError::TimedOut) {
        endpoint.socket_metrics().incoming_handshake_timed_out.inc();
    } else {
        count_orderly_end(err, endpoint, in_a_row);
    }
}

/// The router warns after this many incoming handshakes in a row that the remote ended, and again
/// each time the run doubles. Each one alone is orderly, but a fault of this endpoint can look the
/// same from here.
const ORDERLY_ENDS_IN_A_ROW: usize = 20;

/// Counts an end that the remote caused, by its kind, and warns for a long run of them with no
/// handshake that succeeds in between.
fn count_orderly_end(err: &ConnectionError, endpoint: &Endpoint, in_a_row: &AtomicUsize) {
    if !is_orderly_end(err) {
        return;
    }
    let metrics = endpoint.socket_metrics();
    match err {
        ConnectionError::TimedOut => metrics.incoming_timed_out.inc(),
        ConnectionError::Reset => metrics.incoming_reset.inc(),
        ConnectionError::ConnectionClosed(close)
            if is_untrusted_endpoint_alert(close.error_code) =>
        {
            metrics.incoming_untrusted.inc()
        }
        _ => metrics.incoming_closed.inc(),
    };
    let run = in_a_row.fetch_add(1, Ordering::Relaxed) + 1;
    if run.is_multiple_of(ORDERLY_ENDS_IN_A_ROW) && (run / ORDERLY_ENDS_IN_A_ROW).is_power_of_two()
    {
        warn!("{run} incoming handshakes in a row ended by the remote, last: {err:#}");
    }
}

/// The connection error inside an error of the handshake.
fn handshake_error(err: &AcceptError) -> Option<&ConnectionError> {
    match err {
        AcceptError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        }
        | AcceptError::Connection { source, .. } => Some(source),
        _ => None,
    }
}

async fn handle_connection(
    incoming: crate::endpoint::Incoming,
    protocols: Arc<ProtocolMap>,
    endpoint: Endpoint,
    in_a_row: Arc<AtomicUsize>,
    shutdown: CancellationToken,
) {
    let remote_addr = incoming.remote_addr();
    let mut accepting = match incoming.accept() {
        Ok(conn) => conn,
        Err(err) => {
            count_accept_end(&err, &endpoint, &in_a_row);
            log_unless_orderly!(
                is_orderly_end(&err),
                ?remote_addr,
                "Ignoring connection: accepting failed: {err:#}"
            );
            return;
        }
    };
    let alpn = match accepting.alpn().await {
        Ok(alpn) => alpn,
        Err(err) => {
            if let AlpnError::ConnectionError { source, .. } = &err {
                count_orderly_end(source, &endpoint, &in_a_row);
            }
            log_unless_orderly!(
                is_orderly_alpn_end(&err, &endpoint),
                "Ignoring connection: invalid handshake: {err:#}"
            );
            return;
        }
    };
    tracing::Span::current().record("alpn", String::from_utf8_lossy(&alpn).to_string());

    let Some(handler) = protocols.get(&alpn) else {
        warn!("Ignoring connection: unsupported ALPN protocol");
        return;
    };
    match handler.on_accepting(accepting).await {
        Ok(connection) => {
            tracing::Span::current().record(
                "remote",
                tracing::field::display(connection.remote_id().fmt_short()),
            );

            in_a_row.store(0, Ordering::Relaxed);
            if let Err(err) = handler.accept(connection).await {
                // The shutdown tells the handlers to stop before it cancels their accept futures,
                // so a handler can fail a connection that it took before, for example gossip with
                // `ActorDropped`. The app asked for that end.
                log_unless_orderly!(
                    shutdown.is_cancelled() || endpoint.close_has_started(),
                    "Handling incoming connection ended with error: {err}"
                );
            }
        }
        Err(err) => {
            if let Some(source) = handshake_error(&err) {
                count_orderly_end(source, &endpoint, &in_a_row);
            }
            log_unless_orderly!(
                is_orderly_accept_end(&err) || is_endpoint_closed_end(&err, &endpoint),
                "Accepting incoming connection ended with error: {err}"
            );
        }
    }
}

#[cfg(all(test, with_crypto_provider))]
mod tests {
    use std::{sync::Mutex, time::Duration};

    use n0_error::{Result, StdResultExt};
    use n0_tracing_test::traced_test;

    use super::*;
    use crate::endpoint::{
        ApplicationClose, BeforeConnectOutcome, ConnectError, ConnectOptions, ConnectWithOptsError,
        ConnectionError, EndpointHooks, presets,
    };

    #[tokio::test]
    async fn test_shutdown() -> Result {
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(endpoint.clone()).spawn();

        assert!(!router.is_shutdown());
        assert!(!endpoint.is_closed());

        router.shutdown().await.anyerr()?;

        assert!(router.is_shutdown());
        assert!(endpoint.is_closed());

        Ok(())
    }

    // The protocol definition:
    #[derive(Debug, Clone)]
    struct Echo;

    const ECHO_ALPN: &[u8] = b"/iroh/echo/1";

    impl ProtocolHandler for Echo {
        async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
            println!("accepting echo");
            let (mut send, mut recv) = connection.accept_bi().await?;

            // Echo any bytes received back directly.
            let _bytes_sent = tokio::io::copy(&mut recv, &mut send).await?;

            send.finish()?;
            connection.closed().await;

            Ok(())
        }
    }

    #[tokio::test]
    async fn test_limiter_hook() -> Result {
        // tracing_subscriber::fmt::try_init().ok();
        #[derive(Debug, Default)]
        struct LimitHook;
        impl EndpointHooks for LimitHook {
            async fn before_connect<'a>(
                &'a self,
                _remote_addr: &'a iroh_base::EndpointAddr,
                alpn: &'a [u8],
            ) -> BeforeConnectOutcome {
                assert_eq!(alpn, ECHO_ALPN);

                // deny all access
                BeforeConnectOutcome::Reject
            }
        }

        let e1 = Endpoint::bind(presets::Minimal).await?;

        let r1 = Router::builder(e1.clone()).accept(ECHO_ALPN, Echo).spawn();

        let addr1 = r1.endpoint().addr();
        dbg!(&addr1);
        let e2 = Endpoint::builder(presets::Minimal)
            .hooks(LimitHook)
            .bind()
            .await?;

        println!("connecting");
        let conn_err = e2.connect(addr1, ECHO_ALPN).await.unwrap_err();

        assert!(matches!(
            conn_err,
            ConnectError::Connect {
                source: ConnectWithOptsError::LocallyRejected { .. },
                ..
            }
        ));

        r1.shutdown().await.anyerr()?;
        e2.close().await;

        Ok(())
    }

    /// Test that `Accepting::remote_addr()` is consistent with `Incoming::remote_addr()`.
    #[tokio::test]
    #[traced_test]
    async fn test_accepting_remote_addr() -> Result {
        use crate::endpoint::{IncomingAddr, presets};

        let e1 = Endpoint::builder(presets::Minimal)
            .alpns(vec![ECHO_ALPN.to_vec()])
            .bind()
            .await?;
        let addr1 = e1.addr();

        let e2 = Endpoint::bind(presets::Minimal).await?;

        // Spawn the client connect so it runs concurrently with accept.
        let connect_task = tokio::spawn({
            let addr1 = addr1.clone();
            let e2 = e2.clone();
            async move { e2.connect(addr1, ECHO_ALPN).await }
        });

        let incoming = e1.accept().await.expect("accept");
        let incoming_addr = incoming.remote_addr();
        assert!(matches!(incoming_addr, IncomingAddr::Ip(_)));

        let accepting = incoming.accept().anyerr()?;
        assert_eq!(incoming_addr, accepting.remote_addr());

        // Clean up.
        drop(accepting);
        drop(connect_task);
        e1.close().await;
        e2.close().await;
        Ok(())
    }

    mod incoming_filter {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering::Relaxed},
            },
            time::Duration,
        };

        use n0_error::{Result, StdResultExt};
        use n0_tracing_test::traced_test;

        use crate::{
            Endpoint, EndpointAddr,
            endpoint::presets,
            protocol::{
                IncomingFilterOutcome, Router,
                tests::{ECHO_ALPN, Echo},
            },
        };

        /// Two direct endpoints with a filtered router on the first.
        ///
        /// Binds to IPv4 loopback only so retry-token validation works on
        /// multi-homed CI hosts (tokens are tied to the source address).
        async fn direct_pair<F>(filter: F) -> Result<(Router, Endpoint, EndpointAddr)>
        where
            F: Fn(&crate::endpoint::Incoming) -> IncomingFilterOutcome + Send + Sync + 'static,
        {
            let e1 = Endpoint::builder(presets::Minimal)
                .clear_ip_transports()
                .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
                .anyerr()?
                .bind()
                .await?;
            let r1 = Router::builder(e1.clone())
                .incoming_filter(Arc::new(filter))
                .accept(ECHO_ALPN, Echo)
                .spawn();
            let addr = r1.endpoint().addr();
            let e2 = Endpoint::builder(presets::Minimal)
                .clear_ip_transports()
                .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
                .anyerr()?
                .bind()
                .await?;
            Ok((r1, e2, addr))
        }

        /// Two relay-only endpoints with a filtered router on the first.
        async fn relay_pair<F>(
            filter: F,
        ) -> Result<(Router, Endpoint, EndpointAddr, impl std::any::Any)>
        where
            F: Fn(&crate::endpoint::Incoming) -> IncomingFilterOutcome + Send + Sync + 'static,
        {
            let (_relay_map, relay_url, guard) =
                crate::test_utils::run_relay_server().await.anyerr()?;
            let relay_mode = crate::RelayMode::Custom(crate::RelayMap::from(relay_url.clone()));

            let e1 = Endpoint::builder(presets::Minimal)
                .relay_mode(relay_mode.clone())
                .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                .bind()
                .await?;
            let r1 = Router::builder(e1.clone())
                .incoming_filter(Arc::new(filter))
                .accept(ECHO_ALPN, Echo)
                .spawn();
            let addr = EndpointAddr::new(e1.id()).with_relay_url(relay_url);
            let e2 = Endpoint::builder(presets::Minimal)
                .relay_mode(relay_mode)
                .ca_tls_config(crate::tls::CaTlsConfig::insecure_skip_verify())
                .bind()
                .await?;
            Ok((r1, e2, addr, guard))
        }

        #[tokio::test]
        #[traced_test]
        async fn addr_retry() -> Result {
            let (r1, e2, addr) = direct_pair(|incoming| {
                if !incoming.remote_addr_validated() {
                    IncomingFilterOutcome::Retry
                } else {
                    IncomingFilterOutcome::Accept
                }
            })
            .await?;
            // Server sends retry (unvalidated), then accepts once validated.
            assert!(e2.connect(addr, ECHO_ALPN).await.is_ok());
            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn addr_reject() -> Result {
            let (r1, e2, addr) = direct_pair(|_| IncomingFilterOutcome::Reject).await?;
            assert!(e2.connect(addr, ECHO_ALPN).await.is_err());
            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn addr_ignore() -> Result {
            let (r1, e2, addr) = direct_pair(|_| IncomingFilterOutcome::Ignore).await?;
            // No response at all — connect times out.
            let result =
                tokio::time::timeout(Duration::from_millis(500), e2.connect(addr, ECHO_ALPN)).await;
            assert!(result.is_err(), "expected timeout");
            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn relay_reject() -> Result {
            let (r1, e2, addr, _guard) = relay_pair(|_| IncomingFilterOutcome::Reject).await?;
            assert!(e2.connect(addr, ECHO_ALPN).await.is_err());
            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }

        #[tokio::test]
        #[traced_test]
        async fn relay_ignore() -> Result {
            let (r1, e2, addr, _guard) = relay_pair(|_| IncomingFilterOutcome::Ignore).await?;
            let result =
                tokio::time::timeout(Duration::from_millis(500), e2.connect(addr, ECHO_ALPN)).await;
            assert!(result.is_err(), "expected timeout");
            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }

        /// Verify that returning `Retry` for a direct connection causes the
        /// remote to retry with a token, after which `validated` is true.
        #[tokio::test]
        #[traced_test]
        async fn addr_retry_then_validated() -> Result {
            let saw_validated = Arc::<AtomicBool>::default();
            let saw_unvalidated = Arc::<AtomicBool>::default();
            let (sv, su) = (saw_validated.clone(), saw_unvalidated.clone());

            let (r1, e2, addr) = direct_pair(move |incoming| {
                if incoming.remote_addr_validated() {
                    sv.store(true, Relaxed);
                    IncomingFilterOutcome::Accept
                } else {
                    su.store(true, Relaxed);
                    IncomingFilterOutcome::Retry
                }
            })
            .await?;

            // The connection should now succeed: first attempt returns Retry,
            // the client retries with the token, the second attempt is
            // validated and accepted.
            let _conn = e2.connect(addr, ECHO_ALPN).await?;

            assert!(saw_unvalidated.load(Relaxed));
            assert!(saw_validated.load(Relaxed));

            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }

        /// Verify that returning `Retry` for a relay connection also causes
        /// the remote to retry with a token. The "validation" has no
        /// security meaning over a relay, but it does impose a round-trip
        /// cost on the client.
        #[tokio::test]
        #[traced_test]
        async fn relay_retry_then_validated() -> Result {
            let saw_validated = Arc::<AtomicBool>::default();
            let saw_unvalidated = Arc::<AtomicBool>::default();
            let (sv, su) = (saw_validated.clone(), saw_unvalidated.clone());

            let (r1, e2, addr, _guard) = relay_pair(move |incoming| {
                if incoming.remote_addr_validated() {
                    sv.store(true, Relaxed);
                    IncomingFilterOutcome::Accept
                } else {
                    su.store(true, Relaxed);
                    IncomingFilterOutcome::Retry
                }
            })
            .await?;

            let _conn = e2.connect(addr, ECHO_ALPN).await?;

            assert!(
                saw_unvalidated.load(Relaxed),
                "expected unvalidated incoming"
            );
            assert!(
                saw_validated.load(Relaxed),
                "expected validated incoming after retry"
            );

            r1.shutdown().await.anyerr()?;
            e2.close().await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_graceful_shutdown() -> Result {
        #[derive(Debug, Clone, Default)]
        struct TestProtocol {
            connections: Arc<Mutex<Vec<Connection>>>,
        }

        const TEST_ALPN: &[u8] = b"/iroh/test/1";

        impl ProtocolHandler for TestProtocol {
            async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
                self.connections.lock().expect("poisoned").push(connection);
                Ok(())
            }

            async fn shutdown(&self) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let mut connections = self.connections.lock().expect("poisoned");
                for conn in connections.drain(..) {
                    conn.close(42u32.into(), b"shutdown");
                }
            }
        }

        eprintln!("creating ep1");
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(endpoint)
            .accept(TEST_ALPN, TestProtocol::default())
            .spawn();
        eprintln!("waiting for endpoint addr");
        let addr = router.endpoint().addr();

        eprintln!("creating ep2");
        let endpoint2 = Endpoint::bind(presets::Minimal).await?;
        eprintln!("connecting to {addr:?}");
        let conn = endpoint2.connect(addr, TEST_ALPN).await?;

        eprintln!("starting shutdown");
        router.shutdown().await.anyerr()?;

        eprintln!("waiting for closed conn");
        let reason = conn.closed().await;
        assert_eq!(
            reason,
            ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: 42u32.into(),
                reason: b"shutdown".to_vec().into()
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn protocol_negotiation() -> n0_error::Result<()> {
        // We define two ALPNs.
        const ALPN_1: &[u8] = b"myproto/1";
        const ALPN_2: &[u8] = b"myproto/2";

        #[derive(Debug, Clone)]
        struct Handler1;

        #[derive(Debug, Clone)]
        struct Handler2;

        impl ProtocolHandler for Handler1 {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                Ok(())
            }
        }

        impl ProtocolHandler for Handler2 {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                Ok(())
            }
        }

        let server = Endpoint::bind(presets::N0).await?;
        let server_addr = server.addr();

        let router = Router::builder(server)
            // Ordering is preferred-first.
            .accept(ALPN_2, Handler2)
            .accept(ALPN_1, Handler1)
            .spawn();

        let client = Endpoint::bind(presets::N0).await?;

        // We expect ALPN_2 to be negotiated.
        let conn = client
            .connect_with_opts(
                server_addr.clone(),
                ALPN_1,
                ConnectOptions::new().with_additional_alpns(vec![ALPN_2.to_vec()]),
            )
            .await?
            .await?;
        assert_eq!(conn.alpn(), ALPN_2);

        // Ordering is server-side, so this must yield ALPN_2 as well.
        let conn = client
            .connect_with_opts(
                server_addr,
                ALPN_2,
                ConnectOptions::new().with_additional_alpns(vec![ALPN_1.to_vec()]),
            )
            .await?
            .await?;
        assert_eq!(conn.alpn(), ALPN_2);

        client.close().await;
        router.shutdown().await.unwrap();
        Ok(())
    }

    /// Starts a UDP proxy between a client and `server_addr`. It passes the first packet of the
    /// client, the Initial, and drops the others. The replies of the server pass unchanged.
    /// Returns the address for the client to dial, the tasks of the proxy, and a signal for the
    /// first reply of the server.
    async fn proxy_to_first_packet_only(
        server_addr: std::net::SocketAddr,
    ) -> Result<(
        std::net::SocketAddr,
        Vec<tokio::task::JoinHandle<()>>,
        Arc<tokio::sync::Notify>,
    )> {
        let client_side = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.anyerr()?);
        let proxy_addr = client_side.local_addr().anyerr()?;
        let server_side = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.anyerr()?);
        let client_addr = Arc::new(Mutex::new(None));
        let forward = tokio::spawn({
            let (client_side, server_side, client_addr) = (
                client_side.clone(),
                server_side.clone(),
                client_addr.clone(),
            );
            async move {
                let mut buf = vec![0u8; 2048];
                let mut passed = false;
                while let Ok((len, from)) = client_side.recv_from(&mut buf).await {
                    *client_addr.lock().expect("lock") = Some(from);
                    if passed {
                        continue;
                    }
                    passed = true;
                    server_side.send_to(&buf[..len], server_addr).await.ok();
                }
            }
        });
        let replied = Arc::new(tokio::sync::Notify::new());
        let signal = replied.clone();
        let backward = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((len, _)) = server_side.recv_from(&mut buf).await {
                signal.notify_one();
                let to = *client_addr.lock().expect("lock");
                if let Some(to) = to {
                    client_side.send_to(&buf[..len], to).await.ok();
                }
            }
        });
        Ok((proxy_addr, vec![forward, backward], replied))
    }

    /// Fails if the log of the test has a line at warn level or higher with `message`.
    ///
    /// `logs_contain` matches the lines of every level. This is a macro because
    /// `logs_assert` exists only inside the test function.
    macro_rules! assert_no_warning {
        ($message:expr, $about:expr) => {
            logs_assert(|lines: &[&str]| {
                let warned = lines.iter().any(|line| {
                    (line.contains(" WARN ") || line.contains(" ERROR ")) && line.contains($message)
                });
                if warned {
                    Err(format!("the router warned about {}", $about))
                } else {
                    Ok(())
                }
            })
        };
    }

    /// Waits for `fut` with a limit, so that a test that never gets its event fails.
    async fn within<F: Future>(fut: F) -> Result<F::Output> {
        n0_future::time::timeout(Duration::from_secs(10), fut)
            .await
            .anyerr()
    }

    fn ipv4_addr(endpoint: &Endpoint) -> std::net::SocketAddr {
        let port = endpoint
            .bound_sockets()
            .into_iter()
            .find(|addr| addr.is_ipv4())
            .expect("an IPv4 socket")
            .port();
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port))
    }

    // A dialer and a router that do not agree on an ALPN are misconfigured: one of them has the
    // wrong protocol. The warning of the router is the only signal of it, so it must stay.
    #[tokio::test]
    #[traced_test]
    async fn a_dialer_with_an_unknown_alpn_makes_the_router_warn() -> Result {
        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;

        let res = client.connect(server.addr(), b"/iroh/other/1").await;
        assert!(res.is_err(), "the router serves no such ALPN");
        n0_future::time::timeout(Duration::from_secs(10), async {
            while !logs_contain("Ignoring connection: invalid handshake") {
                n0_future::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;

        logs_assert(|lines: &[&str]| {
            let warned = lines.iter().any(|line| {
                line.contains(" WARN ") && line.contains("Ignoring connection: invalid handshake")
            });
            if warned {
                Ok(())
            } else {
                Err("the router did not warn about a dialer with an unknown ALPN".to_string())
            }
        });
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // A dialer that sends its Initial and goes silent leaves the handshake open until the idle
    // timeout of the router. The router is healthy and must not warn about the timeout.
    #[tokio::test]
    #[traced_test]
    async fn a_dialer_that_goes_silent_in_the_handshake_does_not_make_the_router_warn() -> Result {
        let short_idle = crate::endpoint::QuicTransportConfig::builder()
            .max_idle_timeout(Some(
                crate::endpoint::IdleTimeout::try_from(Duration::from_secs(1)).anyerr()?,
            ))
            .build();
        let server = Endpoint::builder(presets::Minimal)
            .transport_config(short_idle)
            .bind()
            .await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let (proxy_addr, proxy, _replied) = proxy_to_first_packet_only(ipv4_addr(&server)).await?;
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(proxy_addr)]);

        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        n0_future::time::timeout(Duration::from_secs(10), async {
            while !logs_contain("Ignoring connection: invalid handshake") {
                n0_future::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;

        assert_no_warning!(
            "Ignoring connection: invalid handshake",
            "a dialer that went silent in the handshake"
        );
        // The timeout of the handshake is the path under test. Without this line the test would
        // pass when the handshake ends in another way, or not at all.
        logs_assert(|lines: &[&str]| {
            let timed_out = lines.iter().any(|line| {
                line.contains(" DEBUG ")
                    && line.contains("Ignoring connection: invalid handshake")
                    && line.contains("timed out")
            });
            if timed_out {
                Ok(())
            } else {
                Err("the router did not log the timeout of the handshake at debug".to_string())
            }
        });
        dialing.abort();
        proxy.iter().for_each(|task| task.abort());
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// The count of the log lines that report the end of an incoming handshake.
    macro_rules! wait_for_ends {
        ($count:expr) => {
            n0_future::time::timeout(Duration::from_secs(10), async {
                loop {
                    let seen = std::sync::atomic::AtomicUsize::new(0);
                    logs_assert(|lines: &[&str]| {
                        let ends = lines.iter().filter(|line| {
                            line.contains("Ignoring connection")
                                || line.contains("Accepting incoming connection ended")
                        });
                        seen.store(ends.count(), std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    });
                    if seen.into_inner() >= $count {
                        break;
                    }
                    n0_future::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .anyerr()?
        };
    }

    /// Dials the address of `server` with the id of another endpoint: the dialer does not trust
    /// the certificate, and ends the handshake.
    async fn dial_the_wrong_id(client: &Endpoint, server: &Endpoint, times: usize) {
        let addr = iroh_base::EndpointAddr::new(iroh_base::SecretKey::generate().public())
            .with_addrs([iroh_base::TransportAddr::Ip(ipv4_addr(server))]);
        for _ in 0..times {
            assert!(client.connect(addr.clone(), ECHO_ALPN).await.is_err());
        }
    }

    #[tokio::test]
    #[traced_test]
    async fn many_orderly_ends_in_a_row_make_the_router_warn() -> Result {
        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;

        dial_the_wrong_id(&client, &server, 20).await;
        wait_for_ends!(20);
        assert!(logs_contain("incoming handshakes in a row"));

        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn a_handshake_that_succeeds_ends_the_run_of_orderly_ends() -> Result {
        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;

        dial_the_wrong_id(&client, &server, 19).await;
        wait_for_ends!(19);
        let conn = client.connect(server.addr(), ECHO_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(b"ok").await.anyerr()?;
        send.finish().anyerr()?;
        recv.read_to_end(16).await.anyerr()?;
        dial_the_wrong_id(&client, &server, 19).await;
        wait_for_ends!(38);
        assert!(!logs_contain("incoming handshakes in a row"));

        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // `Incoming::accept` fails with `TimedOut` for a handshake that did not start: the remote
    // vanished, or the Initial waited in the queue of this endpoint for longer than the idle
    // timeout. This end cannot tell which. So such a handshake is not a proof that the remote
    // ended it, and it must not count toward the run of ends that the remote caused.
    #[tokio::test]
    async fn a_handshake_that_timed_out_at_accept_is_not_counted_as_an_end_by_the_remote() -> Result
    {
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let in_a_row = AtomicUsize::new(0);

        for _ in 0..ORDERLY_ENDS_IN_A_ROW {
            count_accept_end(&ConnectionError::TimedOut, &endpoint, &in_a_row);
        }

        assert_eq!(in_a_row.load(Ordering::Relaxed), 0);
        assert_eq!(
            endpoint.socket_metrics().incoming_handshake_timed_out.get(),
            ORDERLY_ENDS_IN_A_ROW as u64
        );
        Ok(())
    }

    // A handler that panics ends the accept loop. The handlers shutdown hooks run after that, and
    // they must see a router that is shut down.
    #[tokio::test]
    async fn the_router_is_shut_down_when_the_shutdown_hooks_run_after_a_handler_panic() -> Result {
        use std::sync::{
            OnceLock,
            atomic::{AtomicBool, Ordering::Relaxed},
        };

        use n0_future::time;

        #[derive(Debug, Clone)]
        struct PanicsAtAccept {
            router: Arc<OnceLock<Router>>,
            shut_down_at_hook: Arc<AtomicBool>,
            hook_ran: Arc<AtomicBool>,
        }

        impl ProtocolHandler for PanicsAtAccept {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                panic!("the handler panics on purpose");
            }

            async fn shutdown(&self) {
                let router = self.router.get().expect("set before the first dial");
                self.shut_down_at_hook.store(router.is_shutdown(), Relaxed);
                self.hook_ran.store(true, Relaxed);
            }
        }

        let handler = PanicsAtAccept {
            router: Arc::default(),
            shut_down_at_hook: Arc::default(),
            hook_ran: Arc::default(),
        };
        let e1 = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(e1.clone())
            .accept(ECHO_ALPN, handler.clone())
            .spawn();
        handler.router.set(router.clone()).ok();
        let e2 = Endpoint::bind(presets::Minimal).await?;
        let conn = e2
            .connect(router.endpoint().addr(), ECHO_ALPN)
            .await
            .anyerr()?;
        conn.closed().await;

        time::timeout(Duration::from_secs(5), async {
            while !handler.hook_ran.load(Relaxed) {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;
        assert!(handler.shut_down_at_hook.load(Relaxed));
        e2.close().await;
        Ok(())
    }

    // A run of ends by the remote that goes on must stay visible. The warning comes at 20 ends,
    // and again each time the run doubles: at 40 and at 80. A run of 100 has 3 warnings.
    #[tokio::test]
    #[traced_test]
    async fn a_run_of_ends_by_the_remote_that_goes_on_warns_each_time_it_doubles() -> Result {
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let in_a_row = AtomicUsize::new(0);

        for _ in 0..100 {
            count_orderly_end(&ConnectionError::Reset, &endpoint, &in_a_row);
        }

        logs_assert(|lines: &[&str]| {
            let warnings = lines
                .iter()
                .filter(|line| line.contains("incoming handshakes in a row ended by the remote"))
                .count();
            match warnings {
                3 => Ok(()),
                n => Err(format!("{n} warnings, wanted 3")),
            }
        });
        Ok(())
    }

    // The rule that decides which end of a connection attempt gets a warning. The ends that the
    // remote causes are orderly. All the others stay warnings, because they point to a fault or a
    // misconfiguration.
    #[test]
    fn the_router_warns_only_for_the_ends_that_the_remote_did_not_cause() {
        use crate::endpoint::{
            ApplicationClose, ConnectionClose, TransportError, TransportErrorCode,
        };

        let alert =
            |code| ConnectionError::TransportError(TransportError::new(code, String::new()));
        // The remote closed with a transport code, as a remote in the handshake does.
        let closed_by_the_remote = |code| {
            ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: code,
                frame_type: noq_proto::MaybeFrame::None,
                reason: Default::default(),
            })
        };
        for orderly in [
            ConnectionError::TimedOut,
            ConnectionError::Reset,
            ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: 0u8.into(),
                reason: Default::default(),
            }),
            closed_by_the_remote(TransportErrorCode::NO_ERROR),
            // An application close before the handshake is done travels as this code.
            closed_by_the_remote(TransportErrorCode::APPLICATION_ERROR),
            // The remote does not trust this endpoint: a bad_certificate or an unknown_ca alert.
            // A probe of another mesh on a shared port ladder does that by design.
            closed_by_the_remote(TransportErrorCode::crypto(42)),
            closed_by_the_remote(TransportErrorCode::crypto(48)),
        ] {
            assert!(is_orderly_end(&orderly), "{orderly:?} must be orderly");
        }
        for unexpected in [
            ConnectionError::LocallyClosed,
            ConnectionError::CidsExhausted,
            ConnectionError::VersionMismatch,
            // no_application_protocol: the dialer and the router disagree on the ALPN
            alert(TransportErrorCode::crypto(120)),
            // bad_certificate
            alert(TransportErrorCode::crypto(42)),
            // another alert: handshake_failure
            alert(TransportErrorCode::crypto(40)),
            // the remote reports a fault of this endpoint
            closed_by_the_remote(TransportErrorCode::PROTOCOL_VIOLATION),
            closed_by_the_remote(TransportErrorCode::FLOW_CONTROL_ERROR),
            // the remote reports a TLS alert that is not a choice not to trust us: a version
            // skew (handshake_failure), a malformed handshake (illegal_parameter), a handshake
            // signature that it cannot verify (decrypt_error) and a fault of the remote
            // (internal_error)
            closed_by_the_remote(TransportErrorCode::crypto(40)),
            closed_by_the_remote(TransportErrorCode::crypto(47)),
            closed_by_the_remote(TransportErrorCode::crypto(51)),
            closed_by_the_remote(TransportErrorCode::crypto(80)),
        ] {
            assert!(
                !is_orderly_end(&unexpected),
                "{unexpected:?} must stay a warning"
            );
        }
    }

    // The app can close the endpoint of a router. A handshake that is still open then ends with
    // `LocallyClosed`, a moment before the router cancels it. The endpoint was closed on purpose,
    // so the router must not warn about it. A handler that is slow to shut down makes that moment
    // long enough to see.
    #[tokio::test]
    #[traced_test]
    async fn a_handshake_that_the_close_of_the_endpoint_ends_does_not_make_the_router_warn()
    -> Result {
        #[derive(Debug)]
        struct SlowToShutDown;

        impl ProtocolHandler for SlowToShutDown {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                Ok(())
            }

            async fn shutdown(&self) {
                n0_future::time::sleep(Duration::from_millis(500)).await;
            }
        }

        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, SlowToShutDown)
            .spawn();
        let (proxy_addr, proxy, replied) = proxy_to_first_packet_only(ipv4_addr(&server)).await?;
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(proxy_addr)]);

        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        // the server has the Initial and waits for the rest of the handshake
        within(replied.notified()).await?;

        server.close().await;
        router.shutdown().await.anyerr()?;

        assert_no_warning!(
            "Ignoring connection: invalid handshake",
            "a handshake that the close of the endpoint ended"
        );
        // Without this line the test would pass when the handshake task logs nothing.
        logs_assert(|lines: &[&str]| {
            let ended = lines.iter().any(|line| {
                line.contains(" DEBUG ") && line.contains("Ignoring connection: invalid handshake")
            });
            if ended {
                Ok(())
            } else {
                Err("the router did not log the end of the handshake at debug".to_string())
            }
        });
        dialing.abort();
        proxy.iter().for_each(|task| task.abort());
        client.close().await;
        Ok(())
    }

    // The app can close the endpoint while the ALPN of a handshake is still to come: the
    // ClientHello of a dialer spans two Initial packets, and the second is still in flight. The
    // read of the ALPN then ends with `LocallyClosed`. The endpoint was closed on purpose, so
    // the router must not warn about it, as it does not for a handshake that the close ends.
    #[tokio::test]
    async fn the_alpn_read_that_the_close_of_the_endpoint_ends_is_orderly() -> Result {
        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let locally_closed = || {
            e!(AlpnError::ConnectionError {
                source: ConnectionError::LocallyClosed
            })
        };
        assert!(
            !is_orderly_alpn_end(&locally_closed(), &endpoint),
            "an endpoint that is open did not end the read: that is a fault"
        );

        endpoint.close().await;

        assert!(is_orderly_alpn_end(&locally_closed(), &endpoint));
        assert!(
            is_orderly_alpn_end(
                &e!(AlpnError::ConnectionError {
                    source: ConnectionError::TimedOut
                }),
                &endpoint
            ),
            "a dialer that went silent is orderly as before"
        );
        assert!(
            !is_orderly_alpn_end(&e!(AlpnError::Unavailable), &endpoint),
            "a handshake without an ALPN stays a warning"
        );
        Ok(())
    }

    /// A handler that fails the connection when its router stops, or when its endpoint closes.
    #[derive(Debug, Clone, Default)]
    struct FailsAtTheEnd {
        endpoint: Option<Endpoint>,
        entered: Arc<tokio::sync::Notify>,
        stopped: Arc<tokio::sync::Notify>,
        failed: Arc<tokio::sync::Notify>,
    }

    impl ProtocolHandler for FailsAtTheEnd {
        async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
            self.entered.notify_one();
            match &self.endpoint {
                Some(endpoint) => endpoint.closed().await,
                None => self.stopped.notified().await,
            }
            // no await follows: the router logs the error before another task runs
            self.failed.notify_one();
            Err(AcceptError::from_err(std::io::Error::other(
                "the actor is gone",
            )))
        }

        async fn shutdown(&self) {
            self.stopped.notify_one();
            // the router cancels the accept futures after this call
            self.failed.notified().await;
        }
    }

    // A handler can fail a connection that it took before it was told to shut down: gossip answers
    // an accept with `ActorDropped` once its actor is gone. The shutdown of the router causes that
    // error, so the router must not warn about it.
    #[tokio::test]
    #[traced_test]
    async fn a_handler_error_that_the_shutdown_of_the_router_causes_does_not_make_it_warn() -> Result
    {
        let server = Endpoint::bind(presets::Minimal).await?;
        let handler = FailsAtTheEnd::default();
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, handler.clone())
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;
        let _conn = client.connect(server.addr(), ECHO_ALPN).await?;
        within(handler.entered.notified()).await?;

        router.shutdown().await.anyerr()?;

        assert_no_warning!(
            "Handling incoming connection ended with error",
            "a handler error that its own shutdown caused"
        );
        client.close().await;
        Ok(())
    }

    // The app can close the endpoint first. The handler then fails before the router is told to
    // shut down.
    #[tokio::test]
    #[traced_test]
    async fn a_handler_error_that_the_close_of_the_endpoint_causes_does_not_make_it_warn() -> Result
    {
        let server = Endpoint::bind(presets::Minimal).await?;
        let handler = FailsAtTheEnd {
            endpoint: Some(server.clone()),
            ..Default::default()
        };
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, handler.clone())
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;
        let _conn = client.connect(server.addr(), ECHO_ALPN).await?;
        within(handler.entered.notified()).await?;

        server.close().await;
        router.shutdown().await.anyerr()?;

        assert_no_warning!(
            "Handling incoming connection ended with error",
            "a handler error that the close of the endpoint caused"
        );
        client.close().await;
        Ok(())
    }

    // The same error while the router runs is a fault of the handler, and the router must say so.
    #[tokio::test]
    #[traced_test]
    async fn a_handler_error_while_the_router_runs_makes_it_warn() -> Result {
        #[derive(Debug)]
        struct Fails;

        impl ProtocolHandler for Fails {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                Err(AcceptError::from_err(std::io::Error::other(
                    "the handler failed",
                )))
            }
        }

        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Fails)
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;
        let _conn = client.connect(server.addr(), ECHO_ALPN).await?;
        n0_future::time::timeout(Duration::from_secs(10), async {
            while !logs_contain("Handling incoming connection ended with error") {
                n0_future::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;

        logs_assert(|lines: &[&str]| {
            let warned = lines.iter().any(|line| {
                line.contains(" WARN ")
                    && line.contains("Handling incoming connection ended with error")
            });
            if warned {
                Ok(())
            } else {
                Err("the router did not warn about a handler error".to_string())
            }
        });
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Whether a datagram holds a QUIC v1 Handshake packet. A datagram can hold several packets
    /// with a long header, each with its length.
    fn holds_a_handshake_packet(mut datagram: &[u8]) -> bool {
        fn take<'a>(from: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
            let (head, rest) = from.split_at_checked(len)?;
            *from = rest;
            Some(head)
        }
        fn varint(from: &mut &[u8]) -> Option<usize> {
            let first = take(from, 1)?[0];
            let rest = take(from, (1 << (first >> 6)) - 1)?;
            let start = usize::from(first & 0x3f);
            Some(
                rest.iter()
                    .fold(start, |value, byte| (value << 8) | usize::from(*byte)),
            )
        }
        let mut next = || -> Option<bool> {
            let first = take(&mut datagram, 1)?[0];
            if first & 0x80 == 0 {
                return None;
            }
            let kind = (first & 0x30) >> 4;
            take(&mut datagram, 4)?;
            for _connection_id in 0..2 {
                let len = take(&mut datagram, 1)?[0];
                take(&mut datagram, len.into())?;
            }
            if kind == 0 {
                let token = varint(&mut datagram)?;
                take(&mut datagram, token)?;
            }
            let len = varint(&mut datagram)?;
            take(&mut datagram, len)?;
            Some(kind == 2)
        };
        while let Some(handshake) = next() {
            if handshake {
                return true;
            }
        }
        false
    }

    /// Starts a UDP proxy between a client and `server_addr`. It passes the datagrams of the
    /// client until the server sends a Handshake packet, and drops them after that. The server
    /// then has the whole ClientHello, so it knows the ALPN, and it waits for the Finished of the
    /// client. Returns the address for the client to dial, the tasks of the proxy, and a signal
    /// for that moment.
    async fn proxy_to_the_server_handshake_only(
        server_addr: std::net::SocketAddr,
    ) -> Result<(
        std::net::SocketAddr,
        Vec<tokio::task::JoinHandle<()>>,
        Arc<tokio::sync::Notify>,
    )> {
        let client_side = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.anyerr()?);
        let proxy_addr = client_side.local_addr().anyerr()?;
        let server_side = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.anyerr()?);
        let client_addr = Arc::new(Mutex::new(None));
        let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let forward = tokio::spawn({
            let (client_side, server_side, client_addr, silent) = (
                client_side.clone(),
                server_side.clone(),
                client_addr.clone(),
                silent.clone(),
            );
            async move {
                let mut buf = vec![0u8; 2048];
                while let Ok((len, from)) = client_side.recv_from(&mut buf).await {
                    *client_addr.lock().expect("lock") = Some(from);
                    if !silent.load(Ordering::SeqCst) {
                        server_side.send_to(&buf[..len], server_addr).await.ok();
                    }
                }
            }
        });
        let reached = Arc::new(tokio::sync::Notify::new());
        let signal = reached.clone();
        let backward = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((len, _)) = server_side.recv_from(&mut buf).await {
                // before the client gets the datagram, so that it cannot answer in time
                if holds_a_handshake_packet(&buf[..len]) {
                    silent.store(true, Ordering::SeqCst);
                    signal.notify_one();
                }
                let to = *client_addr.lock().expect("lock");
                if let Some(to) = to {
                    client_side.send_to(&buf[..len], to).await.ok();
                }
            }
        });
        Ok((proxy_addr, vec![forward, backward], reached))
    }

    /// Fails if the log has no debug line for the end of the handshake, or a warning for it.
    macro_rules! assert_a_quiet_accept_end {
        ($about:expr) => {
            assert_no_warning!("Accepting incoming connection ended with error", $about);
            logs_assert(|lines: &[&str]| {
                let ended = lines.iter().any(|line| {
                    line.contains(" DEBUG ")
                        && line.contains("Accepting incoming connection ended with error")
                });
                if ended {
                    Ok(())
                } else {
                    Err("the router did not log the end of the handshake at debug".to_string())
                }
            });
        };
    }

    // The dialer goes silent after the server knows the ALPN: the router waits for the rest of the
    // handshake in `on_accepting`, not in the read of the ALPN.
    #[tokio::test]
    #[traced_test]
    async fn a_dialer_that_goes_silent_after_its_alpn_does_not_make_the_router_warn() -> Result {
        let short_idle = crate::endpoint::QuicTransportConfig::builder()
            .max_idle_timeout(Some(
                crate::endpoint::IdleTimeout::try_from(Duration::from_secs(1)).anyerr()?,
            ))
            .build();
        let server = Endpoint::builder(presets::Minimal)
            .transport_config(short_idle)
            .bind()
            .await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let (proxy_addr, proxy, _reached) =
            proxy_to_the_server_handshake_only(ipv4_addr(&server)).await?;
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(proxy_addr)]);

        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        n0_future::time::timeout(Duration::from_secs(10), async {
            while !logs_contain("Accepting incoming connection ended with error") {
                n0_future::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .anyerr()?;

        assert_a_quiet_accept_end!("a dialer that went silent after its ALPN");
        dialing.abort();
        proxy.iter().for_each(|task| task.abort());
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // The same moment, ended by the close of the endpoint.
    #[tokio::test]
    #[traced_test]
    async fn a_close_after_the_alpn_of_a_handshake_does_not_make_the_router_warn() -> Result {
        #[derive(Debug)]
        struct SlowToShutDown;

        impl ProtocolHandler for SlowToShutDown {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                Ok(())
            }

            async fn shutdown(&self) {
                n0_future::time::sleep(Duration::from_millis(500)).await;
            }
        }

        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, SlowToShutDown)
            .spawn();
        let (proxy_addr, proxy, reached) =
            proxy_to_the_server_handshake_only(ipv4_addr(&server)).await?;
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(proxy_addr)]);

        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        within(reached.notified()).await?;
        // the router has no event for the end of the ALPN read
        n0_future::time::sleep(Duration::from_millis(200)).await;

        server.close().await;
        router.shutdown().await.anyerr()?;

        assert_a_quiet_accept_end!("a handshake that the close of the endpoint ended");
        dialing.abort();
        proxy.iter().for_each(|task| task.abort());
        client.close().await;
        Ok(())
    }

    // A handshake that the router takes up after its timeout fails at accept. The line must say
    // who sent it.
    #[tokio::test]
    #[traced_test]
    async fn a_refused_incoming_connection_is_logged_with_its_sender() -> Result {
        let short_idle = crate::endpoint::QuicTransportConfig::builder()
            .max_idle_timeout(Some(
                crate::endpoint::IdleTimeout::try_from(Duration::from_millis(200)).anyerr()?,
            ))
            .build();
        let server = Endpoint::builder(presets::Minimal)
            .transport_config(short_idle)
            .alpns(vec![ECHO_ALPN.to_vec()])
            .bind()
            .await?;
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(ipv4_addr(&server))]);
        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        let incoming = within(server.accept())
            .await?
            .std_context("no incoming connection")?;
        n0_future::time::sleep(Duration::from_millis(600)).await;
        handle_connection(
            incoming,
            Default::default(),
            server.clone(),
            Default::default(),
            CancellationToken::new(),
        )
        .await;

        logs_assert(|lines: &[&str]| {
            let line = lines
                .iter()
                .find(|line| line.contains("Ignoring connection: accepting failed"))
                .ok_or("accept did not fail")?;
            if line.contains("remote_addr=") {
                Ok(())
            } else {
                Err(format!("the line does not name the sender: {line}"))
            }
        });
        dialing.abort();
        client.close().await;
        server.close().await;
        Ok(())
    }

    // The handler of these tests holds a handshake in `on_accepting` until the test lets it go,
    // and then fails it with the stop of the remote state of the endpoint.
    #[derive(Debug, Clone, Default)]
    struct StopsTheRemoteState {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl ProtocolHandler for StopsTheRemoteState {
        async fn on_accepting(
            &self,
            _accepting: crate::endpoint::Accepting,
        ) -> Result<Connection, AcceptError> {
            use crate::{endpoint::ConnectingError, socket::RemoteStateActorStoppedError};

            self.entered.notify_one();
            self.release.notified().await;
            Err(e!(ConnectingError::InternalConsistencyError {
                source: RemoteStateActorStoppedError::new()
            })
            .into())
        }

        async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
            Ok(())
        }

        // The router cancels the open handshakes when the shutdown ends. A slow shutdown leaves
        // the failing handshake the time to log.
        async fn shutdown(&self) {
            n0_future::time::sleep(Duration::from_millis(500)).await;
        }
    }

    // A handshake that meets the stop of the remote state of the endpoint ends with an internal
    // consistency error. The stop happens only while the endpoint closes, so the router must not
    // warn about it then. While the endpoint is open the same error is a fault, and it stays a
    // warning.
    #[tokio::test]
    async fn the_stop_of_the_remote_state_is_orderly_only_while_the_endpoint_closes() -> Result {
        use crate::socket::RemoteStateActorStoppedError;

        let endpoint = Endpoint::bind(presets::Minimal).await?;
        let stopped = || -> AcceptError {
            e!(ConnectingError::InternalConsistencyError {
                source: RemoteStateActorStoppedError::new()
            })
            .into()
        };
        assert!(
            !is_endpoint_closed_end(&stopped(), &endpoint),
            "an open endpoint: the stop is a fault"
        );
        endpoint.close().await;
        assert!(
            is_endpoint_closed_end(&stopped(), &endpoint),
            "a closing endpoint: the stop is the close"
        );
        Ok(())
    }

    // The router logs the stop of the remote state at warn while the endpoint is open, where it
    // would point to a fault.
    #[tokio::test]
    #[traced_test]
    async fn the_router_warns_about_the_stop_of_the_remote_state_while_the_endpoint_is_open()
    -> Result {
        let handler = StopsTheRemoteState::default();
        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, handler.clone())
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(ipv4_addr(&server))]);
        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        within(handler.entered.notified()).await?;
        handler.release.notify_one();
        wait_for_ends!(1);

        logs_assert(|lines: &[&str]| {
            let warned = lines.iter().any(|line| {
                line.contains(" WARN ")
                    && line.contains(
                        "Accepting incoming connection ended with error: internal consistency error",
                    )
            });
            if warned {
                Ok(())
            } else {
                Err("the router did not warn about the stop of the remote state".to_string())
            }
        });
        dialing.abort();
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // The same stop, after the close of the endpoint has started, is the close ending the
    // handshake. The router logs it at debug.
    #[tokio::test]
    #[traced_test]
    async fn the_router_logs_the_stop_of_the_remote_state_at_debug_after_the_endpoint_closes()
    -> Result {
        let handler = StopsTheRemoteState::default();
        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, handler.clone())
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(ipv4_addr(&server))]);
        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        within(handler.entered.notified()).await?;
        let closing = tokio::spawn({
            let server = server.clone();
            async move { server.close().await }
        });
        server.closed().await;
        handler.release.notify_one();
        wait_for_ends!(1);

        assert_no_warning!(
            "Accepting incoming connection ended with error",
            "the stop of the remote state after the close of the endpoint"
        );
        // Without this line the test would pass when the handler never failed the handshake.
        logs_assert(|lines: &[&str]| {
            let debugged = lines.iter().any(|line| {
                line.contains(" DEBUG ")
                    && line.contains(
                        "Accepting incoming connection ended with error: internal consistency error",
                    )
            });
            if debugged {
                Ok(())
            } else {
                Err("the router did not log the stop of the remote state at debug".to_string())
            }
        });
        dialing.abort();
        closing.await.anyerr()?;
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    /// Closes the endpoint of a router while the handshake of `client` is open: the proxy passes
    /// only the first datagram of the client.
    ///
    /// Such a handshake ends with `LocallyClosed`, a moment before the router cancels it. The
    /// app closed the endpoint on purpose, so the router must not warn about it. A handler that
    /// is slow to shut down makes that moment long enough to see.
    async fn close_the_router_in_the_handshake_of(client: Endpoint) -> Result {
        #[derive(Debug)]
        struct SlowToShutDown;

        impl ProtocolHandler for SlowToShutDown {
            async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
                Ok(())
            }

            async fn shutdown(&self) {
                n0_future::time::sleep(Duration::from_millis(500)).await;
            }
        }

        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, SlowToShutDown)
            .spawn();
        let (proxy_addr, proxy, replied) = proxy_to_first_packet_only(ipv4_addr(&server)).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(proxy_addr)]);

        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        // the server has the first packet and waits for the rest of the handshake
        within(replied.notified()).await?;

        server.close().await;
        n0_future::time::sleep(Duration::from_millis(200)).await;

        dialing.abort();
        proxy.iter().for_each(|task| task.abort());
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // The same misconfiguration with the default, post-quantum client. Only a ClientHello of more
    // than one datagram reaches the read of the ALPN with this error, so the line also proves
    // that the post-quantum path ran.
    #[cfg(any(feature = "tls-ring-ml-kem", feature = "tls-aws-lc-rs"))]
    #[tokio::test]
    #[traced_test]
    async fn a_post_quantum_dialer_with_an_unknown_alpn_makes_the_router_warn() -> Result {
        let server = Endpoint::bind(presets::Minimal).await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let client = Endpoint::bind(presets::Minimal).await?;

        let res = client.connect(server.addr(), b"/iroh/other/1").await;
        assert!(res.is_err(), "the router serves no such ALPN");
        wait_for_ends!(1);

        logs_assert(|lines: &[&str]| {
            let warned = lines.iter().any(|line| {
                line.contains(" WARN ")
                    && line.contains("Ignoring connection: invalid handshake")
                    && line.contains("peer doesn't support any known protocol")
            });
            if warned {
                Ok(())
            } else {
                Err("the router did not warn about a dialer with an unknown ALPN".to_string())
            }
        });
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // The default, post-quantum client needs two datagrams for its ClientHello, and the proxy
    // passes one. The router waits for the rest in the read of the ALPN, and the idle timeout
    // ends the handshake there. A client with a one-datagram ClientHello does not stop at that
    // point, so the line also proves that the post-quantum path ran.
    #[cfg(any(feature = "tls-ring-ml-kem", feature = "tls-aws-lc-rs"))]
    #[tokio::test]
    #[traced_test]
    async fn a_post_quantum_dialer_that_goes_silent_does_not_make_the_router_warn() -> Result {
        let short_idle = crate::endpoint::QuicTransportConfig::builder()
            .max_idle_timeout(Some(
                crate::endpoint::IdleTimeout::try_from(Duration::from_secs(1)).anyerr()?,
            ))
            .build();
        let server = Endpoint::builder(presets::Minimal)
            .transport_config(short_idle)
            .bind()
            .await?;
        let router = Router::builder(server.clone())
            .accept(ECHO_ALPN, Echo)
            .spawn();
        let (proxy_addr, proxy, _replied) = proxy_to_first_packet_only(ipv4_addr(&server)).await?;
        let client = Endpoint::bind(presets::Minimal).await?;
        let addr = iroh_base::EndpointAddr::new(server.id())
            .with_addrs([iroh_base::TransportAddr::Ip(proxy_addr)]);

        let dialing = tokio::spawn({
            let client = client.clone();
            async move { client.connect(addr, ECHO_ALPN).await }
        });
        wait_for_ends!(1);

        assert_no_warning!(
            "Ignoring connection",
            "a dialer that went silent in the handshake"
        );
        logs_assert(|lines: &[&str]| {
            let timed_out = lines.iter().any(|line| {
                line.contains(" DEBUG ") && line.contains("Ignoring connection: invalid handshake")
            });
            if timed_out {
                Ok(())
            } else {
                Err("the router did not log the timeout of the handshake at debug".to_string())
            }
        });
        dialing.abort();
        proxy.iter().for_each(|task| task.abort());
        client.close().await;
        router.shutdown().await.anyerr()?;
        Ok(())
    }

    // A post-quantum ClientHello is half there, so the close ends the read of the ALPN.
    #[cfg(any(feature = "tls-ring-ml-kem", feature = "tls-aws-lc-rs"))]
    #[tokio::test]
    #[traced_test]
    async fn a_post_quantum_handshake_that_the_close_ends_does_not_make_the_router_warn() -> Result
    {
        close_the_router_in_the_handshake_of(Endpoint::bind(presets::Minimal).await?).await?;

        assert_no_warning!(
            "Ignoring connection: invalid handshake",
            "a handshake that the close of the endpoint ended"
        );
        // Without this line the test would pass when the handshake stops at another step.
        logs_assert(|lines: &[&str]| {
            let ended = lines.iter().any(|line| {
                line.contains(" DEBUG ") && line.contains("Ignoring connection: invalid handshake")
            });
            if ended {
                Ok(())
            } else {
                Err("the router did not log the end of the handshake at debug".to_string())
            }
        });
        Ok(())
    }
}
