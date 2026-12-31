//! What an [`Endpoint`] and its connections do when the endpoint is dropped or closed.

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    panic::{RefUnwindSafe, UnwindSafe},
    pin::pin,
    sync::Arc,
    task::{Context, Wake, Waker},
};

use iroh_base::EndpointAddr;
use n0_error::{Result, StdResultExt};
use n0_future::{
    future::now_or_never,
    time::{self, Duration},
};
use n0_tracing_test::traced_test;

use super::{
    Connection, ConnectionError, ConnectionState, Endpoint, EndpointHooks, ReadError, RecvStream,
    SendStream, WriteError, presets,
};
use crate::{RelayMode, test_utils::run_relay_server, tls::CaTlsConfig};

const ALPN: &[u8] = b"n0/iroh/lifetime";

/// Each step is local, so a wait of this long is a hang.
const HANG: Duration = Duration::from_secs(10);

async fn bind() -> Result<Endpoint> {
    Ok(Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .anyerr()?
        .bind()
        .await?)
}

fn addr_of(endpoint: &Endpoint) -> EndpointAddr {
    EndpointAddr::new(endpoint.id()).with_ip_addr(endpoint.bound_sockets()[0])
}

/// Sends back what arrives on each stream of the connection.
async fn echo(conn: Connection) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                if send.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            send.finish().ok();
        });
    }
}

struct Pair {
    client: Endpoint,
    conn: Connection,
    server: Endpoint,
}

async fn pair() -> Result<Pair> {
    let server = bind().await?;
    let client = bind().await?;
    tokio::spawn({
        let server = server.clone();
        async move {
            while let Some(incoming) = server.accept().await {
                if let Ok(conn) = incoming.await {
                    tokio::spawn(echo(conn));
                }
            }
        }
    });
    let conn = client.connect(addr_of(&server), ALPN).await?;
    Ok(Pair {
        client,
        conn,
        server,
    })
}

/// Sends one byte and waits for it to come back.
async fn round_trip(send: &mut SendStream, recv: &mut RecvStream) -> Result {
    send.write_all(b"a").await.anyerr()?;
    let mut buf = [0u8; 1];
    time::timeout(HANG, recv.read_exact(&mut buf))
        .await
        .std_context("no answer")?
        .anyerr()?;
    assert_eq!(&buf, b"a");
    Ok(())
}

/// Both halves of a stream report the loss of the connection, and do not wait.
async fn stream_end(mut send: SendStream, mut recv: RecvStream) -> [ConnectionError; 2] {
    let mut buf = [0u8; 1];
    let read = time::timeout(HANG, recv.read(&mut buf))
        .await
        .expect("the read hangs");
    let write = time::timeout(HANG, send.write_all(b"b"))
        .await
        .expect("the write hangs");
    match (read, write) {
        (Err(ReadError::ConnectionLost(read)), Err(WriteError::ConnectionLost(write))) => {
            [read, write]
        }
        other => panic!("not a lost connection: {other:?}"),
    }
}

/// The streams end because this side dropped the endpoint.
async fn assert_stream_ended(send: SendStream, recv: RecvStream) {
    for reason in stream_end(send, recv).await {
        assert!(
            matches!(reason, ConnectionError::LocallyClosed),
            "{reason:?}"
        );
    }
}

async fn wait_port_free(addr: SocketAddr, limit: Duration) -> bool {
    time::timeout(limit, async {
        while tokio::net::UdpSocket::bind(addr).await.is_err() {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
#[traced_test]
async fn a_held_connection_keeps_its_endpoint() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    drop(client);
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    conn.close(0u32.into(), b"");
    server.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[traced_test]
async fn a_dropped_endpoint_ends_the_streams_of_its_connections() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    drop(client);
    drop(conn);
    assert_stream_ended(send, recv).await;
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn a_weak_handle_reports_the_close_of_a_dropped_endpoint() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    let weak = conn.weak_handle();
    let registered = weak.closed();
    drop(client);
    drop(conn);
    let closed = time::timeout(HANG, registered)
        .await
        .expect("closed() hangs");
    let reason = closed.map(|closed| closed.reason);
    assert!(
        matches!(reason, Some(ConnectionError::LocallyClosed)),
        "{reason:?}"
    );
    // The stream still holds the connection, but its endpoint is gone.
    assert!(weak.upgrade().is_none());
    time::timeout(HANG, weak.closed())
        .await
        .expect("closed() hangs after the endpoint is gone");
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn close_ends_held_connections() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    client.close().await;
    time::timeout(HANG, conn.closed())
        .await
        .expect("closed() hangs");
    stream_end(send, recv).await;
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn the_endpoint_is_freed_after_its_last_connection() -> Result {
    for close in [false, true] {
        let Pair {
            client,
            conn,
            server,
        } = pair().await?;
        let inner = Arc::downgrade(&client.inner);
        let bound = client.bound_sockets()[0];
        if close {
            client.close().await;
        }
        drop(client);
        drop(conn);
        time::timeout(HANG, async {
            while inner.strong_count() > 0 {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the endpoint is not freed");
        assert!(wait_port_free(bound, HANG).await, "the port is not free");
        server.close().await;
    }
    Ok(())
}

/// A hook that tells by its count whether the endpoint still holds it.
#[derive(Debug)]
struct Held(#[allow(dead_code)] Arc<()>);

impl EndpointHooks for Held {}

/// Nothing that waits for the drop keeps the values of a closed endpoint.
#[tokio::test]
#[traced_test]
async fn a_closed_endpoint_frees_its_hooks_at_once() -> Result {
    let held = Arc::new(());
    let server = bind().await?;
    let client = Endpoint::builder(presets::Minimal)
        .hooks(Held(held.clone()))
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .anyerr()?
        .bind()
        .await?;
    let accept = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.expect("the server is open").await }
    });
    let conn = client.connect(addr_of(&server), ALPN).await?;
    let _server_conn = accept.await.anyerr()??;
    client.close().await;
    drop(client);
    drop(conn);
    // Less than `DROPPED_DRIVERS_TIMEOUT`, which a task that held the hooks would add.
    time::timeout(Duration::from_millis(500), async {
        while Arc::strong_count(&held) > 1 {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .std_context("the hook is not freed")?;
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn a_drop_on_the_runtime_of_the_endpoint_ends_the_streams() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    drop(conn);
    let runtime = client.inner.runtime();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    noq::Runtime::spawn(
        &*runtime,
        Box::pin(async move {
            drop(client);
            done_tx.send(()).ok();
        }),
    );
    time::timeout(HANG, done_rx)
        .await
        .expect("the drop hangs")
        .std_context("the drop did not return")?;
    assert_stream_ended(send, recv).await;
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn a_drop_after_an_unfinished_close_ends_the_streams() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    let bound = client.bound_sockets()[0];
    assert!(now_or_never(client.close()).is_none(), "the close is done");
    drop(client);
    drop(conn);
    assert_stream_ended(send, recv).await;
    let free = wait_port_free(bound, HANG).await;
    assert!(free, "the port {bound} is not free");
    server.close().await;
    Ok(())
}

/// A pair where the server took its side of the connection before the handshake ended.
async fn incoming_0rtt_pair() -> Result<(
    Endpoint,
    super::IncomingZeroRttConnection,
    Endpoint,
    Connection,
)> {
    let server = bind().await?;
    let client = bind().await?;
    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            let incoming = server.accept().await.expect("the server is open");
            incoming
                .accept()
                .anyerr()
                .map(|accepting| accepting.into_0rtt())
        }
    });
    let conn = client.connect(addr_of(&server), ALPN).await?;
    let zrtt = accept.await.anyerr()??;
    Ok((server, zrtt, client, conn))
}

#[tokio::test]
#[traced_test]
async fn a_held_incoming_0rtt_connection_keeps_its_endpoint() -> Result {
    let (server, zrtt, client, conn) = incoming_0rtt_pair().await?;
    drop(server);
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    send.write_all(b"a").await.anyerr()?;
    let (mut server_send, mut server_recv) = time::timeout(HANG, zrtt.accept_bi())
        .await
        .std_context("no stream")?
        .anyerr()?;
    let mut buf = [0u8; 1];
    server_recv.read_exact(&mut buf).await.anyerr()?;
    server_send.write_all(&buf).await.anyerr()?;
    time::timeout(HANG, recv.read_exact(&mut buf))
        .await
        .std_context("no answer")?
        .anyerr()?;
    client.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn a_dropped_endpoint_ends_the_streams_of_an_incoming_0rtt_connection() -> Result {
    let (server, zrtt, client, conn) = incoming_0rtt_pair().await?;
    let (mut send, _recv) = conn.open_bi().await.anyerr()?;
    send.write_all(b"a").await.anyerr()?;
    let (server_send, mut server_recv) = time::timeout(HANG, zrtt.accept_bi())
        .await
        .std_context("no stream")?
        .anyerr()?;
    let mut buf = [0u8; 1];
    server_recv.read_exact(&mut buf).await.anyerr()?;
    drop(server);
    drop(zrtt);
    assert_stream_ended(server_send, server_recv).await;
    client.close().await;
    Ok(())
}

/// A second connection to a server, taken before its handshake ended.
async fn outgoing_0rtt_pair() -> Result<(Endpoint, super::OutgoingZeroRttConnection, Endpoint)> {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    conn.close(0u32.into(), b"");
    let connecting = client
        .connect_with_opts(addr_of(&server), ALPN, Default::default())
        .await?;
    let zrtt = connecting.into_0rtt().expect("the client has a ticket");
    Ok((client, zrtt, server))
}

#[tokio::test]
#[traced_test]
async fn a_held_outgoing_0rtt_connection_keeps_its_endpoint() -> Result {
    let (client, zrtt, server) = outgoing_0rtt_pair().await?;
    drop(client);
    let (mut send, mut recv) = zrtt.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    zrtt.close(0u32.into(), b"");
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn a_dropped_endpoint_ends_the_streams_of_an_outgoing_0rtt_connection() -> Result {
    let (client, zrtt, server) = outgoing_0rtt_pair().await?;
    let (mut send, mut recv) = zrtt.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    drop(client);
    drop(zrtt);
    assert_stream_ended(send, recv).await;
    server.close().await;
    Ok(())
}

/// The runtime of a dropped endpoint is not cancelled, so its tasks must end by themselves.
#[tokio::test]
#[traced_test]
async fn a_dropped_endpoint_leaves_no_task() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    let runtime = client.inner.runtime();
    let inner = Arc::downgrade(&client.inner);
    let bound = client.bound_sockets()[0];
    drop(client);
    drop(conn);
    assert_stream_ended(send, recv).await;
    time::timeout(HANG, async {
        while runtime.task_count() > 0 || inner.strong_count() > 0 {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .std_context("the endpoint left a task behind")?;
    assert!(wait_port_free(bound, HANG).await, "the port is not free");
    server.close().await;
    Ok(())
}

/// A waker that is the only owner of a connection.
struct Holds(#[allow(dead_code)] Connection);

// The waker does nothing, but it owns the connection: `Waker::noop` cannot.
#[allow(clippy::manual_noop_waker)]
impl Wake for Holds {
    fn wake(self: Arc<Self>) {}
}

/// noq drops a replaced waker while it holds the lock of the connection. When the waker owns
/// the last connection, the endpoint drops there too.
#[tokio::test]
#[traced_test]
async fn the_last_connection_can_drop_with_a_replaced_waker() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    round_trip(&mut send, &mut recv).await?;
    drop(client);

    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let thread_runtime = tokio::runtime::Handle::current();
    // A thread of its own: a deadlock must fail the test, not hang it.
    std::thread::spawn(move || {
        let _guard = thread_runtime.enter();
        let mut buf = [0u8; 1];
        {
            let mut read = pin!(recv.read(&mut buf));
            let waker = Waker::from(Arc::new(Holds(conn)));
            let first = read.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(first.is_pending());
            drop(waker);
            // Replaces the stored waker, which drops the connection and the endpoint.
            let _ = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        }
        done_tx.send((send, recv)).ok();
    });
    let (send, recv) = time::timeout(HANG, done_rx)
        .await
        .std_context("the drop of the waker hangs")?
        .std_context("the drop of the waker panicked")?;
    assert_stream_ended(send, recv).await;
    server.close().await;
    Ok(())
}

/// `close()` leaves the relay even while a connection is held, so the endpoint id is free.
#[tokio::test]
#[traced_test]
async fn close_ends_the_relay_session_while_a_connection_is_held() -> Result {
    let (relay_map, _relay_url, relay) = run_relay_server().await?;
    let bind = async || {
        Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await
    };
    let server = bind().await?;
    let client = bind().await?;
    server.online().await;
    client.online().await;
    let accept = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.expect("the server is open").await }
    });
    let conn = client.connect(server.addr(), ALPN).await?;
    let _server_conn = accept.await.anyerr()??;
    let disconnects = || relay.metrics().server.disconnects.get();
    assert_eq!(disconnects(), 0);
    client.close().await;
    time::timeout(HANG, async {
        while disconnects() == 0 {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .std_context("the relay session is still there")?;
    drop(conn);
    server.close().await;
    Ok(())
}

/// A held connection keeps the UDP port bound after `close()`, also before connections held
/// their endpoint: the noq connection has a sender of the socket. The docs of [`Connection`]
/// say so. Its drop frees the port.
#[tokio::test]
#[traced_test]
async fn a_closed_connection_that_is_held_keeps_the_port() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let bound = client.bound_sockets()[0];
    client.close().await;
    drop(client);
    assert!(
        !wait_port_free(bound, Duration::from_secs(1)).await,
        "the port is free: update the docs"
    );
    drop(conn);
    assert!(wait_port_free(bound, HANG).await, "the port is not free");
    server.close().await;
    Ok(())
}

/// How long the tasks of a dropped endpoint can run.
const TASKS_END: Duration = Duration::from_secs(10);

async fn assert_no_task(runtime: &crate::runtime::Runtime) {
    time::timeout(TASKS_END, async {
        while runtime.task_count() > 0 {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} tasks still run", runtime.task_count()));
}

/// The case that hung: 2 handles of one noq connection, and no iroh handle that keeps the
/// endpoint.
#[tokio::test]
#[traced_test]
async fn a_dropped_endpoint_closes_a_connection_with_2_handles() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let first = conn.noq().clone();
    let second = conn.noq().clone();
    let runtime = client.inner.runtime();
    drop(client);
    drop(conn);
    let closed = time::timeout(HANG, first.closed())
        .await
        .expect("closed() hangs");
    assert!(
        matches!(closed, ConnectionError::LocallyClosed),
        "{closed:?}"
    );
    assert_no_task(&runtime).await;
    drop(second);
    server.close().await;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn no_task_is_left_while_a_stream_is_held() -> Result {
    for peer_gone in [false, true] {
        let Pair {
            client,
            conn,
            server,
        } = pair().await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        round_trip(&mut send, &mut recv).await?;
        if peer_gone {
            // A dropped socket that answers nothing: the close of the client finds no peer.
            server.inner.runtime().abort();
        }
        let runtime = client.inner.runtime();
        let bound = client.bound_sockets()[0];
        drop(client);
        drop(conn);
        assert_no_task(&runtime).await;
        drop((send, recv));
        assert!(wait_port_free(bound, HANG).await, "the port is not free");
        server.close().await;
    }
    Ok(())
}

/// No stream, so nothing to send before the close.
#[tokio::test]
#[traced_test]
async fn no_task_is_left_with_an_idle_connection() -> Result {
    let Pair {
        client,
        conn,
        server,
    } = pair().await?;
    let held = conn.noq().clone();
    // The handshake is over on both sides then: the connection has nothing to send but acks.
    time::timeout(HANG, held.handshake_confirmed())
        .await
        .std_context("the handshake is not confirmed")?
        .anyerr()?;
    let runtime = client.inner.runtime();
    drop(client);
    drop(conn);
    assert_no_task(&runtime).await;
    let reason = held.close_reason();
    assert!(
        matches!(reason, Some(ConnectionError::LocallyClosed)),
        "{reason:?}"
    );
    server.close().await;
    Ok(())
}

/// Compile-time: the endpoint that a connection holds does not end its unwind safety.
///
/// Stated for any data, because the data of a connection is unwind safe only in some builds:
/// not where `tokio` uses `parking_lot`, as in a build of the whole workspace.
#[allow(dead_code)]
fn a_connection_is_as_unwind_safe_as_its_data<T: ConnectionState>()
where
    T::Data: UnwindSafe + RefUnwindSafe,
{
    fn unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}
    unwind_safe::<Connection<T>>();
}
