//! A remote dies with no close and comes back with the same key on a new address. A dial to
//! that address must work, while the connection to the dead one still lives.
#![cfg(all(with_crypto_provider, not(wasm_browser)))]

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, QuicTransportConfig, presets},
};
use n0_error::{Result, StdResultExt};
use n0_future::{
    StreamExt,
    time::{self, Duration},
};
use tokio::sync::oneshot;

const ALPN: &[u8] = b"iroh/test/redial";
// Far less than the idle timeout of the dead connection.
const BOUND: Duration = Duration::from_secs(5);
// The dial names the new address, so the first Initial must reach it. The wait for a resend of
// the Initial takes about 1 s.
const FAST: Duration = Duration::from_millis(500);

async fn bind(secret: SecretKey) -> Result<Endpoint> {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .anyerr()
}

async fn bind_with_keep_alive(secret: SecretKey, keep_alive: Duration) -> Result<Endpoint> {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![ALPN.to_vec()])
        .transport_config(
            QuicTransportConfig::builder()
                .keep_alive_interval(keep_alive)
                .build(),
        )
        .bind()
        .await
        .anyerr()
}

/// Accepts each connection, echoes each stream, and holds the connection.
fn serve(endpoint: Endpoint) {
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let connection = incoming.await.anyerr()?;
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let body = recv.read_to_end(16).await.anyerr()?;
                    send.write_all(&body).await.anyerr()?;
                    send.finish().anyerr()?;
                }
                n0_error::Ok(())
            });
        }
    });
}

async fn ping(connection: &Connection) -> Result<()> {
    let (mut send, mut recv) = connection.open_bi().await.anyerr()?;
    send.write_all(b"ping").await.anyerr()?;
    send.finish().anyerr()?;
    assert_eq!(recv.read_to_end(16).await.anyerr()?, b"ping");
    Ok(())
}

/// A server on a runtime of its own, so that the test can end it with no close.
struct Mortal {
    die: mpsc::Sender<()>,
    thread: thread::JoinHandle<()>,
    addr: EndpointAddr,
}

impl Mortal {
    /// With `dials`, the server dials that address first and holds the connection.
    async fn start(secret: SecretKey, dials: Option<EndpointAddr>) -> Result<Self> {
        let (ready_tx, ready_rx) = oneshot::channel();
        let (die, die_rx) = mpsc::channel::<()>();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime");
            let held = runtime.block_on(async {
                let endpoint = bind(secret).await.expect("the server binds");
                serve(endpoint.clone());
                let held = match dials {
                    Some(client) => {
                        let connection = endpoint.connect(client, ALPN).await.expect("dial back");
                        ping(&connection).await.expect("ping on the dial back");
                        Some(connection)
                    }
                    None => None,
                };
                ready_tx.send(endpoint.addr()).ok();
                (endpoint, held)
            });
            die_rx.recv().ok();
            runtime.shutdown_background();
            // A drop would close the connection.
            std::mem::forget(held);
        });
        let addr = ready_rx.await.std_context("the server starts")?;
        Ok(Self { die, thread, addr })
    }

    fn kill(self) {
        self.die.send(()).expect("the server thread waits");
        self.thread.join().expect("the server thread ends");
    }
}

async fn redial_after_death(dials_back: bool) -> Result<()> {
    let client = bind(SecretKey::generate()).await?;
    serve(client.clone());
    let secret = SecretKey::generate();
    let first = Mortal::start(secret.clone(), None).await?;
    let old = client.connect(first.addr.clone(), ALPN).await.anyerr()?;
    ping(&old).await?;
    first.kill();

    let dials = dials_back.then(|| client.addr());
    let again = Mortal::start(secret, dials).await?;
    let started = time::Instant::now();
    time::timeout(BOUND, async {
        let connection = client.connect(again.addr.clone(), ALPN).await.anyerr()?;
        ping(&connection).await
    })
    .await
    .std_context("the redial takes too long")??;
    assert!(
        started.elapsed() < FAST,
        "the redial waited for a resend of the Initial: {:?}",
        started.elapsed()
    );
    again.kill();
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn redial_with_only_the_dead_connection() -> Result<()> {
    redial_after_death(false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn redial_while_the_returned_remote_holds_a_connection_in() -> Result<()> {
    redial_after_death(true).await
}

/// A guard, not a red test: it passes with and without the copies of the first Initial. The
/// copies of the second dial go to other addresses of the same remote. The remote must make 1
/// connection of them, and no more. The test prints the datagrams that the remote gets.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_dial_to_a_healthy_remote_makes_one_connection() -> Result<()> {
    let server = bind(SecretKey::generate()).await?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let endpoint = server.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let connection = incoming.await.anyerr()?;
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let body = recv.read_to_end(16).await.anyerr()?;
                    send.write_all(&body).await.anyerr()?;
                    send.finish().anyerr()?;
                }
                n0_error::Ok(())
            });
        }
    });
    let addr = server.addr();
    let ips = addr.ip_addrs().count();
    if ips < 2 {
        eprintln!("GUARD skipped: the remote has {ips} IP address, the guard needs 2");
        return Ok(());
    }

    let client = bind(SecretKey::generate()).await?;
    let first = client.connect(addr.clone(), ALPN).await.anyerr()?;
    ping(&first).await?;
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let metrics = server.metrics().socket.clone();
    let datagrams = || metrics.recv_datagrams.get();
    let bytes = || metrics.recv_data_ipv4.get() + metrics.recv_data_ipv6.get();
    let (datagrams_before, bytes_before) = (datagrams(), bytes());
    let second = client.connect(addr, ALPN).await.anyerr()?;
    ping(&second).await?;
    time::sleep(Duration::from_millis(500)).await;
    eprintln!(
        "GUARD remote IPs {ips}, the second dial: {} datagrams, {} bytes at the remote",
        datagrams() - datagrams_before,
        bytes() - bytes_before
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    Ok(())
}

/// A connection to a remote that died with no close ends when its idle time ends: 30 s after the
/// first packet that the connection sends after its last receive. That packet is a keep-alive in
/// the worst case, so the close comes at most 1 keep-alive interval later. The reopen of its dead
/// path must not add to that time.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_to_a_dead_remote_closes_when_its_idle_time_ends() -> Result<()> {
    const IDLE: Duration = Duration::from_secs(30);
    const KEEP_ALIVE: Duration = Duration::from_secs(5);
    const MARGIN: Duration = Duration::from_secs(5);
    let client = bind_with_keep_alive(SecretKey::generate(), KEEP_ALIVE).await?;
    let server = Mortal::start(SecretKey::generate(), None).await?;
    let connection = client.connect(server.addr.clone(), ALPN).await.anyerr()?;
    ping(&connection).await?;
    server.kill();

    // The timeline that a miss of the bound needs, with the time after the death of each line:
    // the path events, each change of the paths or of the count of datagrams that the connection
    // received, and the count of datagrams that it sent in each second.
    let started = time::Instant::now();
    let timeline = Arc::new(Mutex::new(Vec::<String>::new()));
    let events = {
        let (connection, timeline) = (connection.clone(), timeline.clone());
        tokio::spawn(async move {
            let mut paths = connection.path_events();
            while let Some(event) = paths.next().await {
                let line = format!("{:?} path event {event:?}", started.elapsed());
                timeline.lock().expect("lock").push(line);
            }
        })
    };
    let sampler = {
        let (connection, timeline) = (connection.clone(), timeline.clone());
        tokio::spawn(async move {
            let (mut received, mut paths, mut second) = (0, String::new(), 0);
            loop {
                let stats = connection.stats();
                let now_paths = format!("{:?}", connection.paths());
                let elapsed = started.elapsed();
                if stats.udp_rx.datagrams != received || now_paths != paths {
                    received = stats.udp_rx.datagrams;
                    paths = now_paths;
                    let line = format!("{elapsed:?} received {received} datagrams, paths {paths}");
                    timeline.lock().expect("lock").push(line);
                }
                if elapsed.as_secs() >= second {
                    let line = format!("{elapsed:?} sent {} datagrams", stats.udp_tx.datagrams);
                    timeline.lock().expect("lock").push(line);
                    second = elapsed.as_secs() + 1;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    let closed = time::timeout(IDLE + Duration::from_secs(60), connection.closed()).await;
    let closed_after = started.elapsed();
    events.abort();
    sampler.abort();
    let timeline = timeline.lock().expect("lock").join("\n");
    closed.std_context("the connection to the dead remote stays open")?;
    assert!(
        closed_after < IDLE + KEEP_ALIVE + MARGIN,
        "the connection closed {closed_after:?} after the death of the remote:\n{timeline}"
    );
    Ok(())
}
