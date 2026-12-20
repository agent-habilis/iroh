//! A remote dies with no close and comes back with the same key on a new address. A dial to
//! that address must work, while the connection to the dead one still lives.
#![cfg(all(with_crypto_provider, not(wasm_browser)))]

use std::{sync::mpsc, thread};

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, presets},
};
use n0_error::{Result, StdResultExt};
use n0_future::time::{self, Duration};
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
