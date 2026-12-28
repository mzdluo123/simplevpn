//! Protocol tests over real loopback TCP with a man in the middle where needed.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tunnel_proto::{
    Conn, Endpoint, Hello, Mode, Network, Welcome, WindowBudget, WindowConfig,
    config::encode_key,
    handshake::{Credentials, Message1, ServerHandshake, generate_keypair},
    http,
    relay::{Command, Hooks, RelayError, relay},
};

struct NoHooks;
impl Hooks for NoHooks {}

fn window(max: usize) -> WindowConfig {
    WindowConfig { initial: max.min(256 * 1024), max, budget: WindowBudget::new(64 << 20) }
}

fn hello() -> Hello {
    Hello { mode: Mode::Probe, network: Network::Wifi, keep: false, timestamp: 0, target: None, early_data: Vec::new() }
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    (a.unwrap(), b.unwrap().0)
}

async fn handshake(client: TcpStream, mut server: TcpStream, max: usize) -> (Conn<TcpStream>, Conn<TcpStream>) {
    let (key, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
    let endpoint = Endpoint {
        address: "127.0.0.1".into(),
        port: 1,
        host: "example.com".into(),
        path: "/t".into(),
        server_public_key: encode_key(&key.public),
    };
    let hello = hello();
    let accept = async {
        let request = http::read_request(&mut server).await.unwrap();
        assert_eq!(request.path, "/t");
        let Ok(Message1::New(message)) = Message1::decode(&request.message1.unwrap()) else { panic!() };
        let (handshake, ..) = ServerHandshake::accept(&key.private, &message).unwrap();
        let welcome = Welcome { ping_seconds: 40, config_version: 1 };
        Conn::accept(server, handshake.respond(welcome).unwrap(), request.rest, window(max)).await.unwrap()
    };
    let open = Conn::open(client, &endpoint, Credentials::Device(&device.private), &hello, window(max));
    let (client, server) = tokio::join!(open, accept);
    (client.unwrap().0, server)
}

async fn pair(max: usize) -> (Conn<TcpStream>, Conn<TcpStream>) {
    let (a, b) = tcp_pair().await;
    handshake(a, b, max).await
}

type Outcome = tokio::task::JoinHandle<Result<(), RelayError>>;

/// Connects two in-memory applications through a tunnel.
fn spawn(
    client: Conn<TcpStream>,
    server: Conn<TcpStream>,
    buffer: usize,
) -> (DuplexStream, DuplexStream, Outcome, Outcome) {
    let run = |mut conn: Conn<TcpStream>| {
        let (app, mut local) = duplex(buffer);
        (app, tokio::spawn(async move { relay(&mut conn, &mut local, &mut NoHooks).await }))
    };
    let (a, ta) = run(client);
    let (b, tb) = run(server);
    (a, b, ta, tb)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u32).wrapping_mul(2654435761).to_be_bytes()[0] ^ seed).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn bidirectional_bulk_transfer() {
    const LEN: usize = 32 << 20;
    let (client, server) = pair(4 << 20).await;
    let (a, b, ta, tb) = spawn(client, server, 64 * 1024);
    let run = |app: DuplexStream, send: u8, expect: u8| async move {
        let (mut rx, mut tx) = tokio::io::split(app);
        let write = async move {
            tx.write_all(&pattern(LEN, send)).await.unwrap();
            tx.shutdown().await.unwrap();
        };
        let read = async move {
            let mut data = Vec::new();
            rx.read_to_end(&mut data).await.unwrap();
            assert!(data == pattern(LEN, expect));
        };
        tokio::join!(write, read);
    };
    timeout(Duration::from_secs(60), async { tokio::join!(run(a, 1, 2), run(b, 2, 1)) }).await.unwrap();
    ta.await.unwrap().unwrap();
    tb.await.unwrap().unwrap();
}

#[tokio::test]
async fn half_close_keeps_the_other_direction_open() {
    let (client, server) = pair(1 << 20).await;
    let (mut a, mut b, ta, tb) = spawn(client, server, 4096);
    a.write_all(b"request").await.unwrap();
    a.shutdown().await.unwrap();
    let mut request = Vec::new();
    b.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"request");
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.write_all(&pattern(200_000, 5)).await.unwrap_or_else(|_| unreachable!());
    b.shutdown().await.unwrap();
    let mut answer = Vec::new();
    a.read_to_end(&mut answer).await.unwrap();
    assert!(answer == pattern(200_000, 5));
    ta.await.unwrap().unwrap();
    tb.await.unwrap().unwrap();
}

/// The outer connection is still read while the application is not, so control frames pass and
/// the sender stops at the window.
#[tokio::test]
async fn paused_reader_is_bounded_by_the_window_and_still_answers_pings() {
    let (client, mut server) = pair(256 * 1024).await;
    let (mut app, mut local) = duplex(1024);
    let mut client = client;
    let task = tokio::spawn(async move { relay(&mut client, &mut local, &mut NoHooks).await });
    let data = pattern(2 << 20, 9);
    let mut sent = 0;
    // Send until no credit returns any more.
    loop {
        let len = server.send_capacity().min(16_000).min(data.len() - sent);
        if len > 0 {
            assert!(server.try_queue(&data[sent..sent + len]).unwrap());
            sent += len;
            continue;
        }
        let mut none = Vec::new();
        if timeout(Duration::from_millis(200), server.recv(&mut none)).await.is_err() && server.send_capacity() == 0 {
            break;
        }
    }
    assert!((256 * 1024..=257 * 1024).contains(&sent), "sent {sent}");
    // A ping still gets through and is answered.
    let mut got_pong = false;
    server.queue_ping().unwrap();
    for _ in 0..50 {
        let n = timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| {
                let _ = server.poll_flush(cx);
                server.poll_read(cx, |_| Ok(()))
            }),
        )
        .await
        .expect("no answer to ping")
        .unwrap();
        if n > 0 {
            got_pong = true;
            break;
        }
    }
    assert!(got_pong);
    // Reading resumes the transfer without loss.
    let mut received = vec![0; data.len()];
    let writer = async {
        server.send_all(&data[sent..]).await.unwrap();
        server.queue_fin().unwrap();
        let mut none = Vec::new();
        let _ = timeout(Duration::from_secs(5), server.recv(&mut none)).await;
    };
    let reader = async {
        app.read_exact(&mut received).await.unwrap();
        app.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(20), async { tokio::join!(writer, reader) }).await.unwrap();
    assert!(received == data);
    task.abort();
}

/// Forwards server-to-client bytes, applying `edit(offset, chunk)`; returns `false` to cut.
async fn man_in_the_middle(
    edit: impl Fn(usize, &mut Vec<u8>) -> bool + Send + 'static,
) -> (Conn<TcpStream>, Conn<TcpStream>) {
    let (client, mitm_client) = tcp_pair().await;
    let (mitm_server, server) = tcp_pair().await;
    tokio::spawn(async move {
        let (mut cr, mut cw) = mitm_client.into_split();
        let (mut sr, mut sw) = mitm_server.into_split();
        let up = tokio::spawn(async move { tokio::io::copy(&mut cr, &mut sw).await });
        let mut offset = 0;
        let mut buf = vec![0; 65536];
        while let Ok(n @ 1..) = sr.read(&mut buf).await {
            let mut chunk = buf[..n].to_vec();
            let go_on = edit(offset, &mut chunk);
            offset += n;
            if cw.write_all(&chunk).await.is_err() || !go_on {
                break;
            }
        }
        up.abort();
    });
    handshake(client, server, 1 << 20).await
}

async fn receive_through(edit: impl Fn(usize, &mut Vec<u8>) -> bool + Send + 'static) -> RelayError {
    let (mut client, mut server) = man_in_the_middle(edit).await;
    let sender = tokio::spawn(async move {
        let _ = server.send_all(&pattern(500_000, 1)).await;
        let _ = server.queue_fin();
        let _ = server.recv(&mut Vec::new()).await;
    });
    let (mut app, mut local) = duplex(1 << 20);
    app.shutdown().await.unwrap();
    let result = timeout(Duration::from_secs(10), relay(&mut client, &mut local, &mut NoHooks)).await.unwrap();
    sender.abort();
    result.unwrap_err()
}

#[tokio::test]
async fn tampered_data_is_an_error() {
    let err = receive_through(|offset, chunk| {
        if offset + chunk.len() > 100_000 && offset <= 100_000 {
            chunk[100_000 - offset] ^= 1;
        }
        true
    })
    .await;
    assert!(matches!(err, RelayError::Outer(err) if err.kind() == io::ErrorKind::InvalidData));
}

#[tokio::test]
async fn truncation_is_an_error() {
    use io::ErrorKind::{ConnectionAborted, ConnectionReset, UnexpectedEof};
    let RelayError::Outer(err) = receive_through(|offset, _| offset < 100_000).await else { panic!() };
    // Windows reports an abort if it was sending when the connection broke.
    assert!(matches!(err.kind(), UnexpectedEof | ConnectionReset | ConnectionAborted), "{err:?}");
}

struct Pinger {
    timer: tokio::time::Interval,
    pings: Arc<AtomicUsize>,
}

impl Hooks for Pinger {
    fn poll_command(&mut self, cx: &mut Context<'_>) -> Poll<Command> {
        self.timer.poll_tick(cx).map(|_| {
            self.pings.fetch_add(1, Ordering::Relaxed);
            Command::Ping
        })
    }
}

#[tokio::test]
async fn idle_connection_survives_many_keepalives() {
    let (mut client, mut server) = pair(1 << 20).await;
    let (mut a, mut la) = duplex(4096);
    let (mut b, mut lb) = duplex(4096);
    let pings = Arc::new(AtomicUsize::new(0));
    let mut hooks = Pinger { timer: tokio::time::interval(Duration::from_millis(5)), pings: pings.clone() };
    let ta = tokio::spawn(async move { relay(&mut client, &mut la, &mut NoHooks).await });
    let tb = tokio::spawn(async move { relay(&mut server, &mut lb, &mut hooks).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(pings.load(Ordering::Relaxed) >= 50);
    a.write_all(b"ping").await.unwrap();
    let mut buf = [0; 4];
    b.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    drop((a, b));
    ta.await.unwrap().unwrap();
    tb.await.unwrap().unwrap();
}

#[tokio::test]
async fn exchange_larger_than_the_window() {
    let (mut client, mut server) = pair(64 * 1024).await;
    let body = pattern(1 << 20, 3);
    let echo = async {
        let body = server.recv_to_end(2 << 20).await.unwrap();
        server.send_all(&body).await.unwrap();
        server.queue_fin().unwrap();
        server.close().await.unwrap();
    };
    let ask = async {
        let answer = client.exchange(&body, 2 << 20).await.unwrap();
        client.close().await.unwrap();
        answer
    };
    let (answer, ()) = timeout(Duration::from_secs(20), async { tokio::join!(ask, echo) }).await.unwrap();
    assert!(answer == body);
}
