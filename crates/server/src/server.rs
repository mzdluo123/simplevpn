//! Accepts connections, authenticates them and starts their session.

use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UnixListener, UnixStream},
    sync::Semaphore,
    time::timeout,
};
use tunnel_proto::{
    Conn, Mode, Welcome, WindowBudget, WindowConfig,
    handshake::{Message1, ServerHandshake},
    http,
};

use crate::{
    Result,
    access::AccessPolicy,
    auth::Authenticator,
    brutal,
    config::{BrutalMbps, KeyPair, ServerConfig},
    device::Device,
    registry::{Registry, ReplayGuard},
    resumption::SessionStore,
    sessions,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections of unknown clients that are signing in.
const MAX_ENROLLING: usize = 64;
const WINDOW: usize = 1 << 20;
const TOTAL_WINDOWS: usize = 4 << 30;
/// Gives up on devices that vanished while data was in flight.
const UNACKED_TIMEOUT: Duration = Duration::from_secs(120);
const REPORT_INTERVAL: Duration = Duration::from_secs(300);
const EXPIRY_INTERVAL: Duration = Duration::from_secs(60);
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
const RELOAD: &[u8] = b"reload\n";

pub struct Server {
    pub(crate) registry: Registry,
    pub(crate) auth: Authenticator,
    config: ServerConfig,
    keys: Vec<KeyPair>,
    access: AccessPolicy,
    replays: ReplayGuard,
    resumable: SessionStore,
    enrolling: Arc<Semaphore>,
    window: WindowConfig,
    /// Empty if the kernel module cannot be used.
    brutal: BrutalMbps,
    active: AtomicUsize,
    accepted: AtomicU64,
    refused: AtomicU64,
    /// Failures by kind since the last report.
    failures: Mutex<BTreeMap<String, u64>>,
}

struct ActiveGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

enum Peer {
    Device(Arc<Device>),
    Enrolling([u8; 32]),
}

fn bind_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
    if addr.ip() == Ipv6Addr::UNSPECIFIED {
        socket2::SockRef::from(&socket).set_only_v6(false)?;
    }
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(4096)
}

impl Server {
    pub fn new(config: ServerConfig) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            auth: Authenticator::default(),
            keys: config.keys()?,
            access: AccessPolicy::new(config.ipv6, config.allowed_ranges()?)?,
            registry: Registry::open(&config.database, config.ipv6)?,
            replays: ReplayGuard::new(),
            resumable: SessionStore::default(),
            enrolling: Arc::new(Semaphore::new(MAX_ENROLLING)),
            window: WindowConfig { initial: WINDOW, max: WINDOW, budget: WindowBudget::new(TOTAL_WINDOWS) },
            brutal: usable_brutal(config.brutal_mbps),
            active: AtomicUsize::new(0),
            accepted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            failures: Mutex::default(),
            config,
        }))
    }

    pub fn listen(&self) -> io::Result<TcpListener> {
        let addr = self.config.listen;
        bind_listener(addr).or_else(|err| {
            // Never widen an explicit bind or mask a port conflict.
            if addr.ip() == Ipv6Addr::UNSPECIFIED
                && matches!(err.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL))
            {
                log::warn!("IPv6 unavailable ({err}), listening on IPv4 only");
                bind_listener((Ipv4Addr::UNSPECIFIED, addr.port()).into())
            } else {
                Err(err)
            }
        })
    }

    /// Runs until `shutdown` of the registry is cancelled.
    pub async fn run(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let control = bind_control(&self.config.control_socket())?;
        tokio::spawn(self.clone().serve_control(control));
        tokio::spawn(self.clone().report());
        tokio::spawn(self.clone().expire_sessions());
        tokio::spawn(self.clone().check_proxy());
        if self.registry.config().is_none() {
            log::warn!("no configuration published yet; devices cannot sign in");
        }
        let shutdown = self.registry.shutdown().clone();
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted,
                () = shutdown.cancelled() => return Ok(()),
            };
            match accepted {
                Ok((stream, _)) => {
                    let server = self.clone();
                    tokio::spawn(async move { server.handle(stream).await });
                }
                Err(err) => {
                    // Typically out of descriptors; existing connections have to end first.
                    log::error!("accept: {err}");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            }
        }
    }

    async fn handle(self: Arc<Self>, mut stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let _ = socket2::SockRef::from(&stream).set_tcp_user_timeout(Some(UNACKED_TIMEOUT));
        let request = match timeout(REQUEST_TIMEOUT, http::read_request(&mut stream)).await {
            Ok(Ok(request)) => request,
            _ => return,
        };
        let accepted = (request.path == self.config.path)
            .then_some(request.message1)
            .flatten()
            .and_then(|message1| self.authenticate(&message1));
        let Some((peer, handshake)) = accepted else {
            // One answer for every reason, so that nothing can be learned from it.
            self.refused.fetch_add(1, Ordering::Relaxed);
            let _ = timeout(REQUEST_TIMEOUT, async {
                stream.write_all(http::not_found().as_bytes()).await?;
                stream.shutdown().await
            })
            .await;
            return;
        };
        self.accepted.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
        let _active = ActiveGuard(&self.active);
        match peer {
            Peer::Device(device) => {
                let Some(_permit) = device.admit() else {
                    return log::warn!("device {} has too many connections", device.id);
                };
                if device.seen()
                    && let Err(err) = self.registry.db().touch_device(&device.id)
                {
                    log::error!("database: {err}");
                }
                tokio::select! {
                    () = device.revoked.cancelled() => {}
                    () = self.serve_device(stream, handshake, request.rest, &device) => {}
                }
            }
            Peer::Enrolling(key) => {
                let Ok(_permit) = self.enrolling.clone().try_acquire_owned() else { return };
                let welcome = Welcome { ping_seconds: 0, config_version: self.registry.config_version() };
                let Ok(answer) = handshake.respond(welcome) else { return };
                let conn = Conn::accept(stream, answer, request.rest, self.window.clone()).await;
                if let Ok(mut conn) = conn
                    && let Err(err) = sessions::enroll(&self, &mut conn, key).await
                {
                    log::debug!("sign-in connection: {:?}", err.kind());
                }
            }
        }
    }

    fn authenticate(&self, message1: &str) -> Option<(Peer, ServerHandshake)> {
        match Message1::decode(message1).ok()? {
            Message1::New(message) => {
                let accept = |key: &KeyPair| ServerHandshake::accept(&key.private, &message).ok();
                let (handshake, id, device_key) = self.keys.iter().find_map(accept)?;
                let peer = match self.registry.device(&device_key) {
                    Some(device) => Peer::Device(device),
                    None if handshake.hello.mode == Mode::Enroll => Peer::Enrolling(device_key),
                    None => return None,
                };
                self.replays.accept(id, handshake.hello.timestamp).then_some((peer, handshake))
            }
            Message1::Resumed { session: id, stream, sealed } => {
                let (session, device) = self.resumable.get(&id)?;
                let handshake = ServerHandshake::resume(session, stream, &sealed).ok()?;
                self.resumable.claim(&id, stream).then_some((Peer::Device(device), handshake))
            }
        }
    }

    async fn serve_device(
        self: &Arc<Self>,
        stream: TcpStream,
        mut handshake: ServerHandshake,
        rest: Vec<u8>,
        device: &Arc<Device>,
    ) {
        let hello = &mut handshake.hello;
        let (mode, keep, target) = (hello.mode, hello.keep, hello.target.take());
        let early = std::mem::take(&mut hello.early_data);
        let ping_seconds = device.ping_seconds(hello.network, self.config.ping_seconds);
        if let Some(mbps) = self.brutal.get(hello.network)
            && let Err(err) = brutal::enable(&stream, mbps, device.group())
            // The administrator pinned the algorithm or the rate with a route or `brutalctl`.
            && err.kind() != io::ErrorKind::PermissionDenied
        {
            self.count_failure(format!("Brutal {:?}", err.kind()));
        }
        let welcome = Welcome { ping_seconds, config_version: self.registry.config_version() };
        let is_new_session = handshake.is_new_session();
        let Ok(answer) = handshake.respond(welcome) else { return };
        if is_new_session {
            self.resumable.insert(answer.0.session().clone(), device.clone());
        }
        let Ok(mut conn) = Conn::accept(stream, answer, rest, self.window.clone()).await else { return };
        let conn = &mut conn;
        let proxy = self.config.socks5.as_ref();
        let result = match mode {
            Mode::Tcp => {
                let Some(target) = target else { return };
                let member = device.keepalive.join(keep, Duration::from_secs(ping_seconds.into()));
                sessions::tcp(conn, &target, &early, &member, &self.access, proxy).await
            }
            Mode::Udp => {
                sessions::udp(conn, &early, &self.access, self.config.ipv6, proxy.filter(|proxy| proxy.udp)).await
            }
            Mode::Dns => {
                let proxy = proxy.filter(|proxy| proxy.dns);
                sessions::dns(conn, &early, self.config.resolver, self.config.ipv6, proxy).await
            }
            Mode::Probe => sessions::probe(conn, early).await,
            Mode::Config => sessions::config(self, conn, early, device).await,
            // A device that is signed in already has no reason to use this mode.
            Mode::Enroll => Ok(()),
        };
        if let Err(err) = result {
            self.count_failure(format!("{mode:?} {:?}", err.kind()));
        }
    }

    fn count_failure(&self, kind: String) {
        *self.failures.lock().unwrap().entry(kind).or_default() += 1;
    }

    async fn report(self: Arc<Self>) {
        let mut last = (0, 0);
        loop {
            tokio::time::sleep(REPORT_INTERVAL).await;
            let now = (self.accepted.load(Ordering::Relaxed), self.refused.load(Ordering::Relaxed));
            if now != last {
                let active = self.active.load(Ordering::Relaxed);
                let failures = std::mem::take(&mut *self.failures.lock().unwrap());
                log::info!(
                    "{active} connections, {} new, {} refused, failures: {failures:?}",
                    now.0 - last.0,
                    now.1 - last.1
                );
                last = now;
            }
        }
    }

    /// Tells the administrator what to expect. The proxy may also start later than the server.
    async fn check_proxy(self: Arc<Self>) {
        let Some(proxy) = &self.config.socks5 else { return };
        if proxy.dns && self.config.resolver.ip().is_loopback() {
            log::warn!("socks5: dns is on, so the resolver's loopback address is that of the proxy's host");
        }
        match timeout(REQUEST_TIMEOUT, proxy.associate()).await {
            Err(_) => log::error!("socks5: the proxy does not answer"),
            Ok(Err(err)) => log::error!("socks5: {err}"),
            Ok(Ok(_)) if !proxy.udp => log::info!("socks5: ready, UDP is sent directly as configured"),
            Ok(Ok(Some(_))) => log::info!("socks5: ready, including UDP"),
            Ok(Ok(None)) => log::warn!("socks5: ready, but the proxy refuses UDP, which is sent directly"),
        }
    }

    async fn expire_sessions(self: Arc<Self>) {
        loop {
            tokio::time::sleep(EXPIRY_INTERVAL).await;
            self.resumable.remove_expired();
        }
    }

    /// Lets the command line tool apply its changes at once.
    async fn serve_control(self: Arc<Self>, listener: UnixListener) {
        loop {
            let mut stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(err) => {
                    // Ending here would leave revoked devices connected until a restart.
                    log::error!("control socket: {err}");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                }
            };
            let mut command = Vec::new();
            let mut request = (&mut stream).take(64);
            let read = request.read_to_end(&mut command);
            if !matches!(timeout(Duration::from_secs(1), read).await, Ok(Ok(_))) || command != RELOAD {
                continue;
            }
            let answer = match self.registry.reload() {
                Ok(()) => "ok\n".to_owned(),
                Err(err) => {
                    log::error!("reload: {err}");
                    format!("{err}\n")
                }
            };
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    }
}

/// A kernel update can leave the server without the module. Devices must still get through then,
/// so this is not fatal.
fn usable_brutal(configured: BrutalMbps) -> BrutalMbps {
    if configured.wifi.or(configured.cellular).is_none() {
        return configured;
    }
    match brutal::check() {
        Ok(version) => {
            log::info!("tcp-brutal {version}");
            configured
        }
        Err(err) => {
            log::error!("brutal_mbps has no effect: {err}");
            BrutalMbps::default()
        }
    }
}

fn bind_control(path: &Path) -> Result<UnixListener> {
    // A socket left over from a crash blocks binding.
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).map_err(|err| format!("{}: {err}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Tells a running server to reload. `Ok(false)` means none is running.
pub async fn notify(control_socket: &Path) -> Result<bool> {
    let mut stream = match UnixStream::connect(control_socket).await {
        Ok(stream) => stream,
        Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
            return Ok(false);
        }
        Err(err) => return Err(format!("{}: {err}", control_socket.display()).into()),
    };
    stream.write_all(RELOAD).await?;
    stream.shutdown().await?;
    let mut answer = String::new();
    timeout(Duration::from_secs(10), stream.read_to_string(&mut answer)).await??;
    if answer == "ok\n" { Ok(true) } else { Err(format!("server: {}", answer.trim()).into()) }
}
