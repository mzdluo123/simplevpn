//! Opens outer connections: picks the endpoint, waits for the network, backs off after failures
//! and notices when the server no longer accepts this device.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::{TcpSocket, TcpStream},
    sync::{Notify, mpsc},
    time::{Instant, sleep_until, timeout, timeout_at},
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tunnel_proto::{
    Address, Conn, Endpoint, Hello, Mode, Network, Welcome, WindowConfig,
    conn::OpenError,
    handshake::{Credentials, SESSION_LIFETIME, SESSION_STREAMS, Session},
    http::unix_now,
};
use zeroize::Zeroizing;

use crate::{
    outer::OuterStream,
    power::SendGate,
    status::{ErrorCode, StatusHub, TunnelState},
};

/// Called before each outer socket connects, to keep it out of the tunnel.
pub type SocketHook = Arc<dyn Fn(&socket2::Socket, SocketAddr) -> io::Result<()> + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const REFUSALS_UNTIL_REVOKED: u32 = 3;
/// Middleboxes give up on a silent connection within seconds.
const PRECONNECT_LIFETIME: Duration = Duration::from_secs(8);
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNACKED_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Request {
    pub mode: Mode,
    pub keep: bool,
    pub target: Option<Address>,
    pub early_data: Vec<u8>,
    /// Whether the early data may reach the server twice.
    pub repeatable: bool,
}

impl Request {
    pub fn control(mode: Mode, early_data: Vec<u8>) -> Self {
        Self { mode, keep: false, target: None, early_data, repeatable: true }
    }
}

pub(crate) struct Opened {
    pub conn: Conn<OuterStream>,
    pub welcome: Welcome,
    /// Cancelled when the network changes or the tunnel stops.
    pub epoch: CancellationToken,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DialError {
    #[error("this device is no longer accepted")]
    Revoked,
    #[error("no connection in time")]
    Timeout,
    #[error("network changed")]
    NetworkChanged,
    #[error(transparent)]
    Open(#[from] OpenError),
}

/// Opens one TCP connection outside the tunnel.
pub(crate) async fn connect(endpoint: &Endpoint, hook: &SocketHook) -> Result<TcpStream, OpenError> {
    let addr = endpoint
        .socket_addr()
        .ok_or_else(|| OpenError::Unsent(io::Error::new(io::ErrorKind::InvalidInput, "endpoint address")))?;
    let prepare = || {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_nonblocking(true)?;
        socket.set_tcp_nodelay(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        socket.set_tcp_user_timeout(Some(UNACKED_TIMEOUT))?;
        hook(&socket, addr)?;
        Ok(TcpSocket::from_std_stream(socket.into()))
    };
    let socket = prepare().map_err(OpenError::Unsent)?;
    match timeout(CONNECT_TIMEOUT, socket.connect(addr)).await {
        Ok(result) => result.map_err(OpenError::Unsent),
        Err(_) => Err(OpenError::Unsent(io::ErrorKind::TimedOut.into())),
    }
}

pub(crate) async fn shake_hands(
    stream: TcpStream,
    endpoint: &Endpoint,
    credentials: Credentials<'_>,
    hello: &Hello,
    window: WindowConfig,
) -> Result<(Conn<OuterStream>, Welcome), OpenError> {
    match timeout(ANSWER_TIMEOUT, Conn::open(OuterStream::new(stream), endpoint, credentials, hello, window)).await {
        Ok(result) => result,
        Err(_) => Err(OpenError::Unanswered(io::ErrorKind::TimedOut.into())),
    }
}

/// Difference to the server's clock, learned from the `Date` header of a refusal.
pub(crate) fn clock_offset(server_date: u64) -> i64 {
    server_date as i64 - unix_now() as i64
}

pub(crate) fn timestamp(offset: i64) -> u64 {
    unix_now().saturating_add_signed(offset)
}

/// A TCP connection for a request that is expected soon. It may still be connecting.
struct Spare {
    connecting: AbortOnDropHandle<Result<TcpStream, OpenError>>,
    endpoint: Endpoint,
    started: Instant,
}

/// Keys that open further connections without another handshake.
struct SharedSession {
    session: Arc<Session>,
    server: String,
    /// Wall-clock time, because monotonic clocks stop while a phone sleeps.
    created: u64,
    next_stream: u32,
}

impl SharedSession {
    fn is_usable(&self, endpoint: &Endpoint) -> bool {
        self.server == endpoint.server_public_key
            && self.next_stream < SESSION_STREAMS
            && unix_now().abs_diff(self.created) < SESSION_LIFETIME.as_secs()
    }
}

struct State {
    network: Option<Network>,
    epoch: CancellationToken,
    candidates: Vec<Endpoint>,
    current: usize,
    /// Endpoint that last worked on each kind of network.
    remembered: HashMap<Network, Endpoint>,
    window: WindowConfig,
    config_version: u32,
    preconnect: usize,
    spares: VecDeque<Spare>,
    /// A task removes spares that nobody used.
    sweeping: bool,
    session: Option<SharedSession>,

    /// Bumped with every counted outcome, so parallel attempts that fail together count once.
    generation: u64,
    failing: bool,
    /// Endpoints tried since the last wait.
    tried: usize,
    waits: u32,
    retry_at: Instant,
    probing: bool,
    refusals: u32,
    revoked: bool,
    clock_offset: i64,
}

/// Permission for one attempt.
struct Ticket {
    network: Network,
    epoch: CancellationToken,
    endpoint: Endpoint,
    window: WindowConfig,
    timestamp: u64,
    generation: u64,
    spare: Option<Spare>,
    stream: Option<(Arc<Session>, u32)>,
    _probe: Option<ProbeGuard>,
}

/// Lets others try if the probing attempt is abandoned.
struct ProbeGuard(Weak<Dialer>);

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if let Some(dialer) = self.0.upgrade() {
            dialer.state.lock().unwrap().probing = false;
            dialer.changed.notify_waiters();
        }
    }
}

pub(crate) struct Dialer {
    key: Zeroizing<[u8; 32]>,
    hook: SocketHook,
    status: Arc<StatusHub>,
    gate: Arc<SendGate>,
    /// Receives the server's configuration version whenever it differs from ours.
    new_version: mpsc::UnboundedSender<u32>,
    state: Mutex<State>,
    changed: Notify,
    flows: Mutex<HashMap<u64, Arc<Flow>>>,
    next_flow: AtomicU64,
}

/// A long-lived connection, tracked so that dead ones are found when the device wakes up.
pub(crate) struct Flow {
    last_seen: AtomicU64,
    /// Silence in seconds after which a middlebox has dropped the connection.
    limit: u64,
    pub cancel: CancellationToken,
}

impl Flow {
    pub fn touch(&self) {
        self.last_seen.store(unix_now(), Ordering::Relaxed);
    }

    /// Wall-clock time, because monotonic clocks stop while a phone sleeps.
    pub fn idle(&self) -> u64 {
        unix_now().saturating_sub(self.last_seen.load(Ordering::Relaxed))
    }

    pub fn is_stale(&self) -> bool {
        self.idle() > self.limit
    }
}

pub(crate) struct FlowGuard {
    dialer: Arc<Dialer>,
    id: u64,
    pub flow: Arc<Flow>,
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.dialer.flows.lock().unwrap().remove(&self.id);
    }
}

pub(crate) struct DialSettings {
    pub candidates: Vec<Endpoint>,
    pub window: WindowConfig,
    pub config_version: u32,
    pub preconnect: usize,
}

impl Dialer {
    pub fn new(
        key: Zeroizing<[u8; 32]>,
        hook: SocketHook,
        status: Arc<StatusHub>,
        gate: Arc<SendGate>,
        new_version: mpsc::UnboundedSender<u32>,
        settings: DialSettings,
    ) -> Arc<Self> {
        let state = State {
            network: Some(Network::Other),
            epoch: CancellationToken::new(),
            candidates: settings.candidates,
            current: 0,
            remembered: HashMap::new(),
            window: settings.window,
            config_version: settings.config_version,
            preconnect: settings.preconnect,
            spares: VecDeque::new(),
            sweeping: false,
            session: None,
            generation: 0,
            failing: false,
            tried: 0,
            waits: 0,
            retry_at: Instant::now(),
            probing: false,
            refusals: 0,
            revoked: false,
            clock_offset: 0,
        };
        Arc::new(Self {
            key,
            hook,
            status,
            gate,
            new_version,
            state: Mutex::new(state),
            changed: Notify::new(),
            flows: Mutex::default(),
            next_flow: AtomicU64::new(0),
        })
    }

    /// Uses a new configuration for future connections. Existing ones continue.
    pub fn configure(&self, settings: DialSettings) {
        let mut state = self.state.lock().unwrap();
        state.candidates = settings.candidates;
        state.current = 0;
        state.remembered.clear();
        state.window = settings.window;
        state.config_version = settings.config_version;
        state.preconnect = settings.preconnect;
        state.spares.clear();
        state.generation += 1;
    }

    /// Closes everything that used the old network. `None` pauses all attempts until a network
    /// returns.
    pub fn set_network(&self, network: Option<Network>) {
        let old = {
            let mut state = self.state.lock().unwrap();
            state.network = network;
            state.spares.clear();
            state.generation += 1;
            state.failing = false;
            state.tried = 0;
            state.waits = 0;
            if let Some(network) = network {
                let known = state.remembered.get(&network).cloned();
                state.current = known.and_then(|known| state.candidates.iter().position(|c| *c == known)).unwrap_or(0);
            }
            if !state.revoked {
                match network {
                    Some(_) => self.status.set(TunnelState::Connecting, None),
                    None => self.status.set(TunnelState::WaitingNetwork, Some(ErrorCode::NoNetwork)),
                }
            }
            std::mem::take(&mut state.epoch)
        };
        old.cancel();
        self.changed.notify_waiters();
    }

    pub fn network(&self) -> Option<Network> {
        self.state.lock().unwrap().network
    }

    /// Drops connections that a middlebox must have closed while the device slept.
    pub fn drop_stale(&self) {
        for flow in self.flows.lock().unwrap().values() {
            if flow.is_stale() {
                flow.cancel.cancel();
            }
        }
    }

    pub fn track(self: &Arc<Self>, limit: u64, epoch: &CancellationToken) -> FlowGuard {
        let flow = Arc::new(Flow { last_seen: AtomicU64::new(unix_now()), limit, cancel: epoch.child_token() });
        let id = self.next_flow.fetch_add(1, Ordering::Relaxed);
        self.flows.lock().unwrap().insert(id, flow.clone());
        FlowGuard { dialer: self.clone(), id, flow }
    }

    pub fn stop(&self) {
        self.state.lock().unwrap().epoch.cancel();
        self.changed.notify_waiters();
    }

    /// Waits until an attempt is allowed. While attempts fail, one caller probes and the others
    /// wait for its result. Without a network nobody sets a timer.
    async fn admit(self: &Arc<Self>, mode: Mode, deadline: Instant) -> Result<Ticket, DialError> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait_until = {
                let mut state = self.state.lock().unwrap();
                if state.revoked {
                    return Err(DialError::Revoked);
                }
                if state.epoch.is_cancelled() {
                    return Err(DialError::NetworkChanged);
                }
                if Instant::now() >= deadline {
                    return Err(DialError::Timeout);
                }
                match state.network {
                    None => None,
                    Some(network) => {
                        let ready = !state.failing || (!state.probing && Instant::now() >= state.retry_at);
                        if ready {
                            let probe = state.failing.then(|| {
                                state.probing = true;
                                ProbeGuard(Arc::downgrade(self))
                            });
                            return Ok(Self::ticket(&mut state, mode, network, probe));
                        }
                        Some(if state.probing { deadline } else { state.retry_at.min(deadline) })
                    }
                }
            };
            match wait_until {
                None => changed.await,
                Some(at) => {
                    tokio::select! {
                        () = changed => {}
                        () = sleep_until(at) => {}
                    }
                }
            }
        }
    }

    fn ticket(state: &mut State, mode: Mode, network: Network, probe: Option<ProbeGuard>) -> Ticket {
        let endpoint = state.candidates[state.current].clone();
        // The oldest is the most likely to be connected already.
        let is_current = |spare: &Spare| spare.endpoint == endpoint && spare.started.elapsed() < PRECONNECT_LIFETIME;
        let mut spares = std::iter::from_fn(|| state.spares.pop_front());
        let spare = if mode == Mode::Tcp { spares.find(is_current) } else { None };
        let stream = state.session.as_mut().filter(|shared| shared.is_usable(&endpoint)).map(|shared| {
            shared.next_stream += 1;
            (shared.session.clone(), shared.next_stream - 1)
        });
        Ticket {
            network,
            epoch: state.epoch.clone(),
            endpoint,
            window: state.window.clone(),
            timestamp: timestamp(state.clock_offset),
            generation: state.generation,
            spare,
            stream,
            _probe: probe,
        }
    }

    /// Opens an outer connection, retrying for up to `patience`.
    pub async fn open(self: &Arc<Self>, request: &Request, patience: Duration) -> Result<Opened, DialError> {
        let deadline = Instant::now() + patience;
        loop {
            let mut ticket = self.admit(request.mode, deadline).await?;
            let epoch = ticket.epoch.clone();
            let result = tokio::select! {
                biased;
                () = epoch.cancelled() => return Err(DialError::NetworkChanged),
                result = timeout_at(deadline, self.attempt(&mut ticket, request)) => result,
            };
            match result {
                Err(_) => {
                    let stalled = OpenError::Unsent(io::ErrorKind::TimedOut.into());
                    self.on_failure(&ticket, &stalled);
                    return Err(DialError::Timeout);
                }
                Ok(Ok((conn, welcome))) => {
                    self.on_success(&ticket, welcome, conn.session());
                    return Ok(Opened { conn, welcome, epoch });
                }
                Ok(Err(err)) => {
                    if let Some((session, _)) = &ticket.stream {
                        self.forget_session(session);
                        if matches!(err, OpenError::Refused { status: 404, .. }) {
                            // The server restarted, for example. A handshake shows whether it
                            // still accepts this device.
                            log::info!("the server does not know the session, starting a new one");
                            continue;
                        }
                    }
                    self.on_failure(&ticket, &err);
                    let maybe_delivered = matches!(err, OpenError::Unanswered(_) | OpenError::Handshake(_));
                    if maybe_delivered && !request.repeatable && !request.early_data.is_empty() {
                        return Err(err.into());
                    }
                }
            }
        }
    }

    async fn attempt(&self, ticket: &mut Ticket, request: &Request) -> Result<(Conn<OuterStream>, Welcome), OpenError> {
        let spare = match ticket.spare.take() {
            Some(spare) => spare.connecting.await.ok().and_then(Result::ok).filter(is_quiet),
            None => None,
        };
        let stream = match spare {
            Some(stream) => stream,
            None => connect(&ticket.endpoint, &self.hook).await?,
        };
        let credentials = match &ticket.stream {
            Some((session, stream)) => Credentials::Stream(session, *stream),
            None => Credentials::Device(&self.key),
        };
        let hello = Hello {
            mode: request.mode,
            network: ticket.network,
            keep: request.keep,
            timestamp: ticket.timestamp,
            target: request.target.clone(),
            early_data: request.early_data.clone(),
        };
        self.gate.note_activity();
        shake_hands(stream, &ticket.endpoint, credentials, &hello, ticket.window.clone()).await
    }

    /// Tests a configuration that is not in use yet; failures have no other effect.
    pub async fn try_endpoint(&self, endpoint: &Endpoint, request: &Request) -> Result<Conn<OuterStream>, OpenError> {
        let mut ticket = {
            let state = self.state.lock().unwrap();
            Ticket {
                network: state.network.unwrap_or_default(),
                epoch: state.epoch.clone(),
                endpoint: endpoint.clone(),
                window: state.window.clone(),
                timestamp: timestamp(state.clock_offset),
                generation: 0,
                spare: None,
                stream: None,
                _probe: None,
            }
        };
        self.attempt(&mut ticket, request).await.map(|(conn, _)| conn)
    }

    fn on_success(&self, ticket: &Ticket, welcome: Welcome, session: &Arc<Session>) {
        let recovered = {
            let mut state = self.state.lock().unwrap();
            if ticket.epoch.is_cancelled() {
                return;
            }
            if welcome.config_version != state.config_version {
                let _ = self.new_version.send(welcome.config_version);
            }
            if ticket.stream.is_none() {
                state.session = Some(SharedSession {
                    session: session.clone(),
                    server: ticket.endpoint.server_public_key.clone(),
                    created: unix_now(),
                    next_stream: 1,
                });
            }
            state.remembered.insert(ticket.network, ticket.endpoint.clone());
            state.refusals = 0;
            state.tried = 0;
            state.waits = 0;
            let recovered = std::mem::take(&mut state.failing);
            if recovered {
                state.generation += 1;
            }
            self.status.set(TunnelState::Connected, None);
            recovered
        };
        if recovered {
            self.changed.notify_waiters();
        }
    }

    fn forget_session(&self, session: &Arc<Session>) {
        let mut state = self.state.lock().unwrap();
        if state.session.as_ref().is_some_and(|shared| Arc::ptr_eq(&shared.session, session)) {
            state.session = None;
        }
    }

    fn on_failure(&self, ticket: &Ticket, err: &OpenError) {
        let mut state = self.state.lock().unwrap();
        if ticket.epoch.is_cancelled() || ticket.generation != state.generation {
            return;
        }
        state.generation += 1;
        log::warn!("outer connection failed: {err}");
        if let OpenError::Refused { status: 404, date } = err {
            if let Some(offset) = date.map(clock_offset).filter(|offset| offset.abs_diff(state.clock_offset) >= 2) {
                // The refusal may only mean that our clock is wrong.
                log::info!("clock differs from the server by {offset} s");
                state.clock_offset = offset;
                return;
            }
            state.refusals += 1;
            if state.refusals >= REFUSALS_UNTIL_REVOKED {
                state.revoked = true;
                self.status.set(TunnelState::Failed, Some(ErrorCode::DeviceRevoked));
                self.changed.notify_waiters();
                return;
            }
        } else {
            state.refusals = 0;
        }
        state.failing = true;
        state.spares.clear();
        state.current = (state.current + 1) % state.candidates.len();
        state.tried += 1;
        if state.tried >= state.candidates.len() {
            state.tried = 0;
            state.retry_at = Instant::now() + backoff(state.waits);
            state.waits = state.waits.saturating_add(1);
        }
        self.status.set(TunnelState::Connecting, Some(ErrorCode::Unreachable));
    }

    /// Starts a TCP connection for the one an application probably opens next. It is ready about
    /// when the answer to the query is, which saves a round trip. The query has woken the radio
    /// anyway, but with the screen off nobody notices the difference.
    pub fn expect_connection(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap();
        if !self.gate.is_interactive()
            || state.failing
            || state.revoked
            || state.network.is_none()
            || state.epoch.is_cancelled()
            || state.spares.len() >= state.preconnect
        {
            return;
        }
        let endpoint = state.candidates[state.current].clone();
        let connecting = {
            let (endpoint, hook) = (endpoint.clone(), self.hook.clone());
            AbortOnDropHandle::new(tokio::spawn(async move { connect(&endpoint, &hook).await }))
        };
        state.spares.push_back(Spare { connecting, endpoint, started: Instant::now() });
        if !std::mem::replace(&mut state.sweeping, true) {
            tokio::spawn(Self::sweep(Arc::downgrade(self), Instant::now() + PRECONNECT_LIFETIME));
        }
    }

    /// Closes spares that nobody used in time.
    async fn sweep(dialer: Weak<Self>, mut at: Instant) {
        loop {
            sleep_until(at).await;
            let Some(dialer) = dialer.upgrade() else { return };
            let mut state = dialer.state.lock().unwrap();
            state.spares.retain(|spare| spare.started.elapsed() < PRECONNECT_LIFETIME);
            let Some(oldest) = state.spares.front() else {
                state.sweeping = false;
                return;
            };
            at = oldest.started + PRECONNECT_LIFETIME;
        }
    }
}

/// An unused connection must have nothing to read; anything else means it was closed.
fn is_quiet(stream: &TcpStream) -> bool {
    matches!(stream.try_read(&mut [0]), Err(err) if err.kind() == io::ErrorKind::WouldBlock)
}

/// 0.5, 1, 2, 4 … 60 seconds, each varied by a quarter so that devices do not retry in step.
fn backoff(waits: u32) -> Duration {
    let base = FIRST_BACKOFF.saturating_mul(1 << waits.min(7)).min(MAX_BACKOFF);
    let random = getrandom::u32().unwrap_or(u32::MAX / 2) as f64 / u32::MAX as f64;
    base.mul_f64(0.75 + random / 2.0)
}

#[cfg(test)]
mod tests {
    use tunnel_proto::handshake::{ClientHandshake, Message1, ServerHandshake, generate_keypair};

    use super::*;

    #[test]
    fn sessions_are_used_only_while_fresh_and_for_the_same_server() {
        let endpoint = |key: &str| Endpoint {
            address: "192.0.2.1".into(),
            port: 80,
            host: "example.com".into(),
            path: "/".into(),
            server_public_key: key.into(),
        };
        let (server, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        let hello = Hello {
            mode: Mode::Dns,
            network: Network::Wifi,
            keep: false,
            timestamp: 0,
            target: None,
            early_data: Vec::new(),
        };
        let (_, header) = ClientHandshake::start(Credentials::Device(&device.private), &server.public, &hello).unwrap();
        let Ok(Message1::New(message)) = Message1::decode(&header) else { panic!() };
        let (handshake, ..) = ServerHandshake::accept(&server.private, &message).unwrap();
        let welcome = Welcome { ping_seconds: 0, config_version: 0 };
        let session = handshake.respond(welcome).unwrap().0.session().clone();
        let shared = |age: i64, next_stream: u32| SharedSession {
            session: session.clone(),
            server: "a".into(),
            created: unix_now().saturating_add_signed(-age),
            next_stream,
        };
        assert!(shared(0, 1).is_usable(&endpoint("a")));
        assert!(shared(110, SESSION_STREAMS - 1).is_usable(&endpoint("a")));
        assert!(!shared(0, 1).is_usable(&endpoint("b")));
        assert!(!shared(0, SESSION_STREAMS).is_usable(&endpoint("a")));
        assert!(!shared(121, 1).is_usable(&endpoint("a")));
        assert!(!shared(-7200, 1).is_usable(&endpoint("a")), "the clock was set back");
    }

    #[test]
    fn backoff_grows_to_the_limit() {
        for (waits, base) in [(0, 0.5), (1, 1.0), (3, 4.0), (6, 32.0), (7, 60.0), (100, 60.0)] {
            let wait = backoff(waits).as_secs_f64();
            assert!(wait >= base * 0.75 && wait <= base * 1.25, "{waits}: {wait}");
        }
    }
}
