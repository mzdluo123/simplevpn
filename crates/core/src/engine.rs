//! Owns a running tunnel and connects the parts.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};

use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tunnel_proto::{
    ClientConfig, Mode, Network, WindowBudget, WindowConfig,
    config::parse_version,
    messages::{ConfigRequest, ConfigResponse, MAX_BODY},
};

use crate::{
    Profile,
    dial::{DialError, DialSettings, Dialer, Request},
    dns::{self, Query, Reply},
    outer::OuterStream,
    outside::Outside,
    power::{KeepList, SendGate},
    probe::{self, ProbeResult},
    stack::{self, DNS_ADDR, PacketSink, Policy, StackInput},
    status::{ErrorCode, Status, StatusHub, TunnelState},
    tcp,
    udp::UdpFlows,
};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
const CHECK_PATIENCE: Duration = Duration::from_secs(120);
/// A configuration that failed is not fetched again before this.
const REJECTED_FOR: Duration = Duration::from_secs(600);
const DNS_QUEUE: usize = 256;

/// What the core needs from the system layer. Calls must not block.
pub trait Platform: Send + Sync {
    fn on_status(&self, status: Status);
    /// The configuration changed; store the profile encrypted.
    fn save_profile(&self, profile: &Profile);
}

pub struct EngineConfig {
    pub profile: Profile,
    pub app_version: String,
    pub mtu: u16,
    /// For iOS, whose extensions have a small memory limit.
    pub low_memory: bool,
}

pub(crate) struct Shared {
    pub dialer: Arc<Dialer>,
    pub gate: Arc<SendGate>,
    pub keep: KeepList,
    pub status: Arc<StatusHub>,
    policy: Arc<Policy>,
    budget: Arc<WindowBudget>,
    low_memory: bool,
    app_version: String,
    profile: Mutex<Profile>,
    config: Mutex<Arc<ClientConfig>>,
    platform: Arc<dyn Platform>,
}

impl Shared {
    pub fn config(&self) -> Arc<ClientConfig> {
        self.config.lock().unwrap().clone()
    }

    fn apply(&self, config: &ClientConfig) {
        self.policy.ipv6.store(config.ipv6, Ordering::Relaxed);
        self.policy.block_quic.store(config.block_quic, Ordering::Relaxed);
    }

    /// Runs one CONFIG request on an open connection.
    async fn exchange(conn: &mut tunnel_proto::Conn<OuterStream>) -> Option<ConfigResponse> {
        let answer = timeout(EXCHANGE_TIMEOUT, conn.exchange(&[], MAX_BODY)).await.ok()?.ok()?;
        let _ = timeout(Duration::from_secs(1), conn.close()).await;
        serde_json::from_slice(&answer).ok()
    }

    async fn config_request(&self, request: &ConfigRequest, patience: Duration) -> Result<ConfigResponse, DialError> {
        let mut opened = self.dialer.open(&config_message(request), patience).await?;
        tokio::select! {
            answer = Self::exchange(&mut opened.conn) => answer.ok_or(DialError::Timeout),
            () = opened.epoch.cancelled() => Err(DialError::NetworkChanged),
        }
    }

    /// Fetches the new configuration and adopts it only after one of its endpoints worked.
    /// Returns whether it is in use now.
    async fn update_config(&self) -> bool {
        let version = self.config().version;
        let request = ConfigRequest::Get { version };
        let new = match self.config_request(&request, Duration::from_secs(30)).await {
            Ok(ConfigResponse::Config { config }) => *config,
            Ok(ConfigResponse::Unchanged) => return true,
            _ => return false,
        };
        if new.version == version {
            return true;
        }
        if let Err(err) = new.validate() {
            log::warn!("configuration {} is invalid: {err}", new.version);
            return false;
        }
        let test = config_message(&ConfigRequest::Get { version: new.version });
        let mut works = false;
        for endpoint in &new.endpoints {
            if let Ok(mut conn) = self.dialer.try_endpoint(endpoint, &test).await
                && Self::exchange(&mut conn).await.is_some()
            {
                works = true;
                break;
            }
        }
        if !works {
            log::warn!("configuration {} does not work, keeping {version}", new.version);
            return false;
        }
        log::info!("configuration {version} replaced by {}", new.version);
        let new = Arc::new(new);
        let (profile, settings) = {
            let mut profile = self.profile.lock().unwrap();
            profile.previous = std::mem::take(&mut profile.config.endpoints);
            profile.config = (*new).clone();
            let settings = dial_settings(&profile, &self.budget, self.low_memory);
            (profile.clone(), settings)
        };
        self.apply(&new);
        *self.config.lock().unwrap() = new;
        self.dialer.configure(settings);
        self.platform.save_profile(&profile);
        self.report_app_version();
        true
    }

    fn report_app_version(&self) {
        let minimum = parse_version(&self.config().min_app_version);
        self.status.set_outdated(parse_version(&self.app_version) < minimum);
    }

    /// Connects once so that the state shown to the user is real.
    async fn check(&self) {
        let version = self.config().version;
        let _ = self.config_request(&ConfigRequest::Get { version }, CHECK_PATIENCE).await;
    }
}

fn config_message(request: &ConfigRequest) -> Request {
    Request::control(Mode::Config, serde_json::to_vec(request).expect("request serializes"))
}

fn dial_settings(profile: &Profile, budget: &Arc<WindowBudget>, low_memory: bool) -> DialSettings {
    let window = profile.config.window_kb;
    let (initial, max) =
        if low_memory { (window.initial.min(256), window.max.min(1024)) } else { (window.initial, window.max) };
    DialSettings {
        candidates: profile.candidates(),
        window: WindowConfig { initial: initial as usize * 1024, max: max as usize * 1024, budget: budget.clone() },
        config_version: profile.config.version,
        preconnect: usize::from(profile.config.preconnect.min(8)),
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    input: StackInput,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Engine {
    /// Starts the tunnel. Must be called inside a Tokio runtime.
    pub fn start(
        config: EngineConfig,
        platform: Arc<dyn Platform>,
        outside: Outside,
        sink: PacketSink,
    ) -> Result<Arc<Self>, ErrorCode> {
        let EngineConfig { profile, app_version, mtu, low_memory } = config;
        let key = profile.key().ok_or(ErrorCode::NotSignedIn)?;
        profile.config.validate().map_err(|_| ErrorCode::NotSignedIn)?;

        let listener = platform.clone();
        let status =
            Arc::new(StatusHub::new(profile.username.clone(), Box::new(move |status| listener.on_status(status))));
        let gate = SendGate::new();
        let budget = WindowBudget::new(if low_memory { 16 << 20 } else { 64 << 20 });
        let (version_tx, version_rx) = mpsc::unbounded_channel();
        let settings = dial_settings(&profile, &budget, low_memory);
        let dialer = Dialer::new(key, outside, status.clone(), gate.clone(), version_tx, settings);
        let shared = Arc::new(Shared {
            dialer,
            gate,
            keep: KeepList::default(),
            status,
            policy: Arc::default(),
            budget,
            low_memory,
            app_version,
            config: Mutex::new(Arc::new(profile.config.clone())),
            profile: Mutex::new(profile),
            platform,
        });
        shared.apply(&shared.config());
        shared.report_app_version();

        let buffer = if low_memory { 64 * 1024 } else { 256 * 1024 };
        let stack = stack::start(mtu, buffer, shared.policy.clone(), sink);
        let (dns_tx, dns_rx) = mpsc::channel(DNS_QUEUE);
        let tasks = vec![
            tokio::spawn(dns::run(shared.clone(), stack.udp_output.clone(), dns_rx)),
            tokio::spawn(accept_tcp(shared.clone(), stack.tcp, dns_tx.clone())),
            tokio::spawn(accept_udp(shared.clone(), stack.udp, stack.udp_output, dns_tx)),
            tokio::spawn(follow_config(shared.clone(), version_rx)),
        ];
        log::info!("tunnel started, configuration {}", shared.config().version);
        shared.platform.on_status(shared.status.snapshot());
        let engine = Arc::new(Self { shared, input: stack.input, tasks: Mutex::new(tasks) });
        engine.check();
        Ok(engine)
    }

    fn check(&self) {
        let shared = self.shared.clone();
        let task = tokio::spawn(async move { shared.check().await });
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
    }

    /// Takes one IP packet from the virtual interface without blocking.
    pub fn input(&self, packet: &[u8]) {
        self.input.push(packet);
    }

    /// Like `input`, but waits instead of dropping when the stack is busy.
    pub async fn input_wait(&self, packet: &[u8]) {
        self.input.push_wait(packet).await;
    }

    /// Reports the current network; `None` while there is none. Existing connections are closed
    /// because their source address is gone. Must be called inside the runtime.
    pub fn set_network(&self, network: Option<Network>) {
        log::info!("network: {network:?}");
        self.shared.dialer.set_network(network);
        if network.is_some() {
            self.check();
        }
    }

    /// Screen on or off, or on battery power a sleeping display.
    pub fn set_interactive(&self, on: bool) {
        self.shared.gate.set_interactive(on);
        if on {
            self.shared.dialer.drop_stale();
        }
    }

    pub fn status(&self) -> Status {
        self.shared.status.snapshot()
    }

    pub fn profile(&self) -> Profile {
        self.shared.profile.lock().unwrap().clone()
    }

    /// Measures the idle timeout of the current network and reports it to the server.
    pub async fn probe(&self, max_seconds: u16) -> Result<Vec<ProbeResult>, ErrorCode> {
        let network = self.shared.dialer.network().ok_or(ErrorCode::NoNetwork)?;
        let results = probe::run(self.shared.clone(), max_seconds).await.map_err(|_| ErrorCode::Unreachable)?;
        if let Some(alive_seconds) = probe::alive_seconds(&results) {
            let report = ConfigRequest::ReportProbe { network, alive_seconds };
            let sent = self.shared.config_request(&report, Duration::from_secs(30)).await;
            sent.map_err(|_| ErrorCode::Unreachable)?;
        }
        Ok(results)
    }

    /// Asks the server to remove this device. The caller deletes the stored profile either way.
    pub async fn logout(&self) -> Result<(), ErrorCode> {
        match self.shared.config_request(&ConfigRequest::Logout, Duration::from_secs(10)).await {
            Ok(ConfigResponse::Done) | Err(DialError::Revoked) => Ok(()),
            _ => Err(ErrorCode::Unreachable),
        }
    }

    /// Closes all connections. The engine cannot be used afterwards.
    pub fn stop(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        if tasks.is_empty() {
            return;
        }
        self.shared.dialer.stop();
        tasks.iter().for_each(JoinHandle::abort);
        self.shared.status.set(TunnelState::Disconnected, None);
        log::info!("tunnel stopped");
    }
}

/// For an engine without a tunnel.
struct Unattended;

impl Platform for Unattended {
    fn on_status(&self, _: Status) {}

    fn save_profile(&self, _: &Profile) {}
}

/// Asks the server to remove a device whose tunnel is not running. Independent of all other
/// engines. Must be called inside a Tokio runtime. The caller deletes the profile either way.
pub async fn logout(config: EngineConfig, outside: Outside) -> Result<(), ErrorCode> {
    let engine = Engine::start(config, Arc::new(Unattended), outside, Arc::new(|_| {}))?;
    let result = engine.logout().await;
    engine.stop();
    result
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn accept_tcp(shared: Arc<Shared>, mut listener: stack::TcpListener, dns: mpsc::Sender<Query>) {
    while let Some(app) = listener.accept().await {
        if app.target().ip() == IpAddr::V4(DNS_ADDR) {
            tokio::spawn(dns::serve_tcp(app, dns.clone()));
        } else {
            tokio::spawn(tcp::serve(shared.clone(), app));
        }
    }
}

async fn accept_udp(
    shared: Arc<Shared>,
    mut datagrams: mpsc::Receiver<stack::Datagram>,
    output: stack::UdpOutput,
    dns: mpsc::Sender<Query>,
) {
    let mut flows = UdpFlows::default();
    while let Some(datagram) = datagrams.recv().await {
        if datagram.dst == SocketAddr::from((DNS_ADDR, 53)) {
            let reply = Reply::Udp { app: datagram.src, resolver: datagram.dst };
            let _ = dns.try_send(Query { message: datagram.payload, reply });
        } else {
            flows.dispatch(&shared, &output, datagram);
        }
    }
}

/// Fetches the configuration once per announced version.
async fn follow_config(shared: Arc<Shared>, mut versions: mpsc::UnboundedReceiver<u32>) {
    let mut rejected: Option<(u32, Instant)> = None;
    while let Some(version) = versions.recv().await {
        let skip = rejected.is_some_and(|(bad, at)| bad == version && at.elapsed() < REJECTED_FOR);
        if skip || version == shared.config().version {
            continue;
        }
        rejected = (!shared.update_config().await).then(|| (version, Instant::now()));
    }
}
