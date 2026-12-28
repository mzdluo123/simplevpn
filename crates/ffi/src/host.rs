//! The single tunnel instance of the process.

use std::{
    os::fd::{AsRawFd, OwnedFd},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};
use tunnel_core::{
    DeviceInfo, Engine, EngineConfig, ErrorCode, LoginError, PacketSink, Platform, Profile, SocketHook, Status,
    fd::FdDevice, logbuf, login,
};
use tunnel_proto::{Bootstrap, Network};
use zeroize::Zeroizing;

/// Events for the system layer.
pub enum Event<'a> {
    Status(&'a Status),
    /// Store this encrypted.
    Profile(&'a Profile),
}

pub trait Host: Send + Sync {
    fn on_event(&self, event: Event<'_>);
    /// Keeps an outer socket out of the tunnel before it connects.
    fn protect(&self, fd: i32) -> bool;
}

struct HostPlatform(Arc<dyn Host>);

impl Platform for HostPlatform {
    fn on_status(&self, status: Status) {
        self.0.on_event(Event::Status(&status));
    }

    fn save_profile(&self, profile: &Profile) {
        self.0.on_event(Event::Profile(profile));
    }
}

#[derive(Deserialize)]
struct StartConfig {
    profile: Profile,
    app_version: String,
    #[serde(default = "default_mtu")]
    mtu: u16,
    #[serde(default)]
    low_memory: bool,
}

fn default_mtu() -> u16 {
    8500
}

struct Running {
    engine: Arc<Engine>,
    device: Arc<FdDevice>,
    mtu: u16,
    runtime: Runtime,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// Runs `f` on the running tunnel, inside its runtime.
fn with_running<T>(f: impl FnOnce(&Running) -> T) -> Option<T> {
    let running = RUNNING.lock().unwrap();
    let running = running.as_ref()?;
    let _guard = running.runtime.enter();
    Some(f(running))
}

fn socket_hook(host: Arc<dyn Host>) -> SocketHook {
    Arc::new(move |socket, _| match host.protect(socket.as_raw_fd()) {
        true => Ok(()),
        false => Err(std::io::Error::other("socket not protected")),
    })
}

/// `sink` receives packets for the applications; without one, `attach_fd` provides the way.
pub fn start(config: &str, host: Arc<dyn Host>, sink: Option<PacketSink>) -> Result<(), ErrorCode> {
    logbuf::install();
    let config: StartConfig = serde_json::from_str(config).map_err(|_| ErrorCode::NotSignedIn)?;
    stop();
    // One thread is fast enough. With more, they spend much of their time waking each other, and
    // keep a second core awake.
    let runtime = Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(2)
        .thread_name("tunnel")
        .enable_all()
        .build()
        .map_err(|_| ErrorCode::Internal)?;
    let device = FdDevice::new();
    let engine = {
        let _guard = runtime.enter();
        let mtu = config.mtu;
        let config = EngineConfig {
            profile: config.profile,
            app_version: config.app_version,
            mtu,
            low_memory: config.low_memory,
        };
        let hook = socket_hook(host.clone());
        Engine::start(config, Arc::new(HostPlatform(host)), hook, sink.unwrap_or_else(|| device.sink()))?
    };
    *RUNNING.lock().unwrap() = Some(Running { engine, device, mtu: config.mtu, runtime });
    Ok(())
}

pub fn stop() {
    let Some(running) = RUNNING.lock().unwrap().take() else { return };
    running.device.detach();
    running.engine.stop();
    running.runtime.shutdown_timeout(Duration::from_secs(1));
}

pub fn attach_fd(fd: OwnedFd) -> Result<(), ErrorCode> {
    with_running(|running| running.device.attach(fd, &running.engine, running.mtu))
        .ok_or(ErrorCode::Internal)?
        .map_err(|_| ErrorCode::Internal)
}

/// The engine for calls that arrive with every packet or wait for the network.
fn engine() -> Option<(Arc<Engine>, tokio::runtime::Handle)> {
    let running = RUNNING.lock().unwrap();
    running.as_ref().map(|running| (running.engine.clone(), running.runtime.handle().clone()))
}

pub fn input(packet: &[u8]) {
    with_running(|running| running.engine.input(packet));
}

pub fn set_network(available: bool, kind: i32) {
    let network = available.then_some(match kind {
        1 => Network::Wifi,
        2 => Network::Cellular,
        _ => Network::Other,
    });
    with_running(|running| running.engine.set_network(network));
}

pub fn set_interactive(on: bool) {
    with_running(|running| running.engine.set_interactive(on));
}

pub fn status() -> Option<String> {
    let status = with_running(|running| running.engine.status())?;
    serde_json::to_string(&status).ok()
}

fn blocking_runtime() -> Result<Runtime, ErrorCode> {
    Builder::new_current_thread().enable_all().build().map_err(|_| ErrorCode::Internal)
}

/// Returns `{"profile": …}` or `{"error": {"code": …}}`. Blocks.
pub fn sign_in(
    bootstrap: &str,
    username: &str,
    password: Zeroizing<String>,
    device: &str,
    host: Arc<dyn Host>,
) -> String {
    logbuf::install();
    let run = || -> Result<Profile, LoginError> {
        let bootstrap = Bootstrap::parse(bootstrap).map_err(|_| ErrorCode::BadBootstrap)?;
        let device: DeviceInfo = serde_json::from_str(device).map_err(|_| ErrorCode::Internal)?;
        blocking_runtime()?.block_on(login(bootstrap, username.to_owned(), password, device, socket_hook(host)))
    };
    let result: Value = match run() {
        Ok(profile) => json!({ "profile": profile }),
        Err(error) => json!({ "error": error }),
    };
    result.to_string()
}

struct Silent(Arc<dyn Host>);

impl Host for Silent {
    fn on_event(&self, _: Event<'_>) {}

    fn protect(&self, fd: i32) -> bool {
        self.0.protect(fd)
    }
}

/// Removes this device on the server. `config` is the one for `start` and is only used while no
/// tunnel is running. Blocks for up to ten seconds; the caller deletes its copy either way.
pub fn logout(config: &str, host: Arc<dyn Host>) -> Result<(), ErrorCode> {
    let temporary = engine().is_none();
    if temporary {
        start(config, Arc::new(Silent(host)), Some(Arc::new(|_| {})))?;
    }
    let (engine, runtime) = engine().ok_or(ErrorCode::Internal)?;
    let result = runtime.block_on(engine.logout());
    drop(engine);
    stop();
    result
}

/// Returns a JSON array, or an error object as `sign_in` does. Blocks for up to `max_seconds`
/// plus the time for an answer.
pub fn probe(max_seconds: u16) -> String {
    let result = match engine() {
        Some((engine, runtime)) => runtime.block_on(engine.probe(max_seconds)),
        None => Err(ErrorCode::Unreachable),
    };
    match result {
        Ok(results) => json!(results),
        Err(code) => json!({ "error": { "code": code } }),
    }
    .to_string()
}

/// Checks a scanned or pasted bootstrap link and returns it as JSON for storage.
pub fn parse_bootstrap(text: &str) -> Option<String> {
    serde_json::to_string(&Bootstrap::parse(text).ok()?).ok()
}
