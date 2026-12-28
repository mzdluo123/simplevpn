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
    DeviceInfo, Engine, EngineConfig, ErrorCode, LoginError, Outside, PacketSink, Platform, Profile, Status, account,
    fd::FdDevice, logbuf,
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

impl StartConfig {
    fn parse(json: &str) -> Result<Self, ErrorCode> {
        serde_json::from_str(json).map_err(|_| ErrorCode::NotSignedIn)
    }
}

impl From<StartConfig> for EngineConfig {
    fn from(config: StartConfig) -> Self {
        let StartConfig { profile, app_version, mtu, low_memory } = config;
        Self { profile, app_version, mtu, low_memory }
    }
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

/// The system resolver works here: Android and Apple keep the tunnel's own process, including
/// its lookups, out of the tunnel.
fn outside(host: Arc<dyn Host>) -> Outside {
    Outside::new(Arc::new(move |socket, _| match host.protect(socket.as_raw_fd()) {
        true => Ok(()),
        false => Err(std::io::Error::other("socket not protected")),
    }))
}

/// `sink` receives packets for the applications; without one, `attach_fd` provides the way.
pub fn start(config: &str, host: Arc<dyn Host>, sink: Option<PacketSink>) -> Result<(), ErrorCode> {
    logbuf::install();
    let config = StartConfig::parse(config)?;
    let mtu = config.mtu;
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
        let outside = outside(host.clone());
        Engine::start(config.into(), Arc::new(HostPlatform(host)), outside, sink.unwrap_or_else(|| device.sink()))?
    };
    *RUNNING.lock().unwrap() = Some(Running { engine, device, mtu, runtime });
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
        let outside = outside(host);
        blocking_runtime()?.block_on(account::login(bootstrap, username.to_owned(), password, device, outside))
    };
    let result: Value = match run() {
        Ok(profile) => json!({ "profile": profile }),
        Err(error) => json!({ "error": error }),
    };
    result.to_string()
}

/// Removes the device of `config`, which is the one for `start`, on its server. Stops the tunnel if
/// it belongs to that device, and leaves the tunnel to another server alone. Blocks for up to ten
/// seconds; the caller deletes its copy either way.
pub fn logout(config: &str, host: Arc<dyn Host>) -> Result<(), ErrorCode> {
    logbuf::install();
    let config = StartConfig::parse(config)?;
    match engine() {
        Some((engine, runtime)) if engine.profile().is_same_device(&config.profile) => {
            let result = runtime.block_on(engine.logout());
            drop(engine);
            stop();
            result
        }
        _ => blocking_runtime()?.block_on(tunnel_core::logout(config.into(), outside(host))),
    }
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

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::atomic::{AtomicU32, Ordering},
        thread,
    };

    use super::*;

    struct NoHost;

    impl Host for NoHost {
        fn on_event(&self, _: Event<'_>) {}

        fn protect(&self, _: i32) -> bool {
            true
        }
    }

    /// A server that knows no device, which the core takes for a removed one. Returns the
    /// configuration of a device that is signed in there, and counts its connections.
    fn forgetful_server(key: u8) -> (String, Arc<AtomicU32>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicU32::new(0));
        let connections = count.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                let _ = stream.read(&mut [0; 4096]);
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let key = tunnel_proto::config::encode_key(&[key; 32]);
        let endpoints = json!([{
            "address": "127.0.0.1", "port": port, "host": "a.example", "path": "/t", "server_public_key": key,
        }]);
        let profile = json!({
            "username": "alice",
            "device_id": "d1",
            "private_key": key,
            "config": { "version": 1, "endpoints": endpoints },
            "bootstrap": { "endpoints": endpoints },
        });
        (json!({ "profile": profile, "app_version": "1.0.0" }).to_string(), count)
    }

    #[test]
    fn signing_out_of_another_server_keeps_the_tunnel() {
        let (first, _) = forgetful_server(7);
        let (second, contacted) = forgetful_server(9);
        start(&first, Arc::new(NoHost), None).unwrap();

        assert_eq!(logout(&second, Arc::new(NoHost)), Ok(()));
        assert!(contacted.load(Ordering::SeqCst) > 0, "the request went to the wrong server");
        assert!(status().is_some(), "the tunnel was stopped");

        let before = contacted.load(Ordering::SeqCst);
        assert_eq!(logout(&first, Arc::new(NoHost)), Ok(()));
        assert!(status().is_none(), "the tunnel outlived its device");
        assert_eq!(contacted.load(Ordering::SeqCst), before);
    }
}
