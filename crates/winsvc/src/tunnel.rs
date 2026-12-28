//! A running tunnel: the engine, its interface and the tasks between them.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use tokio::{
    runtime::Handle,
    sync::{Notify, broadcast, oneshot},
    task::{JoinHandle, block_in_place},
};
use tunnel_core::{Engine, EngineConfig, ErrorCode, Platform, Profile, Status};

use crate::{
    device::{Device, MTU, sync_coexistence},
    firewall::Firewall,
    nrpt::{Nrpt, NrptWatch},
    storage::Storage,
    uplink::{Interface, Tracker, Watch},
};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Network changes come in bursts.
const DEBOUNCE: Duration = Duration::from_millis(500);

/// Receives the engine's events.
struct ServicePlatform {
    /// ID of the server that the tunnel leads to.
    server: String,
    storage: Arc<Storage>,
    events: broadcast::Sender<Status>,
}

impl Platform for ServicePlatform {
    fn on_status(&self, status: Status) {
        // Fails only while no interface is connected.
        let _ = self.events.send(status);
    }

    fn save_profile(&self, profile: &Profile) {
        if let Err(err) = self.storage.save_profile(&self.server, profile) {
            log::error!("saving the profile: {err}");
        }
    }
}

struct Listener {
    platform: Box<dyn Platform>,
    /// Cleared when the tunnel stops, so that a late update cannot restore a deleted profile.
    may_save: Mutex<bool>,
}

impl Platform for Listener {
    fn on_status(&self, status: Status) {
        self.platform.on_status(status);
    }

    fn save_profile(&self, profile: &Profile) {
        block_in_place(|| {
            let may_save = self.may_save.lock().unwrap();
            if *may_save {
                self.platform.save_profile(profile);
            }
        });
    }
}

/// What the system reports about power.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Power {
    pub suspended: bool,
    pub display_off: bool,
    pub on_battery: bool,
}

impl Power {
    /// Whether to send without delay. Batching only pays off on battery.
    pub fn is_interactive(self, power_saving: bool) -> bool {
        !(power_saving && self.display_off && self.on_battery)
    }
}

pub struct Tunnel {
    engine: Arc<Engine>,
    device: Device,
    tracker: Arc<Tracker>,
    listener: Arc<Listener>,
    reader: thread::JoinHandle<()>,
    network: JoinHandle<()>,
    nrpt_watch: Option<NrptWatch>,
    interactive: bool,
}

impl Tunnel {
    /// Starts the engine on an open device. Must be called inside the runtime. `lost` fires if
    /// the interface fails later on.
    pub(crate) fn start(
        server: String,
        profile: Profile,
        device: Device,
        storage: Arc<Storage>,
        events: broadcast::Sender<Status>,
        lost: oneshot::Sender<()>,
    ) -> Result<Self, ErrorCode> {
        let platform = Box::new(ServicePlatform { server, storage, events });
        let config = EngineConfig { profile, app_version: APP_VERSION.into(), mtu: MTU, low_memory: false };
        Self::attach(config, platform, device, lost, None, None)
    }

    /// Attach the engine and packet reader. Call `set_power` to announce the initial network.
    pub fn attach(
        config: EngineConfig,
        platform: Box<dyn Platform>,
        device: Device,
        lost: oneshot::Sender<()>,
        interface: Option<Interface>,
        nameserver: Option<SocketAddr>,
    ) -> Result<Self, ErrorCode> {
        let internal = |err: io::Error| {
            log::error!("starting the tunnel: {err}");
            ErrorCode::Internal
        };
        let changed = Arc::new(Notify::new());
        let watch = Watch::new(changed.clone()).map_err(internal)?;
        let nrpt_watch = match NrptWatch::new(changed) {
            Ok(watch) => Some(watch),
            Err(err) => {
                log::warn!("watching NRPT changes failed: {err}");
                None
            }
        };
        let tracker = Tracker::new(device.luid(), interface);
        let listener = Arc::new(Listener { platform, may_save: Mutex::new(true) });
        let engine = Engine::start(config, listener.clone(), tracker.outside(nameserver), device.sink())?;

        let read = device.reader(engine.clone(), Handle::current());
        let reader = thread::Builder::new().name("wintun".into()).spawn(move || {
            if let Err(err) = read() {
                log::error!("reading packets: {err}");
                let _ = lost.send(());
            }
        });
        let reader = reader.map_err(internal)?;
        let luid = device.luid();
        let firewall = device.firewall();
        let nrpt = device.nrpt();
        let network = tokio::spawn(follow_network(watch, luid, firewall, nrpt, tracker.clone(), engine.clone()));
        Ok(Self { engine, device, tracker, listener, reader, network, nrpt_watch, interactive: true })
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    /// Must be called inside the runtime. Also makes the engine aware of the current network.
    pub fn set_power(&mut self, power: Power, power_saving: bool) {
        self.tracker.set_suspended(power.suspended, &self.engine);
        let interactive = power.is_interactive(power_saving);
        if std::mem::replace(&mut self.interactive, interactive) != interactive {
            self.engine.set_interactive(interactive);
        }
    }

    /// Closes all connections and removes the interface. Blocks.
    pub fn stop(mut self) {
        // Stop watching NRPT and restore rules synchronously before the process can exit.
        drop(self.nrpt_watch.take());
        self.network.abort();
        self.device.restore_nrpt();
        *self.listener.may_save.lock().unwrap() = false;
        self.engine.stop();
        self.device.shutdown();
        let _ = self.reader.join();
    }
}

async fn follow_network(
    watch: Watch,
    tunnel: u64,
    firewall: Arc<Firewall>,
    nrpt: Arc<Nrpt>,
    tracker: Arc<Tracker>,
    engine: Arc<Engine>,
) {
    loop {
        watch.changed().await;
        tokio::time::sleep(DEBOUNCE).await;
        sync_coexistence(tunnel, &firewall, &nrpt);
        tracker.refresh(&engine);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batching_needs_battery_dark_display_and_permission() {
        for bits in 0..8 {
            let (display_off, on_battery, saving) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let power = Power { suspended: false, display_off, on_battery };
            assert_eq!(power.is_interactive(saving), bits != 7, "{power:?} {saving}");
        }
    }
}
