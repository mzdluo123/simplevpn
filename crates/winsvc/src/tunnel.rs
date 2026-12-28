//! A running tunnel: the engine, its interface and the tasks between them.

use std::{
    io,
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
    device::{Device, MTU},
    storage::Storage,
    uplink::{Tracker, Watch},
};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Network changes come in bursts.
const DEBOUNCE: Duration = Duration::from_millis(500);

/// Receives the engine's events.
struct Listener {
    /// ID of the server that the tunnel leads to.
    server: String,
    storage: Arc<Storage>,
    events: broadcast::Sender<Status>,
    /// Cleared when the tunnel stops, so that a late update cannot restore a deleted profile.
    may_save: Mutex<bool>,
}

impl Platform for Listener {
    fn on_status(&self, status: Status) {
        // Fails only while no interface is connected.
        let _ = self.events.send(status);
    }

    fn save_profile(&self, profile: &Profile) {
        block_in_place(|| {
            let may_save = self.may_save.lock().unwrap();
            if *may_save && let Err(err) = self.storage.save_profile(&self.server, profile) {
                log::error!("saving the profile: {err}");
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
    interactive: bool,
}

impl Tunnel {
    /// Starts the engine on an open device. Must be called inside the runtime. `lost` fires if
    /// the interface fails later on.
    pub fn start(
        server: String,
        profile: Profile,
        device: Device,
        storage: Arc<Storage>,
        events: broadcast::Sender<Status>,
        lost: oneshot::Sender<()>,
    ) -> Result<Self, ErrorCode> {
        let internal = |err: io::Error| {
            log::error!("starting the tunnel: {err}");
            ErrorCode::Internal
        };
        let changed = Arc::new(Notify::new());
        let watch = Watch::new(changed).map_err(internal)?;
        let tracker = Tracker::new(device.luid());
        let listener = Arc::new(Listener { server, storage, events, may_save: Mutex::new(true) });
        let config = EngineConfig { profile, app_version: APP_VERSION.into(), mtu: MTU, low_memory: false };
        let engine = Engine::start(config, listener.clone(), tracker.outside(), device.sink())?;

        let read = device.reader(engine.clone(), Handle::current());
        let reader = thread::Builder::new().name("wintun".into()).spawn(move || {
            if let Err(err) = read() {
                log::error!("reading packets: {err}");
                let _ = lost.send(());
            }
        });
        let reader = reader.map_err(internal)?;
        let network = tokio::spawn(follow_network(watch, tracker.clone(), engine.clone()));
        Ok(Self { engine, device, tracker, listener, reader, network, interactive: true })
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
    pub fn stop(self) {
        self.network.abort();
        *self.listener.may_save.lock().unwrap() = false;
        self.engine.stop();
        self.device.shutdown();
        let _ = self.reader.join();
    }
}

async fn follow_network(watch: Watch, tracker: Arc<Tracker>, engine: Arc<Engine>) {
    loop {
        watch.changed().await;
        tokio::time::sleep(DEBOUNCE).await;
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
