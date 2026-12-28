use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use tokio_util::sync::CancellationToken;
use tunnel_proto::{Network, http::unix_now};

use crate::{config::PingSeconds, keepalive::Keepalive};

pub const MAX_CONNECTIONS: usize = 1024;
/// Subtracted from the longest idle time that worked.
const PING_MARGIN: u16 = 10;
const MIN_PING: u16 = 10;
const LAST_SEEN_STEP: u64 = 3600;

/// A signed-in device and what its connections share.
pub struct Device {
    pub id: String,
    pub revoked: CancellationToken,
    pub keepalive: Arc<Keepalive>,
    alive: Mutex<HashMap<Network, u16>>,
    connections: AtomicUsize,
    last_seen: AtomicU64,
}

/// Counts one connection of the device.
pub struct ConnectionPermit(Arc<Device>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Device {
    pub fn new(id: String, alive: HashMap<Network, u16>) -> Arc<Self> {
        Arc::new(Self {
            id,
            revoked: CancellationToken::new(),
            keepalive: Keepalive::new(),
            alive: Mutex::new(alive),
            connections: AtomicUsize::new(0),
            last_seen: AtomicU64::new(0),
        })
    }

    pub fn admit(self: &Arc<Self>) -> Option<ConnectionPermit> {
        if self.connections.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            self.connections.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(ConnectionPermit(self.clone()))
    }

    /// Identifies the device towards tcp-brutal.
    pub fn group(&self) -> u64 {
        u64::from_str_radix(&self.id, 16).expect("device IDs are 16 hexadecimal digits")
    }

    pub fn set_alive(&self, alive: HashMap<Network, u16>) {
        *self.alive.lock().unwrap() = alive;
    }

    pub fn ping_seconds(&self, network: Network, defaults: PingSeconds) -> u16 {
        match self.alive.lock().unwrap().get(&network) {
            Some(alive) => alive.saturating_sub(PING_MARGIN).max(MIN_PING),
            None => defaults.get(network),
        }
    }

    /// Whether the stored time of last contact is worth updating.
    pub fn seen(&self) -> bool {
        let now = unix_now();
        let last = self.last_seen.load(Ordering::Relaxed);
        now >= last + LAST_SEEN_STEP
            && self.last_seen.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_idle_time_overrides_the_default() {
        let device = Device::new("a".into(), HashMap::from([(Network::Cellular, 280)]));
        let defaults = PingSeconds { wifi: 40, cellular: 50 };
        assert_eq!(device.ping_seconds(Network::Cellular, defaults), 270);
        assert_eq!(device.ping_seconds(Network::Wifi, defaults), 40);
        device.set_alive(HashMap::from([(Network::Wifi, 15)]));
        assert_eq!(device.ping_seconds(Network::Wifi, defaults), MIN_PING);
        assert_eq!(device.ping_seconds(Network::Cellular, defaults), 50);
    }

    #[test]
    fn connections_are_limited() {
        let device = Device::new("a".into(), HashMap::new());
        let mut permits: Vec<_> = (0..MAX_CONNECTIONS).map(|_| device.admit().unwrap()).collect();
        assert!(device.admit().is_none());
        permits.pop();
        assert!(device.admit().is_some());
    }
}
