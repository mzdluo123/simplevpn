//! In-memory view of the database, so that a handshake needs no query.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, RwLock},
};

use tokio_util::sync::CancellationToken;
use tunnel_proto::{
    ClientConfig,
    handshake::{MAX_CLOCK_SKEW, SessionId},
    http::unix_now,
};

use crate::{Result, db::Database, device::Device};

#[derive(Default)]
struct View {
    devices: HashMap<[u8; 32], Arc<Device>>,
    config: Option<Arc<ClientConfig>>,
}

pub struct Registry {
    db: Mutex<Database>,
    view: RwLock<View>,
    shutdown: CancellationToken,
}

impl Registry {
    pub fn open(database: &Path) -> Result<Self> {
        let registry = Self {
            db: Mutex::new(Database::open(database)?),
            view: RwLock::default(),
            shutdown: CancellationToken::new(),
        };
        registry.reload()?;
        Ok(registry)
    }

    pub fn db(&self) -> MutexGuard<'_, Database> {
        self.db.lock().unwrap()
    }

    /// Adopts changes made in the database and disconnects devices that are gone.
    pub fn reload(&self) -> Result<()> {
        let (stored, config) = {
            let db = self.db();
            (db.all_devices()?, db.current_config()?)
        };
        let mut view = self.view.write().unwrap();
        view.config = config.map(Arc::new);
        let keys: HashSet<_> = stored.iter().map(|device| device.public_key).collect();
        view.devices.retain(|key, device| {
            let keep = keys.contains(key);
            if !keep {
                log::info!("device {} removed", device.id);
                device.revoked.cancel();
            }
            keep
        });
        for device in stored {
            match view.devices.get(&device.public_key) {
                Some(known) => known.set_alive(device.alive),
                None => {
                    view.devices.insert(device.public_key, Device::new(device.id, device.alive));
                }
            }
        }
        Ok(())
    }

    pub fn device(&self, key: &[u8; 32]) -> Option<Arc<Device>> {
        self.view.read().unwrap().devices.get(key).cloned()
    }

    pub fn config(&self) -> Option<Arc<ClientConfig>> {
        self.view.read().unwrap().config.clone()
    }

    pub fn config_version(&self) -> u32 {
        self.view.read().unwrap().config.as_ref().map_or(0, |config| config.version)
    }

    pub fn shutdown(&self) -> &CancellationToken {
        &self.shutdown
    }
}

/// Rejects a second copy of any message 1. Timestamps bound how much must be remembered, and
/// messages from before the start are refused because the previous process may have seen them.
pub struct ReplayGuard {
    started: u64,
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    /// Messages of the current and the previous period. Each period covers the whole time in
    /// which a message stays valid.
    current: HashSet<SessionId>,
    previous: HashSet<SessionId>,
    period_start: u64,
}

const PERIOD: u64 = 2 * MAX_CLOCK_SKEW + 1;

impl ReplayGuard {
    pub fn new() -> Self {
        let now = unix_now();
        Self { started: now, seen: Mutex::new(Seen { period_start: now, ..Seen::default() }) }
    }

    pub fn accept(&self, id: SessionId, timestamp: u64) -> bool {
        self.accept_at(id, timestamp, unix_now())
    }

    fn accept_at(&self, id: SessionId, timestamp: u64, now: u64) -> bool {
        // Clients correct their clock to the `Date` header, which has whole seconds.
        if timestamp.abs_diff(now) > MAX_CLOCK_SKEW || timestamp + 2 < self.started {
            return false;
        }
        let mut seen = self.seen.lock().unwrap();
        if now.saturating_sub(seen.period_start) >= PERIOD {
            seen.previous = std::mem::take(&mut seen.current);
            seen.period_start = now;
        }
        !seen.previous.contains(&id) && seen.current.insert(id)
    }
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_accepted_once_for_as_long_as_it_is_valid() {
        let guard = ReplayGuard::new();
        let start = guard.started;
        // Sent by a client whose clock is ahead, so it stays valid longest.
        let (sent, stamp) = (start + PERIOD - 1, start + PERIOD - 1 + MAX_CLOCK_SKEW);
        assert!(guard.accept_at([1; 16], stamp, sent));
        for now in sent..=stamp + MAX_CLOCK_SKEW + 1 {
            assert!(!guard.accept_at([1; 16], stamp, now), "{}", now - sent);
            // Other traffic rotates the periods.
            let mut id = [0; 16];
            id[..8].copy_from_slice(&now.to_be_bytes());
            assert!(guard.accept_at(id, now, now));
        }
    }

    #[test]
    fn wrong_clocks_and_messages_from_before_the_start_are_refused() {
        let guard = ReplayGuard::new();
        let now = guard.started + 5;
        assert!(!guard.accept_at([1; 16], now - MAX_CLOCK_SKEW - 1, now));
        assert!(!guard.accept_at([1; 16], now + MAX_CLOCK_SKEW + 1, now));
        assert!(!guard.accept_at([1; 16], guard.started - 3, now));
        assert!(guard.accept_at([1; 16], now, now));
    }
}
