//! Accounts, devices, measurements and published configurations.

use std::{collections::HashMap, io, path::Path, time::Duration};

use rusqlite::{Connection, OptionalExtension, params};
use tunnel_proto::{ClientConfig, Network, http::unix_now, messages::DeviceSummary};

use crate::Result;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    max_devices INTEGER NOT NULL DEFAULT 5,
    created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    public_key BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    last_seen INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS devices_by_user ON devices(user_id);
CREATE TABLE IF NOT EXISTS measurements (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    network TEXT NOT NULL,
    alive_seconds INTEGER NOT NULL,
    PRIMARY KEY (device_id, network)
) STRICT;
CREATE TABLE IF NOT EXISTS configs (
    version INTEGER PRIMARY KEY,
    json TEXT NOT NULL,
    published_at INTEGER NOT NULL
) STRICT;
";

pub struct Database(Connection);

pub struct User {
    pub id: i64,
    pub password_hash: String,
    pub max_devices: usize,
}

pub struct StoredDevice {
    pub id: String,
    pub public_key: [u8; 32],
    /// Longest idle time each kind of network allowed.
    pub alive: HashMap<Network, u16>,
}

pub struct NewDevice<'a> {
    pub user_id: i64,
    pub name: &'a str,
    pub platform: &'a str,
    pub public_key: &'a [u8; 32],
    pub replaces: Option<&'a str>,
}

pub enum Enrolled {
    Ok(String),
    LimitReached,
}

fn network_name(network: Network) -> &'static str {
    match network {
        Network::Other => "other",
        Network::Wifi => "wifi",
        Network::Cellular => "cellular",
    }
}

fn new_id() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|err| err.to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn list_devices(db: &Connection, user_id: i64) -> rusqlite::Result<Vec<DeviceSummary>> {
    db.prepare_cached(
        "SELECT id, name, platform, created_at, last_seen FROM devices WHERE user_id = ? ORDER BY created_at, id",
    )?
    .query_map([user_id], |row| {
        Ok(DeviceSummary {
            id: row.get(0)?,
            name: row.get(1)?,
            platform: row.get(2)?,
            created_at: row.get::<_, i64>(3)? as u64,
            last_seen: row.get::<_, Option<i64>>(4)?.map(|at| at as u64),
        })
    })?
    .collect()
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "journal_mode", "wal")?;
        db.pragma_update(None, "foreign_keys", true)?;
        // Deleted rows contain password hashes.
        db.pragma_update(None, "secure_delete", true)?;
        db.execute_batch(SCHEMA)?;
        Ok(Self(db))
    }

    pub fn backup(&self, out: &mut impl io::Write) -> Result<()> {
        out.write_all(&self.0.serialize("main")?)?;
        Ok(())
    }

    pub fn add_user(&self, name: &str, password_hash: &str) -> Result<()> {
        let added = self.0.execute(
            "INSERT INTO users (name, password_hash, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
            params![name, password_hash, unix_now() as i64],
        )?;
        if added == 0 { Err(format!("user {name} already exists").into()) } else { Ok(()) }
    }

    pub fn user(&self, name: &str) -> Result<Option<User>> {
        let read = |row: &rusqlite::Row<'_>| {
            Ok(User { id: row.get(0)?, password_hash: row.get(1)?, max_devices: row.get::<_, i64>(2)? as usize })
        };
        let query = "SELECT id, password_hash, max_devices FROM users WHERE name = ?";
        Ok(self.0.query_row(query, [name], read).optional()?)
    }

    pub fn require_user(&self, name: &str) -> Result<User> {
        self.user(name)?.ok_or_else(|| format!("user {name} does not exist").into())
    }

    pub fn users(&self) -> Result<Vec<(String, usize, usize)>> {
        let query = "SELECT name, (SELECT count(*) FROM devices WHERE user_id = users.id), max_devices
                     FROM users ORDER BY name";
        let mut statement = self.0.prepare(query)?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get::<_, i64>(1)? as usize, row.get::<_, i64>(2)? as usize)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn set_password(&mut self, user_id: i64, password_hash: &str, revoke_devices: bool) -> Result<()> {
        let tx = self.0.transaction()?;
        tx.execute("UPDATE users SET password_hash = ? WHERE id = ?", params![password_hash, user_id])?;
        if revoke_devices {
            tx.execute("DELETE FROM devices WHERE user_id = ?", [user_id])?;
        }
        Ok(tx.commit()?)
    }

    pub fn set_max_devices(&self, user_id: i64, max: usize) -> Result<()> {
        self.0.execute("UPDATE users SET max_devices = ? WHERE id = ?", params![max as i64, user_id])?;
        Ok(())
    }

    pub fn remove_user(&self, user_id: i64) -> Result<()> {
        self.0.execute("DELETE FROM users WHERE id = ?", [user_id])?;
        Ok(())
    }

    pub fn devices_of(&self, user_id: i64) -> Result<Vec<DeviceSummary>> {
        Ok(list_devices(&self.0, user_id)?)
    }

    pub fn add_device(&mut self, device: &NewDevice<'_>, max_devices: usize) -> Result<Enrolled> {
        let tx = self.0.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(old) = device.replaces {
            tx.execute("DELETE FROM devices WHERE id = ? AND user_id = ?", params![old, device.user_id])?;
        }
        if list_devices(&tx, device.user_id)?.len() >= max_devices {
            return Ok(Enrolled::LimitReached);
        }
        let id = new_id()?;
        tx.execute(
            "INSERT INTO devices (id, user_id, name, platform, public_key, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            params![id, device.user_id, device.name, device.platform, device.public_key, unix_now() as i64],
        )?;
        tx.commit()?;
        Ok(Enrolled::Ok(id))
    }

    pub fn remove_device(&self, id: &str) -> Result<bool> {
        Ok(self.0.execute("DELETE FROM devices WHERE id = ?", [id])? > 0)
    }

    pub fn touch_device(&self, id: &str) -> Result<()> {
        self.0.execute("UPDATE devices SET last_seen = ? WHERE id = ?", params![unix_now() as i64, id])?;
        Ok(())
    }

    pub fn all_devices(&self) -> Result<Vec<StoredDevice>> {
        let mut alive: HashMap<String, HashMap<Network, u16>> = HashMap::new();
        let mut statement = self.0.prepare("SELECT device_id, network, alive_seconds FROM measurements")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if let Some(network) = Network::ALL.into_iter().find(|network| network_name(*network) == name) {
                alive.entry(row.get(0)?).or_default().insert(network, row.get(2)?);
            }
        }
        let mut statement = self.0.prepare("SELECT id, public_key FROM devices")?;
        let rows = statement.query_map([], |row| {
            let id: String = row.get(0)?;
            Ok(StoredDevice { alive: alive.remove(&id).unwrap_or_default(), id, public_key: row.get(1)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn save_measurement(&self, device_id: &str, network: Network, alive_seconds: u16) -> Result<()> {
        self.0.execute(
            "INSERT INTO measurements (device_id, network, alive_seconds) VALUES (?, ?, ?)
             ON CONFLICT DO UPDATE SET alive_seconds = excluded.alive_seconds",
            params![device_id, network_name(network), alive_seconds],
        )?;
        Ok(())
    }

    /// Stores a configuration under the next version number.
    pub fn publish(&mut self, mut config: ClientConfig) -> Result<u32> {
        let tx = self.0.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::insert_config(&tx, &mut config)?;
        tx.commit()?;
        Ok(config.version)
    }

    /// Reissue only the last published settings, never an unreviewed client.json. Hold the
    /// writer lock across the read and insert so a concurrent publish cannot be rolled back.
    pub(crate) fn startup_config(&mut self, ipv6: bool) -> Result<Option<ClientConfig>> {
        let tx = self.0.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut current = Self::latest_config(&tx)?;
        if let Some(config) = &mut current
            && config.ipv6 != ipv6
        {
            config.ipv6 = ipv6;
            Self::insert_config(&tx, config)?;
        }
        tx.commit()?;
        Ok(current)
    }

    fn insert_config(tx: &rusqlite::Transaction<'_>, config: &mut ClientConfig) -> Result<()> {
        let version: u32 = tx.query_row("SELECT coalesce(max(version), 0) + 1 FROM configs", [], |row| row.get(0))?;
        config.version = version;
        let json = serde_json::to_string(config)?;
        tx.execute(
            "INSERT INTO configs (version, json, published_at) VALUES (?, ?, ?)",
            params![version, json, unix_now() as i64],
        )?;
        Ok(())
    }

    pub fn current_config(&self) -> Result<Option<ClientConfig>> {
        Self::latest_config(&self.0)
    }

    fn latest_config(db: &Connection) -> Result<Option<ClientConfig>> {
        let query = "SELECT json FROM configs ORDER BY version DESC LIMIT 1";
        let json: Option<String> = db.query_row(query, [], |row| row.get(0)).optional()?;
        Ok(json.map(|json| serde_json::from_str(&json)).transpose()?)
    }
}
