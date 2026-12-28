use std::{
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use tunnel_proto::{
    Network,
    config::{decode_key, encode_key, valid_path},
    handshake::{generate_keypair, public_key},
};
use zeroize::Zeroizing;

use crate::{Result, access::Cidr, brutal::MAX_MBPS};

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PingSeconds {
    pub wifi: u16,
    pub cellular: u16,
}

impl Default for PingSeconds {
    fn default() -> Self {
        Self { wifi: 40, cellular: 40 }
    }
}

impl PingSeconds {
    pub fn get(&self, network: Network) -> u16 {
        match network {
            Network::Cellular => self.cellular,
            Network::Wifi | Network::Other => self.wifi,
        }
    }
}

/// Download rate per device for the tcp-brutal kernel module. Networks without a value use the
/// congestion control of the system.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BrutalMbps {
    pub wifi: Option<u32>,
    pub cellular: Option<u32>,
}

impl BrutalMbps {
    pub fn get(&self, network: Network) -> Option<u32> {
        match network {
            Network::Cellular => self.cellular,
            Network::Wifi | Network::Other => self.wifi,
        }
    }
}

/// Proxy for all connections to public targets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5 {
    /// IP address or domain, and port.
    pub address: String,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Without it, or if the proxy refuses, datagrams are sent directly.
    #[serde(default = "default_true")]
    pub udp: bool,
    /// Whether `resolver` is reached through the proxy as well.
    #[serde(default)]
    pub dns: bool,
}

impl Socks5 {
    fn validate(&self) -> Result<()> {
        let port = self.address.rsplit_once(':').filter(|(host, _)| !host.is_empty()).map(|(_, port)| port.parse());
        if !matches!(port, Some(Ok(1u16..))) {
            return Err("socks5: address must look like 127.0.0.1:1080".into());
        }
        if self.username.is_some() != self.password.is_some() {
            return Err("socks5: username and password belong together".into());
        }
        if [&self.username, &self.password].into_iter().flatten().any(|text| !(1..=255).contains(&text.len())) {
            return Err("socks5: username and password must have 1 to 255 bytes".into());
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

/// `/etc/tunnel/server.toml`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    #[serde(default = "default_path")]
    pub path: String,
    pub private_key_file: PathBuf,
    /// Keys still accepted while devices move to a new one.
    #[serde(default)]
    pub old_private_key_files: Vec<PathBuf>,
    pub database: PathBuf,
    pub client_config: PathBuf,
    /// Used until a device reported a measurement.
    #[serde(default)]
    pub ping_seconds: PingSeconds,
    #[serde(default)]
    pub brutal_mbps: BrutalMbps,
    #[serde(default = "default_resolver")]
    pub resolver: SocketAddr,
    #[serde(default)]
    pub ipv6: bool,
    /// Internal ranges that clients may reach despite the default ban.
    #[serde(default)]
    pub allow_networks: Vec<String>,
    pub socks5: Option<Socks5>,
}

fn default_path() -> String {
    "/tunnel".into()
}

fn default_resolver() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 53))
}

pub struct KeyPair {
    pub private: Zeroizing<[u8; 32]>,
    pub public: [u8; 32],
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
        let config: Self = toml::from_str(&text).map_err(|err| format!("{}: {err}", path.display()))?;
        if !valid_path(&config.path) {
            return Err("path must start with '/' and contain only printable characters".into());
        }
        let ping = config.ping_seconds;
        if ping.wifi < 5 || ping.cellular < 5 {
            return Err("ping_seconds must be at least 5".into());
        }
        let brutal = config.brutal_mbps;
        if [brutal.wifi, brutal.cellular].into_iter().flatten().any(|mbps| !(1..=MAX_MBPS).contains(&mbps)) {
            return Err(format!("brutal_mbps must be between 1 and {MAX_MBPS}").into());
        }
        if let Some(proxy) = &config.socks5 {
            proxy.validate()?;
        }
        config.allowed_ranges()?;
        Ok(config)
    }

    pub fn allowed_ranges(&self) -> Result<Vec<Cidr>> {
        Ok(self.allow_networks.iter().map(|range| range.parse()).collect::<Result<_, String>>()?)
    }

    /// The current key first, then old ones.
    pub fn keys(&self) -> Result<Vec<KeyPair>> {
        std::iter::once(&self.private_key_file).chain(&self.old_private_key_files).map(|path| load_key(path)).collect()
    }

    pub fn control_socket(&self) -> PathBuf {
        self.database.with_file_name("control.sock")
    }
}

fn load_key(path: &Path) -> Result<KeyPair> {
    let text = Zeroizing::new(fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?);
    let private = Zeroizing::new(decode_key(&text).ok_or_else(|| format!("{}: not a private key", path.display()))?);
    let public = public_key(&private)?;
    Ok(KeyPair { private, public })
}

/// Creates a private key file that only its owner can read. Never overwrites one.
pub fn create_key(path: &Path) -> Result<[u8; 32]> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let pair = generate_keypair()?;
    let private = Zeroizing::new(pair.private);
    let mut file =
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => format!("{} already exists", path.display()),
            _ => format!("{}: {err}", path.display()),
        })?;
    writeln!(file, "{}", *Zeroizing::new(encode_key(&*private)))?;
    file.sync_all()?;
    Ok(pair.public)
}
