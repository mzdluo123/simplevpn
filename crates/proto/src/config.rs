use std::{collections::BTreeSet, net::IpAddr, net::SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::{conn::INITIAL_WINDOW, handshake::KEY_LEN};

pub const BOOTSTRAP_URI_PREFIX: &str = "simplevpn://bootstrap?d=";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("no endpoints")]
    NoEndpoints,
    #[error("endpoint {0}: address must be an IP address or a domain name, without a port")]
    Address(usize),
    #[error("endpoint {0}: port must not be 0")]
    Port(usize),
    #[error("endpoint {0}: host must be a domain name or IP address with an optional port")]
    Host(usize),
    #[error("endpoint {0}: path must start with '/' and contain only printable characters")]
    Path(usize),
    #[error("endpoint {0}: server_public_key must be 32 bytes in Base64")]
    PublicKey(usize),
    #[error("window_kb: need 64 <= initial <= max <= 65536")]
    Window,
    #[error("min_app_version must look like 1.2.3")]
    AppVersion,
    #[error("malformed bootstrap link")]
    BootstrapLink,
}

/// One way to reach the server. `host` is only the HTTP `Host` header; the TCP connection goes to
/// `address:port`, where `address` is an IP address or a domain name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
    pub host: String,
    pub path: String,
    pub server_public_key: String,
}

impl Endpoint {
    /// `None` if the address is a domain name.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.address.parse().ok()?, self.port))
    }

    pub fn public_key(&self) -> Option<[u8; KEY_LEN]> {
        decode_key(&self.server_public_key)
    }

    fn validate(&self, index: usize) -> Result<(), ConfigError> {
        if !valid_address(&self.address) {
            return Err(ConfigError::Address(index));
        }
        if self.port == 0 {
            return Err(ConfigError::Port(index));
        }
        if !valid_host(&self.host) {
            return Err(ConfigError::Host(index));
        }
        if !valid_path(&self.path) {
            return Err(ConfigError::Path(index));
        }
        if self.public_key().is_none() {
            return Err(ConfigError::PublicKey(index));
        }
        Ok(())
    }
}

pub fn encode_key(key: &[u8]) -> String {
    STANDARD.encode(key)
}

pub fn decode_key(text: &str) -> Option<[u8; KEY_LEN]> {
    STANDARD.decode(text.trim()).ok()?.try_into().ok()
}

fn valid_address(address: &str) -> bool {
    // A number at the end means a mistyped IP address; no such top-level domain exists.
    let is_number = |label: &str| label.bytes().all(|b| b.is_ascii_digit());
    address.parse::<IpAddr>().is_ok() || (valid_name(address) && !address.rsplit('.').next().is_some_and(is_number))
}

/// Accepts a domain name, an IPv4 address or a bracketed IPv6 address, each with an optional
/// port. Anything else could inject HTTP headers.
pub fn valid_host(host: &str) -> bool {
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else { return false };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match tail {
            "" => return true,
            _ => match tail.strip_prefix(':') {
                Some(port) => ("", Some(port)),
                None => return false,
            },
        }
    } else {
        match host.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (host, None),
        }
    };
    if let Some(port) = port {
        let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
        if !digits || !port.parse::<u16>().is_ok_and(|port| port != 0) {
            return false;
        }
    }
    if host.starts_with('[') {
        return true;
    }
    valid_name(name)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

pub fn valid_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 1024 && path.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowKb {
    pub initial: u32,
    pub max: u32,
}

impl Default for WindowKb {
    fn default() -> Self {
        Self { initial: 256, max: 1024 }
    }
}

/// Connection settings issued by the server. Unknown fields are ignored and missing ones take
/// defaults, so old and new clients can share one configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub version: u32,
    pub endpoints: Vec<Endpoint>,
    pub ipv6: bool,
    pub block_quic: bool,
    pub keep_ports: BTreeSet<u16>,
    pub window_kb: WindowKb,
    pub min_app_version: String,
    /// While the screen is on, a DNS query prepares a TCP connection for the one that usually
    /// follows. This many may wait unused; 0 turns it off.
    pub preconnect: u8,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            version: 0,
            endpoints: Vec::new(),
            ipv6: false,
            block_quic: true,
            keep_ports: BTreeSet::from([5223, 5228, 5229, 5230]),
            window_kb: WindowKb::default(),
            min_app_version: "1.0.0".into(),
            preconnect: 3,
        }
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_endpoints(&self.endpoints)?;
        let WindowKb { initial, max } = self.window_kb;
        if initial < (INITIAL_WINDOW / 1024) as u32 || max < initial || max > 65536 {
            return Err(ConfigError::Window);
        }
        if parse_version(&self.min_app_version).is_none() {
            return Err(ConfigError::AppVersion);
        }
        Ok(())
    }
}

fn validate_endpoints(endpoints: &[Endpoint]) -> Result<(), ConfigError> {
    if endpoints.is_empty() {
        return Err(ConfigError::NoEndpoints);
    }
    endpoints.iter().enumerate().try_for_each(|(index, endpoint)| endpoint.validate(index))
}

/// Parses `major.minor.patch`; the tuple orders like the version.
pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split('.').map(|part| part.parse().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// Built into the installer or imported by QR code; only used to sign in and as a last resort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootstrap {
    pub endpoints: Vec<Endpoint>,
}

impl Bootstrap {
    pub fn to_uri(&self) -> String {
        let json = serde_json::to_vec(self).expect("bootstrap serializes");
        format!("{BOOTSTRAP_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    /// Accepts the link produced by `tunnel-server bootstrap` or the bare JSON object.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let text = text.trim();
        let bootstrap: Self = match text.strip_prefix(BOOTSTRAP_URI_PREFIX) {
            Some(data) => {
                let json = URL_SAFE_NO_PAD.decode(data).map_err(|_| ConfigError::BootstrapLink)?;
                serde_json::from_slice(&json).map_err(|_| ConfigError::BootstrapLink)?
            }
            None => serde_json::from_str(text).map_err(|_| ConfigError::BootstrapLink)?,
        };
        bootstrap.validate()?;
        Ok(bootstrap)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_endpoints(&self.endpoints)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> Endpoint {
        Endpoint {
            address: "203.0.113.10".into(),
            port: 80,
            host: "app.example.com".into(),
            path: "/tunnel".into(),
            server_public_key: encode_key(&[7; 32]),
        }
    }

    #[test]
    fn host_validation() {
        for host in ["a.example.com", "a.example.com:8080", "10.0.0.1", "10.0.0.1:80", "[::1]", "[::1]:80", "x_y.z"] {
            assert!(valid_host(host), "{host}");
        }
        for host in [
            "",
            "a b",
            "a\r\nX: y",
            "a\n",
            "a\t",
            "a\0",
            "a:",
            "a:0",
            "a:99999",
            "a:+80",
            ":80",
            "a..b",
            "-a.b",
            "::1",
            "[::1",
            "[x]",
            "[::1]x",
            "a/b",
            "用户.com",
        ] {
            assert!(!valid_host(host), "{host:?}");
        }
    }

    #[test]
    fn address_validation() {
        for address in ["203.0.113.10", "2001:db8::1", "vpn.example.com", "nas"] {
            assert!(valid_address(address), "{address}");
        }
        for address in ["", "203.0.113", "203.0.113.256", "vpn.example.com:80", "[::1]", "http://a.b", "a b", "a..b"] {
            assert!(!valid_address(address), "{address:?}");
        }
    }

    #[test]
    fn unknown_fields_ignored_and_missing_fields_defaulted() {
        let json =
            format!(r#"{{"version":3,"future":[1],"endpoints":[{}]}}"#, serde_json::to_string(&endpoint()).unwrap());
        let config: ClientConfig = serde_json::from_str(&json).unwrap();
        config.validate().unwrap();
        assert!(config.block_quic && !config.ipv6);
        assert!(config.keep_ports.contains(&5228));
        assert_eq!(config.window_kb, WindowKb { initial: 256, max: 1024 });
    }

    #[test]
    fn bootstrap_link_round_trip() {
        let bootstrap = Bootstrap { endpoints: vec![endpoint()] };
        assert_eq!(Bootstrap::parse(&bootstrap.to_uri()).unwrap(), bootstrap);
        assert_eq!(Bootstrap::parse("https://example.com"), Err(ConfigError::BootstrapLink));
        let bad = Bootstrap { endpoints: vec![Endpoint { host: "a\r\nb: c".into(), ..endpoint() }] };
        assert_eq!(Bootstrap::parse(&bad.to_uri()), Err(ConfigError::Host(0)));
    }

    #[test]
    fn versions_order_numerically() {
        assert!(parse_version("1.10.0") > parse_version("1.9.9"));
        assert_eq!(parse_version("1.0"), None);
    }
}
