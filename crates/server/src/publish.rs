//! Checks run before a configuration reaches the devices.

use std::{fs, path::Path, time::Duration};

use tokio::{net::TcpStream, time::timeout};
use tunnel_proto::{
    ClientConfig, Conn, Endpoint, Hello, Mode, Network, WindowBudget, WindowConfig,
    conn::INITIAL_WINDOW,
    handshake::{Credentials, generate_keypair},
    http::unix_now,
};

use crate::{Result, config::KeyPair};

/// Reads `client.json`. Unknown fields are rejected here because clients would silently ignore a
/// typing error.
pub fn read(path: &Path, ipv6: bool) -> Result<ClientConfig> {
    let text = fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    parse(&text, ipv6).map_err(|err| format!("{}: {err}", path.display()).into())
}

fn parse(text: &str, ipv6: bool) -> Result<ClientConfig> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    let mut config: ClientConfig = serde::Deserialize::deserialize(&value)?;
    // Accept the legacy field, but only server.toml controls the tunnel's capabilities.
    config.ipv6 = ipv6;
    let known = serde_json::to_value(&config)?;
    if let Some(field) = unknown_field(&value, &known) {
        return Err(format!("unknown field {field:?}").into());
    }
    config.validate()?;
    Ok(config)
}

fn unknown_field(given: &serde_json::Value, known: &serde_json::Value) -> Option<String> {
    use serde_json::Value::{Array, Object};
    match (given, known) {
        (Object(given), Object(known)) => given.iter().find_map(|(key, value)| match known.get(key) {
            None => Some(key.clone()),
            Some(known) => unknown_field(value, known),
        }),
        (Array(given), Array(known)) => given.iter().zip(known).find_map(|(given, known)| unknown_field(given, known)),
        _ => None,
    }
}

/// Performs a full handshake through the endpoint, as a device would.
async fn reach(endpoint: &Endpoint) -> Result<()> {
    let address = (endpoint.address.as_str(), endpoint.port);
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(address)).await??;
    // Signing in is the only mode open to an unknown key.
    let hello = Hello {
        mode: Mode::Enroll,
        network: Network::Other,
        keep: false,
        timestamp: unix_now(),
        target: None,
        early_data: Vec::new(),
    };
    let window =
        WindowConfig { initial: INITIAL_WINDOW, max: INITIAL_WINDOW, budget: WindowBudget::new(INITIAL_WINDOW) };
    let key = generate_keypair()?.private;
    timeout(Duration::from_secs(10), Conn::open(stream, endpoint, Credentials::Device(&key), &hello, window)).await??;
    Ok(())
}

/// Requires that at least one endpoint leads back to this server. Reports every result.
pub async fn check_endpoints(config: &ClientConfig, keys: &[KeyPair], mut report: impl FnMut(&str)) -> Result<()> {
    let mut working = 0;
    for endpoint in &config.endpoints {
        let name = format!("{}:{} (Host: {})", endpoint.address, endpoint.port, endpoint.host);
        let ours = endpoint.public_key().is_some_and(|key| keys.iter().any(|pair| pair.public == key));
        match reach(endpoint).await {
            Ok(()) if ours => {
                working += 1;
                report(&format!("{name}: ok"));
            }
            Ok(()) => report(&format!("{name}: reachable, but it is another server")),
            Err(err) => report(&format!("{name}: {err}")),
        }
    }
    if working == 0 { Err("no endpoint leads back to this server; nothing was published".into()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(host: &str, extra: &str) -> String {
        let key = tunnel_proto::config::encode_key(&[1; 32]);
        let host = serde_json::to_string(host).unwrap();
        format!(
            r#"{{"endpoints":[{{"address":"203.0.113.1","port":80,"host":{host},"path":"/t","server_public_key":"{key}"}}]{extra}}}"#
        )
    }

    #[test]
    fn ipv6_comes_from_the_server_even_with_legacy_client_files() {
        assert!(parse(&json("a.example.com", ""), true).unwrap().ipv6);
        assert!(parse(&json("a.example.com", r#","ipv6":false"#), true).unwrap().ipv6);
        assert!(!parse(&json("a.example.com", r#","ipv6":true"#), false).unwrap().ipv6);
    }

    #[test]
    fn rejects_header_injection_and_typing_errors() {
        assert!(parse(&json("a.example.com\r\nX-Evil: 1", ""), false).is_err());
        assert!(parse(&json("a.example.com\n", ""), false).is_err());
        assert!(parse(&json("a.example.com", r#","window_kb":{"initial":2048,"max":1024}"#), false).is_err());
        let err = parse(&json("a.example.com", r#","keep_port":[1]"#), false).unwrap_err().to_string();
        assert!(err.contains("keep_port"), "{err}");
    }
}
