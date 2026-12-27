use serde::{Deserialize, Serialize};
use tunnel_proto::{Bootstrap, ClientConfig, Endpoint, config::decode_key};
use zeroize::Zeroizing;

/// Everything a signed-in device keeps. The system layer stores it encrypted, because it
/// contains the device's private key.
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub username: String,
    pub device_id: String,
    pub private_key: Zeroizing<String>,
    pub config: ClientConfig,
    /// Endpoints of the configuration before `config`, used when `config` stops working.
    #[serde(default)]
    pub previous: Vec<Endpoint>,
    pub bootstrap: Bootstrap,
}

impl Profile {
    pub fn key(&self) -> Option<Zeroizing<[u8; 32]>> {
        decode_key(&self.private_key).map(Zeroizing::new)
    }

    /// Endpoints in the order they are tried.
    pub fn candidates(&self) -> Vec<Endpoint> {
        let mut all: Vec<Endpoint> = Vec::new();
        for endpoint in self.config.endpoints.iter().chain(&self.previous).chain(&self.bootstrap.endpoints) {
            if !all.contains(endpoint) {
                all.push(endpoint.clone());
            }
        }
        all
    }
}
