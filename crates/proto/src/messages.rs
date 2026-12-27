//! JSON bodies carried in DATA frames by the ENROLL and CONFIG modes. FIN ends each body.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{ClientConfig, Network};

/// Upper bound for one JSON body in either direction.
pub const MAX_BODY: usize = 256 * 1024;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EnrollRequest {
    pub username: String,
    pub password: String,
    pub device_name: String,
    pub platform: String,
    /// Device to remove when the account is at its limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_device: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub id: String,
    pub name: String,
    pub platform: String,
    /// Unix seconds.
    pub created_at: u64,
    pub last_seen: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum EnrollResponse {
    Ok { device_id: String, config: Box<ClientConfig> },
    BadCredentials,
    TooManyAttempts { retry_after: u64 },
    DeviceLimit { devices: Vec<DeviceSummary> },
    ServerError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ConfigRequest {
    Get {
        version: u32,
    },
    /// Longest idle time a connection survived on this kind of network.
    ReportProbe {
        network: Network,
        alive_seconds: u16,
    },
    Logout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ConfigResponse {
    Config { config: Box<ClientConfig> },
    Unchanged,
    Done,
    ServerError,
}
