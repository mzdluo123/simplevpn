//! Signing in: generates the device key and trades username and password for a configuration.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tunnel_proto::{
    Bootstrap, Conn, Endpoint, Hello, Mode, Network, WindowBudget, WindowConfig,
    config::encode_key,
    conn::{INITIAL_WINDOW, OpenError},
    handshake::{Credentials, generate_keypair},
    messages::{DeviceSummary, EnrollRequest, EnrollResponse, MAX_BODY},
};
use zeroize::Zeroizing;

use crate::{
    Profile,
    dial::{clock_offset, shake_hands, timestamp},
    outer::OuterStream,
    outside::Outside,
    status::ErrorCode,
};

/// Leaves room for the server's password hashing queue.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub name: String,
    pub platform: String,
    /// Device to remove when the account is at its limit.
    #[serde(default)]
    pub replace: Option<String>,
}

#[derive(Debug, Clone, Serialize, thiserror::Error)]
#[error("{code:?}")]
#[serde(rename_all = "camelCase")]
pub struct LoginError {
    pub code: ErrorCode,
    /// For `DeviceLimit`: the devices to choose from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceSummary>,
    /// For `TooManyAttempts`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
}

impl From<ErrorCode> for LoginError {
    fn from(code: ErrorCode) -> Self {
        Self { code, devices: Vec::new(), retry_after: None }
    }
}

/// Opens an ENROLL connection. The password must not travel in the request, which could be
/// replayed and has no forward secrecy.
async fn open(endpoint: &Endpoint, key: &[u8; 32], outside: &Outside) -> Result<Conn<OuterStream>, OpenError> {
    let mut offset = 0;
    loop {
        let hello = Hello {
            mode: Mode::Enroll,
            network: Network::Other,
            keep: false,
            timestamp: timestamp(offset),
            target: None,
            early_data: Vec::new(),
        };
        let window =
            WindowConfig { initial: INITIAL_WINDOW, max: INITIAL_WINDOW, budget: WindowBudget::new(INITIAL_WINDOW) };
        let stream = outside.connect(endpoint).await.map_err(OpenError::Unsent)?;
        match shake_hands(stream, endpoint, Credentials::Device(key), &hello, window).await {
            Ok((conn, _)) => return Ok(conn),
            Err(OpenError::Refused { status: 404, date: Some(date) })
                if offset == 0 && clock_offset(date).abs() >= 2 =>
            {
                offset = clock_offset(date);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Registers this device. `password` is wiped from memory when the call returns.
pub async fn login(
    bootstrap: Bootstrap,
    username: String,
    password: Zeroizing<String>,
    device: DeviceInfo,
    outside: Outside,
) -> Result<Profile, LoginError> {
    let pair = generate_keypair().map_err(|_| ErrorCode::Internal)?;
    let private = Zeroizing::new(pair.private);
    let mut opened = None;
    for endpoint in &bootstrap.endpoints {
        match open(endpoint, &private, &outside).await {
            Ok(conn) => {
                opened = Some(conn);
                break;
            }
            Err(err) => log::warn!("sign-in connection failed: {err}"),
        }
    }
    let mut conn = opened.ok_or(ErrorCode::Unreachable)?;
    let request = EnrollRequest {
        username: username.clone(),
        password: password.as_str().to_owned(),
        device_name: device.name,
        platform: device.platform,
        replace_device: device.replace,
    };
    let body = Zeroizing::new(serde_json::to_vec(&request).map_err(|_| ErrorCode::Internal)?);
    drop((request, password));
    let answer = timeout(EXCHANGE_TIMEOUT, conn.exchange(&body, MAX_BODY))
        .await
        .map_err(|_| ErrorCode::Unreachable)?
        .map_err(|err| {
        log::warn!("sign-in exchange failed: {err}");
        ErrorCode::Unreachable
    })?;
    let _ = timeout(Duration::from_secs(1), conn.close()).await;
    match serde_json::from_slice(&answer).map_err(|_| ErrorCode::ServerError)? {
        EnrollResponse::Ok { device_id, config } => {
            config.validate().map_err(|_| ErrorCode::ServerError)?;
            Ok(Profile {
                username,
                device_id,
                private_key: Zeroizing::new(encode_key(&*private)),
                config: *config,
                previous: Vec::new(),
                bootstrap,
            })
        }
        EnrollResponse::BadCredentials => Err(ErrorCode::BadCredentials.into()),
        EnrollResponse::TooManyAttempts { retry_after } => {
            Err(LoginError { code: ErrorCode::TooManyAttempts, devices: Vec::new(), retry_after: Some(retry_after) })
        }
        EnrollResponse::DeviceLimit { devices } => {
            Err(LoginError { code: ErrorCode::DeviceLimit, devices, retry_after: None })
        }
        EnrollResponse::ServerError => Err(ErrorCode::ServerError.into()),
    }
}
