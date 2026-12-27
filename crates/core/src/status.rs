use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

use serde::Serialize;
use tunnel_proto::http::unix_now;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelState {
    SignedOut,
    Disconnected,
    Connecting,
    Connected,
    WaitingNetwork,
    Failed,
}

/// Stable identifiers; the interface translates them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadCredentials,
    TooManyAttempts,
    DeviceLimit,
    DeviceRevoked,
    Unreachable,
    NoNetwork,
    BadBootstrap,
    ServerError,
    UpdateRequired,
    NotSignedIn,
    Internal,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: TunnelState,
    pub error_code: Option<ErrorCode>,
    pub username: Option<String>,
    pub connected_at_ms: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

struct Current {
    state: TunnelState,
    error: Option<ErrorCode>,
    connected_at_ms: u64,
    /// The server asks for a newer app; reported while nothing worse is.
    outdated: bool,
}

type Listener = Box<dyn Fn(Status) + Send + Sync>;

/// Current state plus traffic counters. Listeners hear about state changes only, never traffic.
pub(crate) struct StatusHub {
    username: String,
    current: Mutex<Current>,
    rx: AtomicU64,
    tx: AtomicU64,
    listener: Listener,
}

impl StatusHub {
    pub fn new(username: String, listener: Listener) -> Self {
        let current = Current { state: TunnelState::Connecting, error: None, connected_at_ms: 0, outdated: false };
        Self { username, current: Mutex::new(current), rx: AtomicU64::new(0), tx: AtomicU64::new(0), listener }
    }

    pub fn add_rx(&self, bytes: usize) {
        self.rx.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn add_tx(&self, bytes: usize) {
        self.tx.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn set(&self, state: TunnelState, error: Option<ErrorCode>) {
        {
            let mut current = self.current.lock().unwrap();
            if current.state == state && current.error == error {
                return;
            }
            if state == TunnelState::Connected && current.connected_at_ms == 0 {
                current.connected_at_ms = unix_now() * 1000;
            }
            current.state = state;
            current.error = error;
        }
        (self.listener)(self.snapshot());
    }

    pub fn set_outdated(&self, outdated: bool) {
        if std::mem::replace(&mut self.current.lock().unwrap().outdated, outdated) != outdated {
            (self.listener)(self.snapshot());
        }
    }

    pub fn snapshot(&self) -> Status {
        let current = self.current.lock().unwrap();
        let outdated = current.outdated.then_some(ErrorCode::UpdateRequired);
        Status {
            state: current.state,
            error_code: current.error.or(outdated),
            username: Some(self.username.clone()),
            connected_at_ms: current.connected_at_ms,
            rx_bytes: self.rx.load(Ordering::Relaxed),
            tx_bytes: self.tx.load(Ordering::Relaxed),
        }
    }
}
