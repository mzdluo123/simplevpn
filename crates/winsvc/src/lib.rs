//! Windows networking shared by the background service and the standalone CLI.
#![cfg(windows)]

mod device;
mod firewall;
mod host;
mod nrpt;
mod pipe;
mod service;
mod storage;
mod tunnel;
mod uplink;
mod win;

pub use device::{Device, MTU};
pub use service::main as service_main;
pub use storage::{protect, unprotect};
pub use tunnel::Tunnel;
pub use uplink::Interface;
