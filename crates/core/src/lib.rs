//! Client core shared by all platforms: terminates the device's TCP connections locally and
//! carries each over its own outer connection.
//!
//! Nothing here polls. While no packet, network event or server ping arrives, the only timers
//! are the bounded ones of operations in progress.

pub mod account;
mod dial;
mod dns;
pub mod engine;
#[cfg(unix)]
pub mod fd;
pub mod logbuf;
mod outer;
mod outside;
mod power;
pub mod probe;
pub mod profile;
mod stack;
#[cfg(all(test, target_os = "linux"))]
mod stack_lab;
pub mod status;
mod tcp;
mod udp;

pub use account::{DeviceInfo, LoginError, login};
pub use engine::{Engine, EngineConfig, Platform, logout};
pub use outside::{Nameservers, Outside, SocketHook};
pub use probe::ProbeResult;
pub use profile::Profile;
pub use stack::{DNS_ADDR, PacketSink};
pub use status::{ErrorCode, Status, TunnelState};
