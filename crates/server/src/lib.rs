//! Linux tunnel server: authenticates devices, connects to targets and keeps idle connections
//! alive.

#[cfg(not(target_os = "linux"))]
compile_error!("the server supports Linux only");

pub mod access;
pub mod auth;
mod brutal;
pub mod config;
pub mod db;
pub mod device;
pub mod keepalive;
pub mod publish;
pub mod registry;
mod resumption;
pub mod server;
mod sessions;
mod socks5;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T, E = Error> = std::result::Result<T, E>;
