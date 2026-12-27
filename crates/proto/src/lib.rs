//! Wire protocol shared by the client core and the Linux server.
//!
//! One application connection maps to one outer TCP connection. The client sends an HTTP/1.1
//! Upgrade request whose `X-Tunnel` header carries Noise message 1; the server answers `101`
//! followed by Noise message 2. Everything after that is encrypted frames. For two minutes, further
//! connections use the keys of that handshake instead of performing their own.

pub mod addr;
pub mod config;
pub mod conn;
pub mod dns;
pub mod handshake;
pub mod http;
pub mod messages;
pub mod relay;

pub use addr::{Address, Host};
pub use config::{Bootstrap, ClientConfig, Endpoint};
pub use conn::{Conn, WindowBudget, WindowConfig};
pub use handshake::{Hello, Mode, Network, Welcome};
