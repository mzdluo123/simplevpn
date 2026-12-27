//! Windows service that owns the tunnel. The Flutter interface runs as a normal user and talks
//! to it over a named pipe, so the tunnel outlives the window.

#[cfg(windows)]
mod device;
#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod host;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod storage;
#[cfg(windows)]
mod tunnel;
#[cfg(windows)]
mod uplink;
#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    service::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("the tunnel service supports Windows only");
}
