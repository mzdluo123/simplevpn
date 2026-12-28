//! Command line client for Linux and macOS. It drives the same core as the apps.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod client;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod system;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod system;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod up;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod uplink;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() -> std::process::ExitCode {
    client::main()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("the command line client supports Linux and macOS only");
}
