//! Command line client for Linux, macOS and Windows. It drives the same core as the apps.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod client;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod profiles;
#[cfg(windows)]
#[path = "windows.rs"]
mod system;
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

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() -> std::process::ExitCode {
    client::main()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() {
    eprintln!("the command line client supports Linux, macOS and Windows only");
}
