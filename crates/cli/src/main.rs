//! Command line client for Linux. It drives the same core as the apps, with standard input
//! standing in for the system layer's events.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the command line client supports Linux only");
}
