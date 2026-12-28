//! Windows service that owns the tunnel. The Flutter interface runs as a normal user and talks
//! to it over a named pipe, so the tunnel outlives the window.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    tunnel_winsvc::service_main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("the tunnel service supports Windows only");
}
