//! Runs the tunnel for the whole computer: creates the interface, routes everything into it and
//! follows the network below.

use std::{io, net::SocketAddr, process::Command, sync::Arc, time::Duration};

use tokio::{
    signal::unix::{SignalKind, signal},
    sync::Notify,
};
use tunnel_core::{Engine, EngineConfig, Platform, Profile, Status, TunnelState, fd::FdDevice};

use crate::{
    client::{Error, Terminal},
    system::{self, MTU, System, Watch},
    uplink::Tracker,
};

/// Network changes come in bursts.
const DEBOUNCE: Duration = Duration::from_millis(500);

/// Runs a system tool. Some of them only report errors as text.
pub fn tool(name: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(name).args(args).output().map_err(|err| io::Error::other(format!("{name}: {err}")))?;
    if output.status.success() && output.stderr.is_empty() {
        return Ok(());
    }
    let message = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!("{name} {}: {}", args.join(" "), message.trim())))
}

/// Notices when the server no longer accepts this device.
struct Listener {
    terminal: Terminal,
    failed: Arc<Notify>,
}

impl Platform for Listener {
    fn on_status(&self, status: Status) {
        if status.state == TunnelState::Failed {
            self.failed.notify_one();
        }
        self.terminal.on_status(status);
    }

    fn save_profile(&self, profile: &Profile) {
        self.terminal.save_profile(profile);
    }
}

pub async fn up(
    config: EngineConfig,
    terminal: Terminal,
    interface: Option<String>,
    nameserver: Option<SocketAddr>,
) -> Result<(), Error> {
    // SAFETY: always succeeds.
    if unsafe { libc::geteuid() } != 0 {
        return Err("creating the interface needs root, run this with sudo".into());
    }
    // From here on a signal no longer ends the process, so that everything gets restored.
    let (mut interrupt, mut terminate, mut hangup) =
        (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?, signal(SignalKind::hangup())?);
    let mut watch = Watch::new()?;
    let (tun, name) = system::create_tun()?;
    let mut system = System::new(&name);
    let tracker = Tracker::new(interface, name.clone());
    tracker.refresh(&mut system)?;

    let failed = Arc::new(Notify::new());
    let listener = Arc::new(Listener { terminal, failed: failed.clone() });
    let device = FdDevice::new();
    let engine = Engine::start(config, listener, tracker.outside(nameserver), device.sink())
        .map_err(|err| format!("starting: {err:?}"))?;
    device.attach(tun, &engine, MTU)?;
    engine.set_network(tracker.network());
    system.redirect()?;
    log::info!("all traffic goes through {name}, press Ctrl-C to stop");

    let result = loop {
        tokio::select! {
            _ = interrupt.recv() => break Ok(()),
            _ = terminate.recv() => break Ok(()),
            _ = hangup.recv() => break Ok(()),
            () = failed.notified() => break Err("the server no longer accepts this device, sign in again".into()),
            changed = watch.changed() => {
                changed?;
                tokio::time::sleep(DEBOUNCE).await;
                if let Err(err) = system.keep_dns() {
                    log::warn!("setting the DNS server: {err}");
                }
                match tracker.refresh(&mut system) {
                    Ok(true) => engine.set_network(tracker.network()),
                    // The computer may have slept: drops connections that died meanwhile.
                    Ok(false) => engine.set_interactive(true),
                    Err(err) => log::warn!("reading the network: {err}"),
                }
            }
        }
    };
    // Before the interface goes, so that no query is lost in it.
    drop(system);
    engine.stop();
    device.detach();
    result
}
