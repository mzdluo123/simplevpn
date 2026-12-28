//! The foreground client owns the same Wintun adapter and dynamic WFP rules as the service.

use std::{io, net::SocketAddr, sync::Arc};

use tokio::{
    signal::windows,
    sync::{Notify, oneshot},
    task::spawn_blocking,
};
use tunnel_core::EngineConfig;
pub use tunnel_winsvc::MTU;
use tunnel_winsvc::{Device, Interface, Tunnel};

use crate::client::{Error, Listener, Terminal};

pub fn bind(socket: &socket2::Socket, addr: SocketAddr, alias: &str) -> io::Result<()> {
    Interface::named(alias)?.bind(socket, addr)
}

pub async fn up(
    config: EngineConfig,
    terminal: Terminal,
    interface: Option<String>,
    nameserver: Option<SocketAddr>,
) -> Result<(), Error> {
    let interface = interface.as_deref().map(Interface::named).transpose()?;
    let mut interrupt = windows::ctrl_c()?;
    let mut cancel = windows::ctrl_break()?;
    let mut close = windows::ctrl_close()?;
    let device = spawn_blocking(Device::open).await?.map_err(|err| {
        format!("opening SimpleVPN: {err}. Run as administrator, put wintun.dll next to tunnel-cli.exe and disconnect any active SimpleVPN tunnel")
    })?;
    let failed = Arc::new(Notify::new());
    let listener = Box::new(Listener { terminal, failed: failed.clone() });
    let (lost, reader) = oneshot::channel();
    let mut tunnel = Tunnel::attach(config, listener, device, lost, interface, nameserver)
        .map_err(|err| format!("starting: {err:?}"))?;
    tunnel.set_power(Default::default(), false);
    log::info!("all traffic goes through SimpleVPN, press Ctrl-C to stop");
    let result = tokio::select! {
        _ = interrupt.recv() => Ok(()),
        _ = cancel.recv() => Ok(()),
        _ = close.recv() => Ok(()),
        _ = reader => Err("the Wintun packet reader stopped".into()),
        () = failed.notified() => Err("the server no longer accepts this device, sign in again".into()),
    };
    spawn_blocking(move || tunnel.stop()).await?;
    result
}
