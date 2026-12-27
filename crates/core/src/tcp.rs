use std::{io, sync::Arc, task::Context, task::Poll, time::Duration};

use tokio::{io::AsyncReadExt, time::timeout};
use tunnel_proto::{
    Mode, Welcome,
    handshake::MAX_EARLY_DATA,
    relay::{Hooks, RelayError, relay},
};

use crate::{
    dial::{Flow, Request},
    engine::Shared,
    power::SendGate,
    stack::AppStream,
};

/// Clients that speak first do so at once; for other protocols waiting only adds delay.
const EARLY_DATA_WAIT: Duration = Duration::from_millis(20);
/// How long an application waits while the tunnel recovers. An immediate RST would make it
/// retry in a loop.
const PATIENCE: Duration = Duration::from_secs(30);
/// Added to the keepalive interval before a silent connection is considered dead. The server
/// derives the interval from the longest idle time that worked, minus this margin.
const SILENCE_MARGIN: u64 = 10;

struct ClientHooks<'a> {
    shared: &'a Shared,
    gate: &'a Arc<SendGate>,
    flow: &'a Flow,
    keep: bool,
}

impl Hooks for ClientHooks<'_> {
    fn on_receive(&mut self, data: usize) {
        self.flow.touch();
        self.gate.note_activity();
        self.shared.status.add_rx(data);
    }

    fn on_send(&mut self, data: usize) -> io::Result<()> {
        // A middlebox has dropped the connection by now. Failing at once lets the application
        // reconnect instead of waiting for retransmissions to time out.
        if self.flow.is_stale() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.flow.touch();
        self.shared.status.add_tx(data);
        Ok(())
    }

    fn poll_send_permit(&mut self, cx: &mut Context<'_>, pending: usize) -> Poll<()> {
        if self.keep {
            self.gate.note_activity();
            return Poll::Ready(());
        }
        self.gate.poll_permit(cx, pending)
    }
}

pub(crate) fn silence_limit(welcome: Welcome, keep: bool) -> u64 {
    // The server's ping may be the next event on a kept connection, and may be a little late.
    let intervals = if keep { 2 } else { 1 };
    u64::from(welcome.ping_seconds) * intervals + SILENCE_MARGIN
}

pub(crate) async fn serve(shared: Arc<Shared>, mut app: AppStream) {
    let target = app.target();
    let mut early_data = Vec::with_capacity(MAX_EARLY_DATA);
    let read = (&mut app).take(MAX_EARLY_DATA as u64);
    tokio::pin!(read);
    if let Ok(Err(_)) = timeout(EARLY_DATA_WAIT, read.read_buf(&mut early_data)).await {
        return app.reset();
    }
    let keep = shared.keep.on_open(target, &shared.config().keep_ports);
    let sent = early_data.len();
    let request = Request { mode: Mode::Tcp, keep, target: Some(target.into()), early_data, repeatable: false };
    let mut opened = match shared.dialer.open(&request, PATIENCE).await {
        Ok(opened) => opened,
        Err(_) => return app.reset(),
    };
    drop(request);
    if app.is_closed() {
        return;
    }
    shared.status.add_tx(sent);
    let tracked = shared.dialer.track(silence_limit(opened.welcome, keep), &opened.epoch);
    let flow = &tracked.flow;
    let mut hooks = ClientHooks { shared: &shared, gate: &shared.gate, flow, keep };
    let result = tokio::select! {
        result = relay(&mut opened.conn, &mut app, &mut hooks) => result,
        () = flow.cancel.cancelled() => Err(RelayError::Aborted),
    };
    if let Err(err) = result {
        let idle = flow.idle();
        let idle_close = matches!(err, RelayError::Outer(_)) && idle >= u64::from(opened.welcome.ping_seconds) * 3 / 4;
        if !keep && idle_close && !opened.epoch.is_cancelled() {
            shared.keep.on_idle_close(target);
        }
        app.reset();
    }
}
