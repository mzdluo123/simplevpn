//! One outer connection per local UDP port. The server keeps one public port for each, so peers
//! see a stable address.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::sync::mpsc;
use tunnel_proto::{
    Address, Host, Mode,
    addr::{Records, encode_datagram},
    handshake::MAX_EARLY_DATA,
};

use crate::{dial::Request, engine::Shared, stack::Datagram, stack::UdpOutput};

const QUEUE: usize = 64;
const MAX_FLOWS: usize = 512;
const PATIENCE: Duration = Duration::from_secs(10);
/// Datagrams are dropped rather than queued behind more than this; late voice is useless.
const MAX_BACKLOG: usize = 32 * 1024;

#[derive(Default)]
pub(crate) struct UdpFlows(HashMap<SocketAddr, mpsc::Sender<Datagram>>);

impl UdpFlows {
    pub fn dispatch(&mut self, shared: &Arc<Shared>, output: &UdpOutput, datagram: Datagram) {
        let datagram = match self.0.get(&datagram.src) {
            None => datagram,
            Some(flow) => match flow.try_send(datagram) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(datagram)) => datagram,
            },
        };
        if self.0.len() >= MAX_FLOWS {
            self.0.retain(|_, flow| !flow.is_closed());
            if self.0.len() >= MAX_FLOWS {
                return;
            }
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        self.0.insert(datagram.src, tx);
        tokio::spawn(run(shared.clone(), output.clone(), datagram, rx));
    }
}

async fn run(shared: Arc<Shared>, output: UdpOutput, first: Datagram, mut rx: mpsc::Receiver<Datagram>) {
    let app = first.src;
    let mut frame = Vec::new();
    if !encode_datagram(first.dst, &first.payload, &mut frame) {
        return;
    }
    let early = if frame.len() <= MAX_EARLY_DATA { std::mem::take(&mut frame) } else { Vec::new() };
    let request = Request { mode: Mode::Udp, keep: false, target: None, early_data: early, repeatable: true };
    let Ok(mut opened) = shared.dialer.open(&request, PATIENCE).await else { return };
    shared.status.add_tx(first.payload.len());
    let conn = &mut opened.conn;
    if !frame.is_empty() && conn.try_queue(&frame).is_err() {
        return;
    }
    let mut records = Records::default();
    let mut received = Vec::new();
    loop {
        tokio::select! {
            () = opened.epoch.cancelled() => return,
            datagram = rx.recv() => {
                let Some(datagram) = datagram else { return };
                frame.clear();
                if conn.pending_out() > MAX_BACKLOG || !encode_datagram(datagram.dst, &datagram.payload, &mut frame) {
                    continue;
                }
                // The datagram leaves with the next `recv`, which flushes first.
                match conn.try_queue(&frame) {
                    Ok(true) => shared.status.add_tx(datagram.payload.len()),
                    Ok(false) => {}
                    Err(_) => return,
                }
                shared.gate.note_activity();
            }
            // The server ends the connection after 60 idle seconds, so no timer is needed here.
            result = conn.recv(&mut received) => {
                if !matches!(result, Ok(true)) {
                    return;
                }
                shared.gate.note_activity();
                records.extend(&received);
                received.clear();
                while let Some(record) = records.next_record() {
                    let Some((Address { host: Host::Ip(ip), port }, payload)) = Address::decode(record) else { return };
                    shared.status.add_rx(payload.len());
                    output.send(SocketAddr::new(ip, port), app, payload);
                }
            }
        }
    }
}
