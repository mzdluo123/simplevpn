//! Carries all queries sent to the virtual resolver over one shared outer connection.

use std::{collections::HashMap, future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::{Instant, sleep_until, timeout},
};
use tunnel_proto::{Mode, addr::Records, dns, handshake::MAX_EARLY_DATA};

use crate::{
    dial::{DialError, Opened, Request},
    engine::Shared,
    stack::{AppStream, UdpOutput},
};

const IDLE_CLOSE: Duration = Duration::from_secs(30);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PENDING: usize = 1024;
const TCP_IDLE: Duration = Duration::from_secs(30);

pub(crate) enum Reply {
    Udp { app: SocketAddr, resolver: SocketAddr },
    Tcp(oneshot::Sender<Vec<u8>>),
}

pub(crate) struct Query {
    pub message: Vec<u8>,
    pub reply: Reply,
}

struct Pending {
    original_id: u16,
    query: Query,
    deadline: Instant,
    resent: bool,
}

type Opening = Pin<Box<dyn Future<Output = Result<Opened, DialError>> + Send>>;

struct Service {
    shared: Arc<Shared>,
    output: UdpOutput,
    pending: HashMap<u16, Pending>,
    next_id: u16,
    conn: Option<Opened>,
    opening: Option<Opening>,
    /// Queries that travelled with the opening request.
    early: Vec<u16>,
    last_used: Instant,
}

fn framed(message: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
}

pub(crate) async fn run(shared: Arc<Shared>, output: UdpOutput, mut queries: mpsc::Receiver<Query>) {
    let mut service = Service {
        shared,
        output,
        pending: HashMap::new(),
        next_id: getrandom::u32().unwrap_or(0) as u16,
        conn: None,
        opening: None,
        early: Vec::new(),
        last_used: Instant::now(),
    };
    let mut records = Records::default();
    let mut received = Vec::new();
    loop {
        let wake_at = service.next_deadline();
        tokio::select! {
            query = queries.recv() => {
                let Some(query) = query else { return };
                service.on_query(query);
            }
            result = async { service.opening.as_mut().unwrap().await }, if service.opening.is_some() => {
                service.opening = None;
                service.on_opened(result);
                records = Records::default();
            }
            alive = receive(&mut service.conn, &mut received), if service.conn.is_some() => {
                if !alive {
                    service.on_lost();
                    continue;
                }
                service.shared.gate.note_activity();
                records.extend(&received);
                received.clear();
                while let Some(answer) = records.next_record() {
                    service.on_answer(answer);
                }
            }
            () = sleep_until(wake_at.unwrap_or_else(Instant::now)), if wake_at.is_some() => service.on_timer(),
        }
    }
}

async fn receive(conn: &mut Option<Opened>, buf: &mut Vec<u8>) -> bool {
    let Some(opened) = conn else { return false };
    tokio::select! {
        () = opened.epoch.cancelled() => false,
        result = opened.conn.recv(buf) => matches!(result, Ok(true)),
    }
}

impl Service {
    fn next_deadline(&self) -> Option<Instant> {
        let query = self.pending.values().map(|pending| pending.deadline).min();
        query.or(self.conn.is_some().then(|| self.last_used + IDLE_CLOSE))
    }

    fn on_query(&mut self, mut query: Query) {
        if !dns::is_query(&query.message) {
            return;
        }
        if !self.shared.config().ipv6
            && let Some(answer) = dns::aaaa_no_data(&query.message)
        {
            return self.reply(query, answer);
        }
        if self.pending.len() >= MAX_PENDING {
            return;
        }
        while self.pending.contains_key(&self.next_id) {
            self.next_id = self.next_id.wrapping_add(1);
        }
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        let original_id = dns::id(&query.message).unwrap_or_default();
        dns::set_id(&mut query.message, id);
        if dns::is_address_query(&query.message) {
            self.shared.dialer.expect_connection();
        }
        self.last_used = Instant::now();
        self.shared.status.add_tx(query.message.len());
        self.pending
            .insert(id, Pending { original_id, query, deadline: Instant::now() + QUERY_TIMEOUT, resent: false });
        if self.conn.is_some() {
            self.send(&[id]);
        } else if self.opening.is_none() {
            self.open();
        }
    }

    /// Opens the shared connection; queries that fit travel with the request.
    fn open(&mut self) {
        let mut early_data = Vec::new();
        self.early.clear();
        for (id, pending) in &self.pending {
            if early_data.len() + 2 + pending.query.message.len() <= MAX_EARLY_DATA {
                framed(&pending.query.message, &mut early_data);
                self.early.push(*id);
            }
        }
        let request = Request::control(Mode::Dns, early_data);
        let shared = self.shared.clone();
        self.opening = Some(Box::pin(async move { shared.dialer.open(&request, QUERY_TIMEOUT).await }));
    }

    fn on_opened(&mut self, result: Result<Opened, DialError>) {
        match result {
            Ok(opened) => {
                self.conn = Some(opened);
                self.last_used = Instant::now();
                let early = std::mem::take(&mut self.early);
                let rest: Vec<u16> = self.pending.keys().filter(|id| !early.contains(id)).copied().collect();
                self.send(&rest);
            }
            Err(_) => self.on_lost(),
        }
    }

    fn send(&mut self, ids: &[u16]) {
        let Some(opened) = &mut self.conn else { return };
        let mut frame = Vec::new();
        for pending in ids.iter().filter_map(|id| self.pending.get(id)) {
            framed(&pending.query.message, &mut frame);
        }
        if !matches!(opened.conn.try_queue(&frame), Ok(true)) {
            self.on_lost();
        }
        self.shared.gate.note_activity();
    }

    /// Repeats unanswered queries once on a new connection.
    fn on_lost(&mut self) {
        self.conn = None;
        self.pending.retain(|_, pending| !std::mem::replace(&mut pending.resent, true));
        if !self.pending.is_empty() {
            self.open();
        }
    }

    fn on_timer(&mut self) {
        let now = Instant::now();
        self.pending.retain(|_, pending| pending.deadline > now);
        if self.pending.is_empty()
            && self.last_used + IDLE_CLOSE <= now
            && let Some(Opened { mut conn, .. }) = self.conn.take()
        {
            // In order, so that the server does not count a failure.
            tokio::spawn(async move {
                if conn.queue_fin().is_ok() {
                    let _ = timeout(CLOSE_TIMEOUT, conn.close()).await;
                }
            });
        }
    }

    fn on_answer(&mut self, answer: &[u8]) {
        self.last_used = Instant::now();
        self.shared.status.add_rx(answer.len());
        let Some(pending) = dns::id(answer).and_then(|id| self.pending.remove(&id)) else { return };
        let mut answer = answer.to_vec();
        dns::set_id(&mut answer, pending.original_id);
        self.reply(pending.query, answer);
    }

    fn reply(&self, query: Query, answer: Vec<u8>) {
        match query.reply {
            Reply::Udp { app, resolver } => {
                if answer.len() > dns::udp_limit(&query.message) {
                    self.output.send(resolver, app, &dns::truncate(&answer));
                } else {
                    self.output.send(resolver, app, &answer);
                }
            }
            Reply::Tcp(reply) => {
                let _ = reply.send(answer);
            }
        }
    }
}

/// Serves DNS over TCP on the virtual resolver.
pub(crate) async fn serve_tcp(mut app: AppStream, queries: mpsc::Sender<Query>) {
    let mut records = Records::default();
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        match timeout(TCP_IDLE, app.read_buf(&mut buf)).await {
            Ok(Ok(1..)) => records.extend(&buf),
            Ok(Err(_)) => return app.reset(),
            Ok(Ok(0)) | Err(_) => return,
        }
        while let Some(message) = records.next_record() {
            let (tx, rx) = oneshot::channel();
            if queries.send(Query { message: message.to_vec(), reply: Reply::Tcp(tx) }).await.is_err() {
                return;
            }
            let Ok(answer) = rx.await else { return app.reset() };
            let mut frame = Vec::with_capacity(answer.len() + 2);
            framed(&answer, &mut frame);
            if app.write_all(&frame).await.is_err() {
                return;
            }
        }
    }
}
