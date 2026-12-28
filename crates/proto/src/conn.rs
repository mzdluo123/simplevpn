//! Framed, encrypted connection with per-direction flow control.
//!
//! A frame is a 2-byte length followed by one Noise message holding a type byte and up to 16383
//! bytes of data. Each side starts with 64 KiB of credit; the receiver raises that at will by
//! returning more credit than was used, so window sizes need no negotiation.
//!
//! `Conn` is owned by one task. Control frames go to the write buffer without waiting, so two
//! peers can never block each other on a PONG.

use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::Instant,
};

use crate::{
    Endpoint, Hello, Welcome,
    handshake::{ClientHandshake, Credentials, HandshakeError, Session, StreamCipher},
    http,
};

pub const MAX_DATA: usize = 16383;
/// Credit both sides hold before any was returned.
pub const INITIAL_WINDOW: usize = 64 * 1024;
const TAG_LEN: usize = 16;
const LEN_PREFIX: usize = 2;
const MAX_MESSAGE: usize = 1 + MAX_DATA + TAG_LEN;
const CIPHER_BUF: usize = 64 * 1024;
/// No more data is queued once this much ciphertext waits for the socket.
const OUT_HIGH_WATER: usize = 64 * 1024;
const POOLED_BUFFERS: usize = 4;

const DATA: u8 = 0;
const PING: u8 = 1;
const PONG: u8 = 2;
const FIN: u8 = 3;

/// Buffers shared by all connections of a thread, so an idle connection owns none.
struct Scratch {
    cipher: Box<[u8]>,
    plain: Box<[u8]>,
}

thread_local! {
    static SCRATCH: Cell<Option<Scratch>> = const { Cell::new(None) };
    static POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn with_scratch<T>(f: impl FnOnce(&mut Scratch) -> T) -> T {
    let mut scratch = SCRATCH.take().unwrap_or_else(|| Scratch {
        cipher: vec![0; CIPHER_BUF].into_boxed_slice(),
        plain: vec![0; MAX_MESSAGE].into_boxed_slice(),
    });
    let result = f(&mut scratch);
    SCRATCH.set(Some(scratch));
    result
}

fn pooled() -> Vec<u8> {
    POOL.with_borrow_mut(|pool| pool.pop()).unwrap_or_default()
}

fn recycle(buf: &mut Vec<u8>) {
    if buf.capacity() == 0 {
        return;
    }
    let mut buf = std::mem::take(buf);
    buf.clear();
    if buf.capacity() <= 2 * OUT_HIGH_WATER {
        POOL.with_borrow_mut(|pool| {
            if pool.len() < POOLED_BUFFERS {
                pool.push(buf);
            }
        });
    }
}

/// Process-wide limit for receive windows.
#[derive(Debug)]
pub struct WindowBudget {
    limit: usize,
    used: AtomicUsize,
}

impl WindowBudget {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self { limit, used: AtomicUsize::new(0) })
    }

    fn reserve(&self, amount: usize) -> bool {
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(amount).filter(|total| *total <= self.limit)
            })
            .is_ok()
    }

    /// The first 64 KiB are granted by the protocol itself and cannot be refused.
    fn reserve_initial(&self) {
        self.used.fetch_add(INITIAL_WINDOW, Ordering::Relaxed);
    }

    fn release(&self, amount: usize) {
        self.used.fetch_sub(amount, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone)]
pub struct WindowConfig {
    pub initial: usize,
    pub max: usize,
    pub budget: Arc<WindowBudget>,
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The request never reached the server; repeating it is safe.
    #[error("connect: {0}")]
    Unsent(io::Error),
    /// The server refused; repeating is safe. `date` is the server's clock.
    #[error("server answered HTTP {status}")]
    Refused { status: u16, date: Option<u64> },
    /// The connection broke after the request was sent, so early data may have been delivered.
    #[error("no valid answer: {0}")]
    Unanswered(io::Error),
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
}

/// What a connection runs over.
pub trait Transport: AsyncRead + AsyncWrite + Unpin {
    /// Fewer than `missing` further bytes are of no use, so there is no need to wake up for them.
    fn expect(&mut self, _missing: usize) {}
}

impl Transport for TcpStream {}

pub struct Conn<S> {
    io: S,
    cipher: StreamCipher,
    /// Ciphertext of an incomplete frame.
    partial: Vec<u8>,
    /// `partial` still holds bytes that arrived with the handshake and were not parsed.
    unparsed: bool,
    out: Vec<u8>,
    out_pos: usize,
    /// `out` holds a frame that must not be delayed.
    urgent: bool,
    fin_sent: bool,
    fin_received: bool,
    eof: bool,

    send_credit: usize,
    /// What the peer may still send.
    recv_credit: usize,
    /// Consumed by the owner but not returned to the peer yet.
    ungranted: usize,
    window: usize,
    config: WindowConfig,
    rtt: Option<Duration>,
    /// Set at each grant: when it was sent, and how many bytes the peer could send without it.
    grant_mark: Option<(Instant, usize)>,

    /// Received by the async helpers but not handed out yet.
    stash: Vec<u8>,
}

impl<S> Drop for Conn<S> {
    fn drop(&mut self) {
        self.config.budget.release(self.window);
        recycle(&mut self.out);
        recycle(&mut self.partial);
    }
}

fn protocol_error(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

impl<S> Conn<S> {
    fn new(io: S, cipher: StreamCipher, rest: Vec<u8>, config: WindowConfig, rtt: Option<Duration>) -> Self {
        config.budget.reserve_initial();
        Self {
            io,
            cipher,
            unparsed: !rest.is_empty(),
            partial: rest,
            out: Vec::new(),
            out_pos: 0,
            urgent: false,
            fin_sent: false,
            fin_received: false,
            eof: false,
            send_credit: INITIAL_WINDOW,
            recv_credit: INITIAL_WINDOW,
            ungranted: 0,
            window: INITIAL_WINDOW,
            config,
            rtt,
            grant_mark: None,
            stash: Vec::new(),
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// The keys of this connection, with which others can be opened.
    pub fn session(&self) -> &Arc<Session> {
        self.cipher.session()
    }

    pub fn fin_sent(&self) -> bool {
        self.fin_sent
    }

    pub fn fin_received(&self) -> bool {
        self.fin_received
    }

    /// Ciphertext waiting to be written.
    pub fn pending_out(&self) -> usize {
        self.out.len() - self.out_pos
    }

    /// Whether the pending output contains a frame that must not be delayed.
    pub fn is_urgent(&self) -> bool {
        self.urgent
    }

    /// How many bytes can be queued right now.
    pub fn send_capacity(&self) -> usize {
        if self.fin_sent || self.pending_out() >= OUT_HIGH_WATER { 0 } else { self.send_credit }
    }

    /// Encrypts `plain[..len]`, whose first byte is the frame type, into the write buffer.
    fn seal(&mut self, plain: &[u8]) -> io::Result<()> {
        if self.out.capacity() == 0 {
            self.out = pooled();
        }
        let len = plain.len() + TAG_LEN;
        let start = self.out.len() + LEN_PREFIX;
        self.out.extend_from_slice(&(len as u16).to_be_bytes());
        self.out.resize(start + len, 0);
        self.cipher.seal(plain, &mut self.out[start..]).map_err(io::Error::other)?;
        Ok(())
    }

    fn control(&mut self, plain: &[u8]) -> io::Result<()> {
        self.urgent = true;
        self.seal(plain)
    }

    /// Asks the peer for a sign of life. Pointless while other output is pending.
    pub fn queue_ping(&mut self) -> io::Result<()> {
        if self.pending_out() == 0 && !self.fin_sent { self.control(&[PING]) } else { Ok(()) }
    }

    pub fn queue_fin(&mut self) -> io::Result<()> {
        if self.fin_sent {
            return Ok(());
        }
        self.fin_sent = true;
        self.seal(&[FIN])
    }

    /// Queues all of `data`, or nothing if it exceeds `send_capacity`.
    pub fn try_queue(&mut self, data: &[u8]) -> io::Result<bool> {
        if data.len() > self.send_capacity() {
            return Ok(false);
        }
        self.send_credit -= data.len();
        with_scratch(|scratch| {
            for chunk in data.chunks(MAX_DATA) {
                scratch.plain[0] = DATA;
                scratch.plain[1..=chunk.len()].copy_from_slice(chunk);
                self.seal(&scratch.plain[..=chunk.len()])?;
            }
            Ok(true)
        })
    }

    /// Reads once from `src` straight into a new frame. `Ok(0)` means end of stream. Must only be
    /// called while `send_capacity` is positive.
    pub fn poll_fill<R: AsyncRead + Unpin>(&mut self, cx: &mut Context<'_>, src: &mut R) -> Poll<io::Result<usize>> {
        let limit = self.send_capacity().min(MAX_DATA);
        debug_assert!(limit > 0);
        with_scratch(|scratch| {
            let mut buf = ReadBuf::new(&mut scratch.plain[1..=limit]);
            ready!(Pin::new(src).poll_read(cx, &mut buf))?;
            let len = buf.filled().len();
            if len > 0 {
                scratch.plain[0] = DATA;
                self.send_credit -= len;
                self.seal(&scratch.plain[..=len])?;
            }
            Poll::Ready(Ok(len))
        })
    }

    /// Reports that the owner passed on `len` received bytes, and returns credit in batches.
    pub fn consumed(&mut self, len: usize) -> io::Result<()> {
        self.ungranted += len;
        // The first grant is raised to the configured window; by then the radio is awake anyway.
        if self.window < self.config.initial && self.config.budget.reserve(self.config.initial - self.window) {
            self.ungranted += self.config.initial - self.window;
            self.window = self.config.initial;
        }
        if self.ungranted >= self.window / 4 && !self.fin_received { self.grant() } else { Ok(()) }
    }

    fn grant(&mut self) -> io::Result<()> {
        let amount = std::mem::take(&mut self.ungranted);
        if self.grant_mark.is_none() && self.window < self.config.max {
            self.grant_mark = Some((Instant::now(), self.recv_credit));
        }
        self.recv_credit += amount;
        let [a, b, c, d] = (amount as u32).to_be_bytes();
        self.control(&[PONG, a, b, c, d])
    }

    /// Doubles the window when the peer evidently waits for credit: bytes that only the last
    /// grant permitted arrive about one round trip after it, and the owner keeps up.
    fn adapt_window(&mut self, received: usize) {
        let Some((at, before)) = &mut self.grant_mark else { return };
        if *before >= received {
            *before -= received;
            return;
        }
        let elapsed = at.elapsed();
        self.grant_mark = None;
        let Some(rtt) = self.rtt else { return };
        let buffered = self.window.saturating_sub(self.recv_credit + self.ungranted);
        let target = (self.window * 2).min(self.config.max);
        if elapsed <= rtt * 3 / 2 && buffered < self.window / 4 && self.config.budget.reserve(target - self.window) {
            self.ungranted += target - self.window;
            self.window = target;
        }
    }

    fn on_frame(&mut self, plain: &[u8], sink: &mut impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        match plain {
            [DATA, data @ ..] => {
                if self.fin_received {
                    return Err(protocol_error("data after FIN"));
                }
                self.recv_credit =
                    self.recv_credit.checked_sub(data.len()).ok_or_else(|| protocol_error("window exceeded"))?;
                self.adapt_window(data.len());
                sink(data)
            }
            [PING] => {
                if self.pending_out() == 0 && !self.fin_sent {
                    self.control(&[PONG])
                } else {
                    // Pending output answers just as well, but must go out now.
                    self.urgent = true;
                    Ok(())
                }
            }
            [PONG] => Ok(()),
            [PONG, a, b, c, d] => {
                let amount = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
                self.send_credit = self
                    .send_credit
                    .checked_add(amount)
                    .filter(|credit| *credit <= u32::MAX as usize)
                    .ok_or_else(|| protocol_error("credit overflow"))?;
                Ok(())
            }
            [FIN] if !self.fin_received => {
                self.fin_received = true;
                Ok(())
            }
            _ => Err(protocol_error("unknown frame")),
        }
    }

    /// Handles all complete frames in `cipher` and returns the number of bytes used.
    fn parse(
        &mut self,
        cipher: &[u8],
        plain: &mut [u8],
        sink: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<usize> {
        let mut at = 0;
        while let Some(prefix) = cipher[at..].first_chunk::<LEN_PREFIX>() {
            let len = u16::from_be_bytes(*prefix) as usize;
            if !(1 + TAG_LEN..=MAX_MESSAGE).contains(&len) {
                return Err(protocol_error("bad frame length"));
            }
            let start = at + LEN_PREFIX;
            let Some(message) = cipher.get(start..start + len) else { break };
            let size = self.cipher.open(message, plain).map_err(|_| protocol_error("frame authentication failed"))?;
            self.on_frame(&plain[..size], sink)?;
            at = start + len;
        }
        Ok(at)
    }
}

impl<S: Transport> Conn<S> {
    /// Client side of the handshake on a connected stream.
    pub async fn open(
        mut io: S,
        endpoint: &Endpoint,
        credentials: Credentials<'_>,
        hello: &Hello,
        window: WindowConfig,
    ) -> Result<(Self, Welcome), OpenError> {
        let server_public = endpoint.public_key().ok_or(HandshakeError::Malformed)?;
        let (handshake, message1) = ClientHandshake::start(credentials, &server_public, hello)?;
        let started = Instant::now();
        io.write_all(http::request(endpoint, &message1).as_bytes()).await.map_err(OpenError::Unanswered)?;
        let mut response = http::read_response(&mut io).await.map_err(OpenError::Unanswered)?;
        let rtt = started.elapsed();
        if response.status != 101 {
            return Err(OpenError::Refused { status: response.status, date: response.date });
        }
        let mut message2 = response.rest;
        while message2.len() < handshake.answer_len() {
            if io.read_buf(&mut message2).await.map_err(OpenError::Unanswered)? == 0 {
                return Err(OpenError::Unanswered(io::ErrorKind::UnexpectedEof.into()));
            }
        }
        response.rest = message2.split_off(handshake.answer_len());
        let (cipher, welcome) = handshake.finish(&message2)?;
        Ok((Self::new(io, cipher, response.rest, window, Some(rtt)), welcome))
    }

    /// Server side: sends the answer to an accepted message 1. `rest` is what followed the request.
    pub async fn accept(
        mut io: S,
        (cipher, message2): (StreamCipher, Vec<u8>),
        rest: Vec<u8>,
        window: WindowConfig,
    ) -> io::Result<Self> {
        let mut answer = Vec::with_capacity(http::SWITCHING_PROTOCOLS.len() + message2.len());
        answer.extend_from_slice(http::SWITCHING_PROTOCOLS.as_bytes());
        answer.extend_from_slice(&message2);
        io.write_all(&answer).await?;
        Ok(Self::new(io, cipher, rest, window, None))
    }

    /// Reads once from the socket and handles every complete frame; `sink` receives the data.
    /// Returns the number of bytes read. The connection must always be read, or a middlebox may
    /// drop it as stalled; the window bounds what `sink` has to hold.
    ///
    /// End of stream is an error unless both sides sent FIN.
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        mut sink: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> Poll<io::Result<usize>> {
        if self.eof {
            return Poll::Ready(Ok(0));
        }
        with_scratch(|scratch| {
            let kept = self.partial.len();
            if self.unparsed {
                self.unparsed = false;
                let rest = std::mem::take(&mut self.partial);
                let used = self.parse(&rest, &mut scratch.plain, &mut sink)?;
                self.partial.extend_from_slice(&rest[used..]);
                return Poll::Ready(Ok(rest.len()));
            }
            let mut buf = ReadBuf::new(&mut scratch.cipher[kept..]);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
            let len = buf.filled().len();
            if len == 0 {
                self.eof = true;
                return Poll::Ready(if self.fin_received && self.fin_sent {
                    Ok(0)
                } else {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed without FIN"))
                });
            }
            scratch.cipher[..kept].copy_from_slice(&self.partial);
            self.partial.clear();
            let total = kept + len;
            let used = self.parse(&scratch.cipher[..total], &mut scratch.plain, &mut sink)?;
            if used < total {
                if self.partial.capacity() == 0 {
                    self.partial = pooled();
                }
                self.partial.extend_from_slice(&scratch.cipher[used..total]);
                if let Some(prefix) = self.partial.first_chunk::<LEN_PREFIX>() {
                    let frame = LEN_PREFIX + u16::from_be_bytes(*prefix) as usize;
                    self.io.expect(frame - self.partial.len());
                }
            } else {
                recycle(&mut self.partial);
            }
            Poll::Ready(Ok(len))
        })
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let len = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]))?;
            if len == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += len;
        }
        if self.out_pos > 0 {
            self.out_pos = 0;
            self.urgent = false;
            recycle(&mut self.out);
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    /// Finishes a connection on which both sides sent FIN: closes the write side first and then
    /// reads to the end, because closing with unread data would send RST and lose the tail.
    pub async fn close(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_flush(cx)).await?;
        self.io.shutdown().await?;
        while poll_fn(|cx| self.poll_read(cx, |_| Ok(()))).await? > 0 {}
        Ok(())
    }

    fn poll_stash(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut stash = std::mem::take(&mut self.stash);
        let result = self.poll_read(cx, |data| {
            stash.extend_from_slice(data);
            Ok(())
        });
        self.stash = stash;
        result
    }

    /// Appends received data to `buf`; `false` means the peer finished. Also writes pending
    /// output. Cancel-safe.
    pub async fn recv(&mut self, buf: &mut Vec<u8>) -> io::Result<bool> {
        poll_fn(|cx| {
            loop {
                if let Poll::Ready(result) = self.poll_flush(cx) {
                    result?;
                }
                if !self.stash.is_empty() {
                    let len = self.stash.len();
                    buf.append(&mut self.stash);
                    self.stash = Vec::new();
                    self.consumed(len)?;
                    // A grant may just have been queued.
                    let _ = self.poll_flush(cx)?;
                    return Poll::Ready(Ok(true));
                }
                if self.fin_received {
                    return Poll::Ready(Ok(false));
                }
                ready!(self.poll_stash(cx))?;
            }
        })
        .await
    }

    /// Sends all of `data`, waiting for credit as needed.
    pub async fn send_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        poll_fn(|cx| {
            loop {
                let len = data.len().min(self.send_capacity()).min(MAX_DATA);
                if len > 0 {
                    self.try_queue(&data[..len])?;
                    data = &data[len..];
                    continue;
                }
                let flushed = self.poll_flush(cx)?;
                if data.is_empty() {
                    return flushed.map(Ok);
                }
                if self.send_capacity() == 0 && self.poll_stash(cx)?.is_pending() {
                    return Poll::Pending;
                }
            }
        })
        .await
    }

    /// Sends one message and FIN, then collects the answer up to the peer's FIN.
    pub async fn exchange(&mut self, body: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        self.send_all(body).await?;
        self.queue_fin()?;
        self.recv_to_end(limit).await
    }

    pub async fn recv_to_end(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        while self.recv(&mut body).await? {
            if body.len() > limit {
                return Err(protocol_error("message too large"));
            }
        }
        Ok(body)
    }
}
