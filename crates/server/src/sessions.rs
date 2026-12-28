//! What the server does after the handshake, by mode.

use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, sleep_until, timeout},
};
use tunnel_proto::{
    Address, Conn, Host, Network,
    addr::{Records, encode_datagram},
    dns,
    messages::{ConfigRequest, ConfigResponse, EnrollRequest, EnrollResponse, MAX_BODY},
    relay::{Command, Hooks, RelayError, relay},
};
use zeroize::Zeroizing;

use crate::{
    Result,
    access::AccessPolicy,
    config::Socks5,
    db::{Enrolled, NewDevice},
    device::Device,
    keepalive::Member,
    server::Server,
    socks5::{self, Association},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_IDLE: Duration = Duration::from_secs(60);
const DNS_IDLE: Duration = Duration::from_secs(60);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_LIFETIME: Duration = Duration::from_secs(3600);
/// Finds targets that vanished without closing the connection.
const TARGET_KEEPALIVE: Duration = Duration::from_secs(600);
const MAX_ENROLL_BODY: usize = 8 * 1024;
const MAX_NAME: usize = 128;
/// Datagrams are dropped rather than queued behind more than this.
const MAX_UDP_BACKLOG: usize = 64 * 1024;

type Tunnel = Conn<TcpStream>;

async fn connect(addr: SocketAddr, proxy: Option<&Socks5>) -> io::Result<TcpStream> {
    match proxy {
        Some(proxy) => proxy.connect(addr).await,
        None => TcpStream::connect(addr).await,
    }
}

async fn connect_target(target: &Address, access: &AccessPolicy, proxy: Option<&Socks5>) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = match &target.host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        Host::Domain(name) => tokio::net::lookup_host((name.as_str(), target.port)).await?.collect(),
    };
    let mut last = io::Error::new(io::ErrorKind::PermissionDenied, "address not allowed");
    for addr in addresses.into_iter().filter(|addr| access.permits(addr.ip())) {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        // The proxy may be elsewhere and would not find the server's internal networks.
        match connect(addr, proxy.filter(|_| !access.is_internal(addr.ip()))).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last = err,
        }
    }
    Err(last)
}

struct ServerHooks<'a>(&'a Member);

impl Hooks for ServerHooks<'_> {
    fn on_receive(&mut self, data: usize) {
        self.0.touch();
        if data > 0 {
            self.0.on_device_data();
        }
    }

    fn on_send(&mut self, _data: usize) -> io::Result<()> {
        self.0.on_download();
        Ok(())
    }

    fn poll_command(&mut self, cx: &mut Context<'_>) -> Poll<Command> {
        self.0.slot.poll_command(cx)
    }
}

/// Returning without FIN makes the client reset the application's connection.
pub(crate) async fn tcp(
    conn: &mut Tunnel,
    target: &Address,
    early: &[u8],
    member: &Member,
    access: &AccessPolicy,
    proxy: Option<&Socks5>,
) -> io::Result<()> {
    let mut stream = timeout(CONNECT_TIMEOUT, connect_target(target, access, proxy)).await??;
    let socket = socket2::SockRef::from(&stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(TARGET_KEEPALIVE))?;
    let result = match stream.write_all(early).await {
        Ok(()) => relay(conn, &mut stream, &mut ServerHooks(member)).await,
        Err(err) => Err(RelayError::Local(err)),
    };
    if result.is_err() {
        // The target must not take a cut-off stream for a complete one either.
        let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    }
    match result {
        Ok(()) => Ok(()),
        // Closing an idle connection is not a failure.
        Err(RelayError::Aborted) => Ok(()),
        Err(RelayError::Outer(err) | RelayError::Local(err)) => Err(err),
    }
}

struct UdpSockets {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    /// Carries everything except internal networks if present.
    proxy: Option<Association>,
}

/// Sends every complete datagram in `records`. `false` means the client broke the protocol.
fn send_datagrams(records: &mut Records, sockets: &UdpSockets, access: &AccessPolicy, frame: &mut Vec<u8>) -> bool {
    while let Some(record) = records.next_record() {
        let Some((Address { host: Host::Ip(ip), port }, payload)) = Address::decode(record) else { return false };
        let ip = ip.to_canonical();
        if !access.permits(ip) {
            continue;
        }
        let target = SocketAddr::new(ip, port);
        // Datagrams may be lost anywhere, so errors need no reaction.
        if let Some(proxy) = &sockets.proxy
            && !access.is_internal(ip)
        {
            socks5::wrap_datagram(target, payload, frame);
            let _ = proxy.socket.try_send(frame);
        } else if let Some(socket) = if ip.is_ipv4() { Some(&sockets.v4) } else { sockets.v6.as_ref() } {
            let _ = socket.try_send_to(payload, target);
        }
    }
    true
}

fn receive_datagrams(socket: &UdpSocket, proxied: bool, conn: &mut Tunnel, frame: &mut Vec<u8>) -> io::Result<()> {
    thread_local! {
        static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 65536]);
    }
    BUFFER.with_borrow_mut(|buf| {
        // Bounded, so that a flood does not starve the other direction.
        for _ in 0..32 {
            let (len, from) = match socket.try_recv_from(buf) {
                Ok(received) => received,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                // ICMP errors of earlier datagrams surface here.
                Err(_) => continue,
            };
            let datagram = if proxied { socks5::unwrap_datagram(&buf[..len]) } else { Some((from, &buf[..len])) };
            let Some((from, payload)) = datagram else { continue };
            frame.clear();
            if conn.pending_out() <= MAX_UDP_BACKLOG && encode_datagram(from, payload, frame) {
                conn.try_queue(frame)?;
            }
        }
        Ok(())
    })
}

/// One public port per connection for all peers, as NAT traversal requires.
pub(crate) async fn udp(
    conn: &mut Tunnel,
    early: &[u8],
    access: &AccessPolicy,
    ipv6: bool,
    proxy: Option<&Socks5>,
) -> io::Result<()> {
    let mut sockets = UdpSockets {
        v4: UdpSocket::bind("0.0.0.0:0").await?,
        v6: if ipv6 { UdpSocket::bind("[::]:0").await.ok() } else { None },
        proxy: match proxy {
            Some(proxy) => timeout(CONNECT_TIMEOUT, proxy.associate()).await??,
            None => None,
        },
    };
    let mut records = Records::default();
    records.extend(early);
    let (mut received, mut frame) = (Vec::new(), Vec::new());
    // `try_send_to` drops the datagram unless readiness was seen before.
    sockets.v4.writable().await?;
    if let Some(v6) = &sockets.v6 {
        v6.writable().await?;
    }
    if let Some(proxy) = &sockets.proxy {
        proxy.socket.writable().await?;
    }
    let mut idle_at = Instant::now() + UDP_IDLE;
    loop {
        if !send_datagrams(&mut records, &sockets, access, &mut frame) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let UdpSockets { v4, v6, proxy } = &mut sockets;
        tokio::select! {
            more = conn.recv(&mut received) => {
                if !more? {
                    return Ok(());
                }
                records.extend(&received);
                received.clear();
            }
            ready = v4.readable() => {
                ready?;
                receive_datagrams(v4, false, conn, &mut frame)?;
            }
            ready = async { v6.as_ref().unwrap().readable().await }, if v6.is_some() => {
                ready?;
                receive_datagrams(v6.as_ref().unwrap(), false, conn, &mut frame)?;
            }
            ready = async { proxy.as_mut().unwrap().readable().await }, if proxy.is_some() => {
                ready?;
                receive_datagrams(&proxy.as_ref().unwrap().socket, true, conn, &mut frame)?;
            }
            () = sleep_until(idle_at) => return Ok(()),
        }
        idle_at = Instant::now() + UDP_IDLE;
    }
}

async fn read_some(stream: &mut Option<TcpStream>, buf: &mut Vec<u8>) -> io::Result<usize> {
    match stream {
        Some(stream) => stream.read_buf(buf).await,
        None => std::future::pending().await,
    }
}

fn frame_message(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

/// Connection to the resolver. It may close idle connections, so one is opened whenever a query
/// needs it.
struct Upstream<'a> {
    resolver: SocketAddr,
    proxy: Option<&'a Socks5>,
    stream: Option<TcpStream>,
    unanswered: usize,
}

impl Upstream<'_> {
    async fn send(&mut self, query: &[u8]) -> io::Result<()> {
        let stream = match &mut self.stream {
            Some(stream) => stream,
            none => {
                let stream = timeout(CONNECT_TIMEOUT, connect(self.resolver, self.proxy)).await??;
                stream.set_nodelay(true)?;
                none.insert(stream)
            }
        };
        stream.write_all(&frame_message(query)).await?;
        self.unanswered += 1;
        Ok(())
    }
}

/// DNS over TCP to the resolver. IPv6 addresses are only passed on for names without IPv4 ones.
pub(crate) async fn dns(
    conn: &mut Tunnel,
    early: &[u8],
    resolver: SocketAddr,
    ipv6: bool,
    proxy: Option<&Socks5>,
) -> io::Result<()> {
    let (mut queries, mut answers) = (Records::default(), Records::default());
    queries.extend(early);
    let (mut received, mut buf) = (Vec::new(), Vec::with_capacity(4096));
    let mut upstream = Upstream { resolver, proxy, stream: None, unanswered: 0 };
    // Queries that wait for the IPv4 addresses of their name. The lookup borrows the query's ID,
    // which the client keeps unique among its open queries.
    let mut waiting: HashMap<u16, Vec<u8>> = HashMap::new();
    loop {
        while let Some(query) = queries.next_record() {
            if !ipv6 && let Some(answer) = dns::aaaa_no_data(query) {
                conn.send_all(&frame_message(&answer)).await?;
                continue;
            }
            if let (Some(lookup), Some(id)) = (dns::ipv4_lookup(query), dns::id(query)) {
                upstream.send(&lookup).await?;
                waiting.insert(id, query.to_vec());
            } else {
                upstream.send(query).await?;
            }
        }
        tokio::select! {
            more = conn.recv(&mut received) => {
                if !more? {
                    return Ok(());
                }
                queries.extend(&received);
                received.clear();
            }
            len = read_some(&mut upstream.stream, &mut buf) => {
                if len? == 0 {
                    upstream.stream = None;
                    answers = Records::default();
                    if upstream.unanswered > 0 {
                        // The client repeats its open queries on a new connection.
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                    continue;
                }
                answers.extend(&buf);
                buf.clear();
                while let Some(answer) = answers.next_record() {
                    upstream.unanswered = upstream.unanswered.saturating_sub(1);
                    let Some(query) = dns::id(answer).and_then(|id| waiting.remove(&id)) else {
                        conn.send_all(&frame_message(answer)).await?;
                        continue;
                    };
                    match dns::no_data_if_ipv4(&query, answer) {
                        Some(answer) => conn.send_all(&frame_message(&answer)).await?,
                        None => upstream.send(&query).await?,
                    }
                }
            }
            () = tokio::time::sleep(DNS_IDLE) => return Ok(()),
        }
    }
}

/// Echoes everything and never sends on its own, so the client can measure idle timeouts.
pub(crate) async fn probe(conn: &mut Tunnel, early: Vec<u8>) -> io::Result<()> {
    let echo = async {
        let mut data = early;
        conn.send_all(&data).await?;
        data.clear();
        while conn.recv(&mut data).await? {
            conn.send_all(&data).await?;
            data.clear();
        }
        Ok(())
    };
    timeout(PROBE_LIFETIME, echo).await?
}

/// Sends the answer as one body and finishes the connection in order.
async fn answer<T: serde::Serialize>(conn: &mut Tunnel, body: &T) -> io::Result<()> {
    let body = serde_json::to_vec(body)?;
    let finish = async {
        conn.send_all(&body).await?;
        conn.queue_fin()?;
        conn.close().await
    };
    timeout(EXCHANGE_TIMEOUT, finish).await?
}

pub(crate) async fn enroll(server: &Arc<Server>, conn: &mut Tunnel, key: [u8; 32]) -> io::Result<()> {
    let body = Zeroizing::new(timeout(EXCHANGE_TIMEOUT, conn.recv_to_end(MAX_ENROLL_BODY)).await??);
    let Ok(request) = serde_json::from_slice::<EnrollRequest>(&body) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    drop(body);
    let response = sign_in(server, request, key).await.unwrap_or_else(|err| {
        log::error!("sign-in failed: {err}");
        EnrollResponse::ServerError
    });
    answer(conn, &response).await
}

fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect()
}

async fn sign_in(server: &Arc<Server>, request: EnrollRequest, key: [u8; 32]) -> Result<EnrollResponse> {
    let name = request.username.clone();
    if name.len() > MAX_NAME {
        return Ok(EnrollResponse::BadCredentials);
    }
    let user = server.registry.db().user(&name)?;
    let hash = user.as_ref().map(|user| user.password_hash.clone());
    match server.auth.check(&name, Zeroizing::new(request.password.clone()), hash).await {
        Err(wait) => {
            log::warn!("sign-in refused: too many attempts");
            return Ok(EnrollResponse::TooManyAttempts { retry_after: wait.as_secs() + 1 });
        }
        Ok(false) => {
            log::warn!("sign-in failed: wrong user name or password");
            return Ok(EnrollResponse::BadCredentials);
        }
        Ok(true) => {}
    }
    let user = user.ok_or("verified a user that does not exist")?;
    let config = server.registry.config().ok_or("no configuration published yet")?;
    let (device_name, platform) = (printable(&request.device_name), printable(&request.platform));
    let device = NewDevice {
        user_id: user.id,
        name: &device_name,
        platform: &platform,
        public_key: &key,
        replaces: request.replace_device.as_deref(),
    };
    let enrolled = server.registry.db().add_device(&device, user.max_devices)?;
    let Enrolled::Ok(device_id) = enrolled else {
        let devices = server.registry.db().devices_of(user.id)?;
        return Ok(EnrollResponse::DeviceLimit { devices });
    };
    server.registry.reload()?;
    log::info!("user {} signed in, device {device_id} added", printable(&name));
    Ok(EnrollResponse::Ok { device_id, config: Box::new((*config).clone()) })
}

pub(crate) async fn config(server: &Arc<Server>, conn: &mut Tunnel, early: Vec<u8>, device: &Device) -> io::Result<()> {
    let mut body = early;
    body.extend(timeout(EXCHANGE_TIMEOUT, conn.recv_to_end(MAX_BODY)).await??);
    let request = serde_json::from_slice::<ConfigRequest>(&body)?;
    let result = match request {
        ConfigRequest::Get { version } => Ok(match server.registry.config() {
            Some(config) if config.version != version => ConfigResponse::Config { config: Box::new((*config).clone()) },
            _ => ConfigResponse::Unchanged,
        }),
        ConfigRequest::ReportProbe { network, alive_seconds } => {
            save_measurement(server, device, network, alive_seconds)
        }
        ConfigRequest::Logout => server.registry.db().remove_device(&device.id).map(|_| ConfigResponse::Done),
    };
    let response = result.unwrap_or_else(|err| {
        log::error!("configuration request failed: {err}");
        ConfigResponse::ServerError
    });
    let sent = answer(conn, &response).await;
    if matches!(request, ConfigRequest::Logout) {
        // Afterwards, because this also closes the current connection.
        server.registry.reload().map_err(io::Error::other)?;
    }
    sent
}

fn save_measurement(server: &Server, device: &Device, network: Network, alive_seconds: u16) -> Result<ConfigResponse> {
    server.registry.db().save_measurement(&device.id, network, alive_seconds)?;
    server.registry.reload()?;
    log::info!("device {}: {network:?} connections survive {alive_seconds} idle seconds", device.id);
    Ok(ConfigResponse::Done)
}
