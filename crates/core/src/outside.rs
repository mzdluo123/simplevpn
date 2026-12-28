//! The way to the server without the tunnel: opens outer sockets and finds the server's address.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};
use tunnel_proto::{Endpoint, dns};

/// Called before each outer socket connects, to keep it out of the tunnel.
pub type SocketHook = Arc<dyn Fn(&socket2::Socket, SocketAddr) -> io::Result<()> + Send + Sync>;
/// Returns the DNS servers of the current network. Must not block for long.
pub type Nameservers = Arc<dyn Fn() -> Vec<SocketAddr> + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Leaves time to try the old address afterwards.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
const NAMESERVER_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_ADDRESSES: usize = 4;
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNACKED_TIMEOUT: Duration = Duration::from_secs(30);

struct Known {
    addresses: Vec<IpAddr>,
    /// Look the name up again, but fall back to these addresses.
    doubtful: bool,
}

pub struct Outside {
    hook: SocketHook,
    nameservers: Option<Nameservers>,
    /// Addresses are kept for as long as they work, whatever their TTL: every application
    /// connection opens an outer one, and none should wait for a lookup.
    known: Mutex<HashMap<String, Known>>,
    /// Held during a lookup, so that parallel connections share it.
    looking_up: tokio::sync::Mutex<()>,
}

impl Outside {
    /// Looks names up through the system, which must not send these queries into the tunnel.
    pub fn new(hook: SocketHook) -> Self {
        Self { hook, nameservers: None, known: Mutex::default(), looking_up: tokio::sync::Mutex::default() }
    }

    /// Asks `nameservers` directly, for systems whose resolver only uses the tunnel while it is up.
    pub fn with_nameservers(hook: SocketHook, nameservers: Nameservers) -> Self {
        Self { nameservers: Some(nameservers), ..Self::new(hook) }
    }

    /// Opens one TCP connection to the endpoint.
    pub(crate) async fn connect(&self, endpoint: &Endpoint) -> io::Result<TcpStream> {
        if let Some(addr) = endpoint.socket_addr() {
            return self.connect_to(addr, CONNECT_TIMEOUT).await;
        }
        let addresses = self.addresses(&endpoint.address).await?;
        let patience = CONNECT_TIMEOUT / addresses.len() as u32;
        let mut failure = io::ErrorKind::NotFound.into();
        for ip in addresses {
            match self.connect_to(SocketAddr::new(ip, endpoint.port), patience).await {
                Ok(stream) => return Ok(stream),
                Err(err) => failure = err,
            }
        }
        self.doubt(&endpoint.address);
        Err(failure)
    }

    /// After a failure the name may point elsewhere.
    pub(crate) fn doubt(&self, name: &str) {
        if let Some(known) = self.known.lock().unwrap().get_mut(name) {
            known.doubtful = true;
        }
    }

    /// Another network may have other addresses for the same names.
    pub(crate) fn doubt_all(&self) {
        self.known.lock().unwrap().values_mut().for_each(|known| known.doubtful = true);
    }

    async fn connect_to(&self, addr: SocketAddr, patience: Duration) -> io::Result<TcpStream> {
        let socket = self.socket(addr, socket2::Type::STREAM)?;
        socket.set_tcp_nodelay(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        socket.set_tcp_user_timeout(Some(UNACKED_TIMEOUT))?;
        timeout(patience, TcpSocket::from_std_stream(socket.into()).connect(addr)).await?
    }

    fn socket(&self, addr: SocketAddr, kind: socket2::Type) -> io::Result<socket2::Socket> {
        let socket = socket2::Socket::new(socket2::Domain::for_address(addr), kind, None)?;
        socket.set_nonblocking(true)?;
        (self.hook)(&socket, addr)?;
        Ok(socket)
    }

    fn known(&self, name: &str, accept_doubtful: bool) -> Option<Vec<IpAddr>> {
        let known = self.known.lock().unwrap();
        known.get(name).filter(|known| accept_doubtful || !known.doubtful).map(|known| known.addresses.clone())
    }

    /// Never returns an empty list.
    async fn addresses(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        if let Some(addresses) = self.known(name, false) {
            return Ok(addresses);
        }
        let _guard = self.looking_up.lock().await;
        if let Some(addresses) = self.known(name, false) {
            return Ok(addresses);
        }
        let failure = match timeout(LOOKUP_TIMEOUT, self.look_up(name)).await {
            Ok(Ok(mut addresses)) if !addresses.is_empty() => {
                addresses.truncate(MAX_ADDRESSES);
                let known = Known { addresses: addresses.clone(), doubtful: false };
                self.known.lock().unwrap().insert(name.to_owned(), known);
                return Ok(addresses);
            }
            Ok(Ok(_)) => io::ErrorKind::NotFound.into(),
            Ok(Err(err)) => err,
            Err(_) => io::ErrorKind::TimedOut.into(),
        };
        log::warn!("looking up the server failed: {failure}");
        self.known(name, true).ok_or(failure)
    }

    async fn look_up(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let Some(nameservers) = &self.nameservers else {
            return Ok(tokio::net::lookup_host((name, 0)).await?.map(|addr| addr.ip()).collect());
        };
        let mut failure = io::Error::new(io::ErrorKind::NotFound, "no DNS server");
        for server in nameservers() {
            match timeout(NAMESERVER_TIMEOUT, self.ask(server, name)).await {
                Ok(Ok(addresses)) if !addresses.is_empty() => return Ok(addresses),
                Ok(Ok(_)) => failure = io::ErrorKind::NotFound.into(),
                Ok(Err(err)) => failure = err,
                Err(_) => failure = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(failure)
    }

    /// Asks one DNS server, for IPv6 addresses only if there are none for IPv4. Forged answers do
    /// no harm: the handshake proves who the server is.
    async fn ask(&self, server: SocketAddr, name: &str) -> io::Result<Vec<IpAddr>> {
        let socket = UdpSocket::from_std(self.socket(server, socket2::Type::DGRAM)?.into())?;
        socket.connect(server).await?;
        let mut answer = [0; 1500];
        for qtype in [dns::TYPE_A, dns::TYPE_AAAA] {
            let id = getrandom::u32().unwrap_or_default() as u16;
            socket.send(&dns::query(id, name, qtype)).await?;
            let addresses = loop {
                let len = socket.recv(&mut answer).await?;
                let answer = &answer[..len];
                if dns::id(answer) == Some(id) && !dns::is_query(answer) {
                    break dns::addresses(answer);
                }
            };
            if !addresses.is_empty() {
                return Ok(addresses);
            }
        }
        Ok(Vec::new())
    }
}
