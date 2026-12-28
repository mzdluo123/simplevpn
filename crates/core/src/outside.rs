//! The way to the server without the tunnel: opens outer sockets and finds the server's address.

use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};

use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    time::{Instant, sleep, timeout, timeout_at},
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
const DNS_GRACE: Duration = Duration::from_millis(50);
const CONNECT_STAGGER: Duration = Duration::from_millis(250);
const MAX_ADDRESSES: usize = 4;
/// Behind a carrier's NAT, a new connection may get the port of one the server closed within the
/// last minute, and the server ignores it. A second socket gets another port.
const ATTEMPTS_PER_ADDRESS: usize = 2;
#[cfg(any(target_os = "linux", target_os = "android"))]
const UNACKED_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Cache {
    network: u64,
    names: HashMap<String, Known>,
}

#[derive(Clone)]
struct Known {
    addresses: Arc<[IpAddr]>,
    winner: Option<IpAddr>,
    /// Look the name up again, but fall back to these addresses.
    doubtful: bool,
}

pub struct Outside {
    hook: SocketHook,
    nameservers: Option<Nameservers>,
    /// Addresses are kept for as long as they work, whatever their TTL: every application
    /// connection opens an outer one, and none should wait for a lookup.
    known: Mutex<Cache>,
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
            let attempts = race(std::iter::repeat_n(addr.ip(), ATTEMPTS_PER_ADDRESS), |_| self.connect_to(addr));
            return timeout(CONNECT_TIMEOUT, attempts).await?.map(|(_, stream)| stream);
        }
        let name = &endpoint.address;
        let known = self.addresses(name).await?;
        let rounds = (0..ATTEMPTS_PER_ADDRESS).flat_map(|_| ordered(&known.addresses, known.winner));
        let attempts = race(rounds, |ip| self.connect_to(SocketAddr::new(ip, endpoint.port)));
        let result = timeout(CONNECT_TIMEOUT, attempts).await.unwrap_or_else(|err| Err(err.into()));
        if let Some(entry) = self.known.lock().unwrap().names.get_mut(name)
            && Arc::ptr_eq(&entry.addresses, &known.addresses)
            && !entry.doubtful
        {
            match &result {
                Ok((ip, _)) => entry.winner = Some(*ip),
                Err(_) => entry.doubtful = true,
            }
        }
        result.map(|(_, stream)| stream)
    }

    /// After a failure the name may point elsewhere.
    pub(crate) fn doubt(&self, name: &str) {
        if let Some(known) = self.known.lock().unwrap().names.get_mut(name) {
            known.doubtful = true;
        }
    }

    /// Another network may have other addresses for the same names.
    pub(crate) fn doubt_all(&self) {
        let mut cache = self.known.lock().unwrap();
        cache.network += 1;
        for known in cache.names.values_mut() {
            known.doubtful = true;
            known.winner = None;
        }
    }

    async fn connect_to(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = self.socket(addr, socket2::Type::STREAM)?;
        socket.set_tcp_nodelay(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        socket.set_tcp_user_timeout(Some(UNACKED_TIMEOUT))?;
        TcpSocket::from_std_stream(socket.into()).connect(addr).await
    }

    fn socket(&self, addr: SocketAddr, kind: socket2::Type) -> io::Result<socket2::Socket> {
        let socket = socket2::Socket::new(socket2::Domain::for_address(addr), kind, None)?;
        socket.set_nonblocking(true)?;
        (self.hook)(&socket, addr)?;
        Ok(socket)
    }

    fn known(&self, name: &str) -> Option<Known> {
        self.known.lock().unwrap().names.get(name).filter(|known| !known.doubtful).cloned()
    }

    /// Never returns an empty list.
    async fn addresses(&self, name: &str) -> io::Result<Known> {
        if let Some(known) = self.known(name) {
            return Ok(known);
        }
        let _guard = self.looking_up.lock().await;
        if let Some(known) = self.known(name) {
            return Ok(known);
        }
        let network = self.known.lock().unwrap().network;
        let result = self.look_up(name).await;
        let mut cache = self.known.lock().unwrap();
        if network != cache.network {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match result {
            Ok(addresses) if !addresses.is_empty() => {
                let mut candidates = Vec::with_capacity(MAX_ADDRESSES);
                for ip in ordered(&addresses, None) {
                    if !candidates.contains(&ip) {
                        candidates.push(ip);
                        if candidates.len() == MAX_ADDRESSES {
                            break;
                        }
                    }
                }
                let known = Known { addresses: candidates.into(), winner: None, doubtful: false };
                cache.names.insert(name.to_owned(), known.clone());
                Ok(known)
            }
            other => {
                let failure = other.err().unwrap_or_else(|| io::ErrorKind::NotFound.into());
                log::warn!("looking up the server failed: {failure}");
                cache.names.get(name).cloned().ok_or(failure)
            }
        }
    }

    async fn look_up(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let Some(nameservers) = &self.nameservers else {
            let addresses = timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, 0))).await??;
            return Ok(addresses.map(|addr| addr.ip()).collect());
        };
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        let mut failure = io::Error::new(io::ErrorKind::NotFound, "no DNS server");
        for server in nameservers() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let until = deadline.min(Instant::now() + NAMESERVER_TIMEOUT);
            match self.ask_both(server, name, until).await {
                Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
                Ok(_) => failure = io::ErrorKind::NotFound.into(),
                Err(err) => failure = err,
            }
        }
        Err(failure)
    }

    async fn ask_both(&self, server: SocketAddr, name: &str, until: Instant) -> io::Result<Vec<IpAddr>> {
        let v6 = self.ask(server, name, dns::TYPE_AAAA);
        let v4 = self.ask(server, name, dns::TYPE_A);
        tokio::pin!(v6, v4);
        let (first, other) = tokio::select! {
            result = &mut v6 => (result, v4),
            result = &mut v4 => (result, v6),
            _ = tokio::time::sleep_until(until) => return Err(io::ErrorKind::TimedOut.into()),
        };
        // Give the other family a short chance to join a usable answer. If the first
        // query failed or returned no records, wait out the full nameserver budget.
        if let Ok(mut addresses) = first
            && !addresses.is_empty()
        {
            if let Ok(Ok(more)) = timeout_at(until.min(Instant::now() + DNS_GRACE), other).await {
                addresses.extend(more);
            }
            return Ok(addresses);
        }
        timeout_at(until, other).await?
    }

    /// Forged answers do no harm: the handshake proves who the server is.
    async fn ask(&self, server: SocketAddr, name: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
        let socket = UdpSocket::from_std(self.socket(server, socket2::Type::DGRAM)?.into())?;
        socket.connect(server).await?;
        let id = getrandom::u32().unwrap_or_default() as u16;
        socket.send(&dns::query(id, name, qtype)).await?;
        let mut answer = [0; 1500];
        loop {
            let len = socket.recv(&mut answer).await?;
            let answer = &answer[..len];
            if dns::id(answer) == Some(id) && !dns::is_query(answer) {
                return Ok(dns::addresses(answer));
            }
        }
    }
}

/// Alternate families, starting with IPv6 unless a previous connection found a better path.
fn ordered(addresses: &[IpAddr], winner: Option<IpAddr>) -> impl Iterator<Item = IpAddr> {
    let rest = addresses.iter().copied().filter(move |&ip| Some(ip) != winner);
    let mut v6 = rest.clone().filter(IpAddr::is_ipv6);
    let mut v4 = rest.filter(IpAddr::is_ipv4);
    let mut prefer_v6 = winner.is_none_or(|ip| ip.is_ipv4());
    winner.into_iter().chain(std::iter::from_fn(move || {
        let next = if prefer_v6 { v6.next().or_else(|| v4.next()) } else { v4.next().or_else(|| v6.next()) };
        prefer_v6 = !prefer_v6;
        next
    }))
}

/// Stagger attempts while earlier sockets are pending. A hard error advances immediately;
/// dropping the losing futures closes their sockets even if the caller cancels the race.
async fn race<T, F: Future<Output = io::Result<T>>>(
    mut addresses: impl Iterator<Item = IpAddr>,
    connect: impl Fn(IpAddr) -> F,
) -> io::Result<(IpAddr, T)> {
    let mut pending = [const { None }; MAX_ADDRESSES * ATTEMPTS_PER_ADDRESS];
    let mut next = addresses.next();
    loop {
        if let Some(ip) = next {
            let slot = pending.iter_mut().find(|slot| slot.is_none()).unwrap();
            *slot = Some((ip, Box::pin(connect(ip))));
            next = addresses.next();
        }
        let finished = poll_fn(|cx| {
            for slot in &mut pending {
                if let Some((ip, attempt)) = slot
                    && let Poll::Ready(result) = attempt.as_mut().poll(cx)
                {
                    let result = result.map(|stream| (*ip, stream));
                    *slot = None;
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        });
        tokio::select! {
            result = finished => match result {
                Ok(winner) => return Ok(winner),
                Err(err) if next.is_none() && pending.iter().all(Option::is_none) => return Err(err),
                Err(_) => {}
            },
            _ = sleep(CONNECT_STAGGER), if next.is_some() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::net::TcpListener;

    use super::*;

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    fn endpoint(port: u16) -> Endpoint {
        Endpoint {
            address: "server.test".into(),
            port,
            host: String::new(),
            path: String::new(),
            server_public_key: String::new(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_v6_and_refused_v4_do_not_block_the_next_v6() {
        let second = "2001:db8::2".parse().unwrap();
        let addresses = [V4, V6, second];
        let start = Instant::now();
        let attempted = std::cell::RefCell::new(Vec::new());
        let (winner, ()) = race(ordered(&addresses, None), |ip| {
            attempted.borrow_mut().push(ip);
            async move {
                match ip {
                    V6 => std::future::pending().await,
                    V4 => Err(io::ErrorKind::ConnectionRefused.into()),
                    _ => Ok(()),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(attempted.into_inner(), [V6, V4, second]);
        assert_eq!(winner, second);
        assert_eq!(start.elapsed(), CONNECT_STAGGER);
    }

    #[tokio::test(start_paused = true)]
    async fn an_ignored_connection_is_replaced_by_another_to_the_same_address() {
        let start = Instant::now();
        let attempts = std::cell::Cell::new(0);
        let (winner, ()) = race([V4, V4].into_iter(), |_| {
            attempts.set(attempts.get() + 1);
            let ignored = attempts.get() == 1;
            async move { if ignored { std::future::pending().await } else { Ok(()) } }
        })
        .await
        .unwrap();
        assert_eq!((winner, attempts.get()), (V4, 2));
        assert_eq!(start.elapsed(), CONNECT_STAGGER);
    }

    // Wait for both queries before answering either: a sequential resolver cannot succeed.
    async fn respond(socket: &UdpSocket, drop_type: Option<u16>) {
        let mut queries = Vec::new();
        for _ in 0..2 {
            let mut packet = [0; 512];
            let (n, peer) = socket.recv_from(&mut packet).await.unwrap();
            let qtype = u16::from_be_bytes([packet[n - 4], packet[n - 3]]);
            queries.push((qtype, peer, packet[..n].to_vec()));
        }
        queries.sort_by_key(|query| query.0);
        assert_eq!((queries[0].0, queries[1].0), (dns::TYPE_A, dns::TYPE_AAAA));
        for (qtype, peer, mut packet) in queries {
            if drop_type == Some(qtype) {
                continue;
            }
            packet[2] |= 0x80;
            packet[7] = 1;
            packet.extend_from_slice(&[0xc0, 12]);
            packet.extend_from_slice(&qtype.to_be_bytes());
            packet.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            if qtype == dns::TYPE_A {
                packet.extend_from_slice(&[0, 4]);
                packet.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            } else {
                packet.extend_from_slice(&[0, 16]);
                packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            }
            socket.send_to(&packet, peer).await.unwrap();
        }
    }

    #[tokio::test]
    async fn either_dns_family_can_be_lost_without_waiting_for_the_nameserver_timeout() {
        let socket = UdpSocket::bind((V4, 0)).await.unwrap();
        let server = socket.local_addr().unwrap();
        let outside = Outside::with_nameservers(Arc::new(|_, _| Ok(())), Arc::new(move || vec![server]));
        for (lost, expected) in [(dns::TYPE_A, V6), (dns::TYPE_AAAA, V4)] {
            let (result, ()) = timeout(NAMESERVER_TIMEOUT / 2, async {
                tokio::join!(outside.look_up("server.test"), respond(&socket, Some(lost)))
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap(), [expected]);
        }
    }

    #[tokio::test]
    async fn caches_v4_winner_until_the_network_changes() {
        let listener = TcpListener::bind((V4, 0)).await.unwrap();
        let endpoint = endpoint(listener.local_addr().unwrap().port());
        let socket = UdpSocket::bind((V4, 0)).await.unwrap();
        let server = socket.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let outside = Outside::with_nameservers(
            Arc::new(move |_, addr| {
                recorded.lock().unwrap().push(addr);
                if addr.is_ipv6() {
                    return Err(io::ErrorKind::NetworkUnreachable.into());
                }
                Ok(())
            }),
            Arc::new(move || vec![server]),
        );
        let v4 = SocketAddr::new(V4, endpoint.port);
        let v6 = SocketAddr::new(V6, endpoint.port);
        for _ in 0..2 {
            let (stream, ()) =
                timeout(LOOKUP_TIMEOUT, async { tokio::join!(outside.connect(&endpoint), respond(&socket, None)) })
                    .await
                    .unwrap();
            assert_eq!(stream.unwrap().peer_addr().unwrap(), v4);
            assert_eq!(*calls.lock().unwrap(), [server, server, v6, v4]);
            calls.lock().unwrap().clear();
            assert_eq!(outside.connect(&endpoint).await.unwrap().peer_addr().unwrap(), v4);
            assert_eq!(*calls.lock().unwrap(), [v4]);
            calls.lock().unwrap().clear();
            outside.doubt_all();
        }
    }

    #[tokio::test]
    async fn connects_to_an_aaaa_only_server() {
        let listener = match TcpListener::bind((V6, 0)).await {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => return,
            Err(err) => panic!("{err}"),
        };
        let endpoint = endpoint(listener.local_addr().unwrap().port());
        let socket = UdpSocket::bind((V4, 0)).await.unwrap();
        let server = socket.local_addr().unwrap();
        let outside = Outside::with_nameservers(Arc::new(|_, _| Ok(())), Arc::new(move || vec![server]));
        let (stream, ()) = timeout(LOOKUP_TIMEOUT, async {
            tokio::join!(outside.connect(&endpoint), respond(&socket, Some(dns::TYPE_A)))
        })
        .await
        .unwrap();
        assert_eq!(stream.unwrap().peer_addr().unwrap(), listener.local_addr().unwrap());
    }
}
