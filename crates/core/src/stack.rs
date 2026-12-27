//! Boundary around the TCP/IP stack. The rest of the core only accepts TCP connections, exchanges
//! UDP datagrams and resets connections, so ipstack can be replaced without touching it.
//!
//! UDP does not go through ipstack: its per-destination sessions cannot deliver datagrams from
//! peers the application has not contacted yet, which NAT traversal needs.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use etherparse::{
    Icmpv4Type, Icmpv6Type, NetSlice, PacketBuilder, SlicedPacket, TcpSlice, TransportSlice, icmpv4, icmpv6,
};
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, TcpConfig, TcpOptions};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

/// Virtual resolver address; queries sent here are answered through the tunnel.
pub const DNS_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Hands an IP packet to the virtual network interface.
pub type PacketSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

const TCP_QUEUE: usize = 1024;
const UDP_QUEUE: usize = 256;
const TTL: u8 = 64;
/// Push connections stay silent for long periods.
const TCP_TIMEOUT: Duration = Duration::from_secs(2 * 3600);
/// Original packet bytes quoted in ICMP errors.
const ICMP_QUOTE: usize = 548;

pub(crate) struct Datagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

/// Settings that a configuration update changes while running.
#[derive(Default)]
pub(crate) struct Policy {
    pub ipv6: AtomicBool,
    pub block_quic: AtomicBool,
}

enum Verdict {
    Tcp,
    Udp(Datagram),
    Reply(Vec<u8>),
    Drop,
}

/// Feeds packets from the virtual interface into the stack.
#[derive(Clone)]
pub(crate) struct StackInput {
    tcp: mpsc::Sender<Vec<u8>>,
    udp: mpsc::Sender<Datagram>,
    sink: PacketSink,
    policy: Arc<Policy>,
}

impl StackInput {
    /// Never blocks; packets beyond the queue are dropped and TCP repeats them.
    pub fn push(&self, packet: &[u8]) {
        if let Some(packet) = self.route(packet) {
            let _ = self.tcp.try_send(packet);
        }
    }

    /// Waits for room instead of dropping TCP packets.
    pub async fn push_wait(&self, packet: &[u8]) {
        if let Some(packet) = self.route(packet) {
            let _ = self.tcp.send(packet).await;
        }
    }

    fn route(&self, packet: &[u8]) -> Option<Vec<u8>> {
        match classify(packet, &self.policy) {
            Verdict::Tcp => return Some(packet.to_vec()),
            Verdict::Udp(datagram) => {
                let _ = self.udp.try_send(datagram);
            }
            Verdict::Reply(reply) => (self.sink)(&reply),
            Verdict::Drop => {}
        }
        None
    }
}

fn is_local_only(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast() || ip.is_link_local() || ip.is_unspecified(),
        IpAddr::V6(ip) => ip.is_multicast() || ip.is_unicast_link_local() || ip.is_unspecified(),
    }
}

fn classify(packet: &[u8], policy: &Policy) -> Verdict {
    let Ok(sliced) = SlicedPacket::from_ip(packet) else { return Verdict::Drop };
    let (src, dst): (IpAddr, IpAddr) = match &sliced.net {
        Some(NetSlice::Ipv4(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
        Some(NetSlice::Ipv6(ip)) => (ip.header().source_addr().into(), ip.header().destination_addr().into()),
        _ => return Verdict::Drop,
    };
    if is_local_only(dst) {
        return Verdict::Drop;
    }
    let refused = dst.is_ipv6() && !policy.ipv6.load(Ordering::Relaxed);
    let is_resolver = dst == IpAddr::V4(DNS_ADDR);
    // Fragments have no transport slice and are dropped: the MTU is large enough to avoid them.
    match sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            if refused || (is_resolver && tcp.destination_port() != 53) {
                refuse_tcp(src, dst, &tcp).map_or(Verdict::Drop, Verdict::Reply)
            } else {
                Verdict::Tcp
            }
        }
        Some(TransportSlice::Udp(udp)) => {
            let port = udp.destination_port();
            let quic = port == 443 && policy.block_quic.load(Ordering::Relaxed);
            if refused || quic || (is_resolver && port != 53) {
                return port_unreachable(src, dst, packet).map_or(Verdict::Drop, Verdict::Reply);
            }
            Verdict::Udp(Datagram {
                src: SocketAddr::new(src, udp.source_port()),
                dst: SocketAddr::new(dst, port),
                payload: udp.payload().to_vec(),
            })
        }
        _ => Verdict::Drop,
    }
}

/// RST for a connection attempt. Answering before the local handshake matters: otherwise the
/// application would believe the address works.
fn refuse_tcp(src: IpAddr, dst: IpAddr, tcp: &TcpSlice<'_>) -> Option<Vec<u8>> {
    if !tcp.syn() || tcp.ack() {
        return None;
    }
    let ack = tcp.sequence_number().wrapping_add(1);
    let builder = ip_builder(dst, src)?.tcp(tcp.destination_port(), tcp.source_port(), 0, 0).rst().ack(ack);
    let mut out = Vec::with_capacity(builder.size(0));
    builder.write(&mut out, &[]).ok()?;
    Some(out)
}

fn port_unreachable(src: IpAddr, dst: IpAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let quote = &packet[..packet.len().min(ICMP_QUOTE)];
    let builder = ip_builder(dst, src)?;
    let mut out = Vec::with_capacity(packet.len().min(ICMP_QUOTE) + 48);
    if dst.is_ipv4() {
        let kind = Icmpv4Type::DestinationUnreachable(icmpv4::DestUnreachableHeader::Port);
        builder.icmpv4(kind).write(&mut out, quote).ok()?;
    } else {
        let kind = Icmpv6Type::DestinationUnreachable(icmpv6::DestUnreachableCode::Port);
        builder.icmpv6(kind).write(&mut out, quote).ok()?;
    }
    Some(out)
}

fn ip_builder(from: IpAddr, to: IpAddr) -> Option<etherparse::PacketBuilderStep<etherparse::IpHeaders>> {
    match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => Some(PacketBuilder::ipv4(from.octets(), to.octets(), TTL)),
        (IpAddr::V6(from), IpAddr::V6(to)) => Some(PacketBuilder::ipv6(from.octets(), to.octets(), TTL)),
        _ => None,
    }
}

/// Delivers datagrams to applications.
#[derive(Clone)]
pub(crate) struct UdpOutput {
    sink: PacketSink,
    mtu: usize,
}

impl UdpOutput {
    pub fn send(&self, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let Some(builder) = ip_builder(unmap(from.ip()), to.ip()) else { return };
        let builder = builder.udp(from.port(), to.port());
        let size = builder.size(payload.len());
        if size > self.mtu {
            return;
        }
        let mut packet = Vec::with_capacity(size);
        if builder.write(&mut packet, payload).is_ok() {
            (self.sink)(&packet);
        }
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(v6.into(), Ipv4Addr::into),
        v4 => v4,
    }
}

/// Packet device handed to ipstack.
struct Device {
    rx: mpsc::Receiver<Vec<u8>>,
    sink: PacketSink,
}

impl AsyncRead for Device {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        // `None` leaves `buf` empty, which ends the stack.
        while let Some(packet) = ready!(self.rx.poll_recv(cx)) {
            if packet.len() <= buf.remaining() {
                buf.put_slice(&packet);
                break;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Device {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        (self.sink)(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// An application's TCP connection. Dropping it sends FIN; `reset` sends RST.
pub(crate) struct AppStream(IpStackTcpStream);

impl AppStream {
    /// The address the application connected to.
    pub fn target(&self) -> SocketAddr {
        self.0.peer_addr()
    }

    pub fn reset(&mut self) {
        let _ = self.0.reset();
    }

    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

impl AsyncRead for AppStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        // ipstack reports a RST from the application as end of stream.
        if buf.filled().len() == before && buf.remaining() > 0 && self.0.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for AppStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub(crate) struct TcpListener(IpStack);

impl TcpListener {
    pub async fn accept(&mut self) -> Option<AppStream> {
        loop {
            if let IpStackStream::Tcp(stream) = self.0.accept().await.ok()? {
                return Some(AppStream(stream));
            }
        }
    }
}

pub(crate) struct Stack {
    pub input: StackInput,
    pub tcp: TcpListener,
    pub udp: mpsc::Receiver<Datagram>,
    pub udp_output: UdpOutput,
}

/// `buffer` is the per-connection limit for data in each direction. Must run inside a runtime.
pub(crate) fn start(mtu: u16, buffer: usize, policy: Arc<Policy>, sink: PacketSink) -> Stack {
    let mut tcp_config = TcpConfig::default();
    tcp_config.timeout = TCP_TIMEOUT;
    tcp_config.read_buffer_size = buffer;
    tcp_config.max_unacked_bytes = buffer as u32;
    // TIME_WAIT guards against old segments in the network, and there is none here. It would cost
    // a timer per connection.
    tcp_config.two_msl = Duration::ZERO;
    // Without this option senders fall back to 536-byte segments.
    tcp_config.options = Some(vec![TcpOptions::MaximumSegmentSize(mtu - 60)]);
    let mut config = IpStackConfig::default();
    config.with_tcp_config(tcp_config).mtu_unchecked(mtu);

    let (tcp_tx, tcp_rx) = mpsc::channel(TCP_QUEUE);
    let (udp_tx, udp_rx) = mpsc::channel(UDP_QUEUE);
    let device = Device { rx: tcp_rx, sink: sink.clone() };
    Stack {
        input: StackInput { tcp: tcp_tx, udp: udp_tx, sink: sink.clone(), policy },
        tcp: TcpListener(IpStack::new(config, device)),
        udp: udp_rx,
        udp_output: UdpOutput { sink, mtu: mtu as usize },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: [u8; 4] = [198, 18, 0, 1];
    const APP6: [u8; 16] = [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn build(builder: etherparse::PacketBuilderStep<etherparse::UdpHeader>, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn policy(ipv6: bool) -> Policy {
        Policy { ipv6: ipv6.into(), block_quic: true.into() }
    }

    #[test]
    fn quic_gets_port_unreachable_quoting_the_packet() {
        let packet = build(PacketBuilder::ipv4(APP, [1, 1, 1, 1], 64).udp(5000, 443), &[0; 1200]);
        let Verdict::Reply(reply) = classify(&packet, &policy(false)) else { panic!() };
        let reply = SlicedPacket::from_ip(&reply).unwrap();
        let Some(NetSlice::Ipv4(ip)) = &reply.net else { panic!() };
        assert_eq!(ip.header().destination(), APP);
        let Some(TransportSlice::Icmpv4(icmp)) = &reply.transport else { panic!() };
        assert_eq!((icmp.type_u8(), icmp.code_u8()), (3, 3));
        assert!(packet.starts_with(icmp.payload()));
        // Other ports pass.
        let packet = build(PacketBuilder::ipv4(APP, [1, 1, 1, 1], 64).udp(5000, 3478), b"stun");
        let Verdict::Udp(datagram) = classify(&packet, &policy(false)) else { panic!() };
        assert_eq!(datagram.dst, "1.1.1.1:3478".parse().unwrap());
        assert_eq!(datagram.payload, b"stun");
    }

    #[test]
    fn ipv6_is_refused_unless_enabled() {
        let to = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let mut syn = Vec::new();
        PacketBuilder::ipv6(APP6, to, 64).tcp(4000, 443, 77, 1000).syn().write(&mut syn, &[]).unwrap();
        let Verdict::Reply(reply) = classify(&syn, &policy(false)) else { panic!() };
        let reply = SlicedPacket::from_ip(&reply).unwrap();
        let Some(TransportSlice::Tcp(tcp)) = &reply.transport else { panic!() };
        assert!(tcp.rst() && tcp.ack());
        assert_eq!(tcp.acknowledgment_number(), 78);
        assert!(matches!(classify(&syn, &policy(true)), Verdict::Tcp));
        let udp = build(PacketBuilder::ipv6(APP6, to, 64).udp(1, 2), b"x");
        assert!(matches!(classify(&udp, &policy(false)), Verdict::Reply(_)));
    }

    #[test]
    fn resolver_address_only_serves_port_53() {
        for (port, passes) in [(53, true), (853, false), (443, false)] {
            let mut syn = Vec::new();
            PacketBuilder::ipv4(APP, DNS_ADDR.octets(), 64)
                .tcp(4000, port, 1, 1000)
                .syn()
                .write(&mut syn, &[])
                .unwrap();
            assert_eq!(matches!(classify(&syn, &policy(false)), Verdict::Tcp), passes, "{port}");
        }
    }

    #[test]
    fn garbage_and_local_traffic_is_dropped() {
        let policy = policy(true);
        let mdns = build(PacketBuilder::ipv4(APP, [224, 0, 0, 251], 1).udp(5353, 5353), b"x");
        assert!(matches!(classify(&mdns, &policy), Verdict::Drop));
        for cut in 0..mdns.len() {
            assert!(matches!(classify(&mdns[..cut], &policy), Verdict::Drop));
        }
    }
}
