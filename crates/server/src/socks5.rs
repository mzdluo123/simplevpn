//! Reaches targets through a SOCKS5 proxy (RFC 1928, passwords by RFC 1929).

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tunnel_proto::{Address, Host};

use crate::config::Socks5;

const VERSION: u8 = 5;
const NO_PASSWORD: u8 = 0;
const PASSWORD: u8 = 2;
const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;

/// A UDP port at the proxy. It exists as long as the connection that asked for it.
pub struct Association {
    /// Connected to the proxy's port.
    pub socket: UdpSocket,
    control: TcpStream,
}

impl Association {
    /// Fails when the proxy gives up the port.
    pub async fn readable(&mut self) -> io::Result<()> {
        let mut unexpected = [0];
        tokio::select! {
            ready = self.socket.readable() => ready,
            _ = self.control.read(&mut unexpected) => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

impl Socks5 {
    pub async fn connect(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let mut stream = self.open().await?;
        request(&mut stream, CONNECT, target).await?;
        Ok(stream)
    }

    /// `None` if the proxy works but does not carry UDP. Some proxies refuse with an unrelated code
    /// or just hang up, so every refusal counts.
    pub async fn associate(&self) -> io::Result<Option<Association>> {
        let mut control = self.open().await?;
        // The address datagrams will come from is unknown if there is a NAT in between.
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let Ok(Some(Address { host: Host::Ip(ip), port })) = request(&mut control, ASSOCIATE, any).await else {
            return Ok(None);
        };
        let ip = if ip.is_unspecified() { control.peer_addr()?.ip() } else { ip };
        let local: IpAddr = if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = UdpSocket::bind((local, 0)).await?;
        socket.connect((ip, port)).await?;
        Ok(Some(Association { socket, control }))
    }

    /// Failures have a kind of their own, which tells them from those of targets in the log.
    async fn open(&self) -> io::Result<TcpStream> {
        self.sign_in().await.map_err(|err| io::Error::new(io::ErrorKind::NotConnected, format!("proxy: {err}")))
    }

    async fn sign_in(&self) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(&self.address).await?;
        stream.set_nodelay(true)?;
        let password = self.username.as_ref().zip(self.password.as_ref());
        let methods: &[u8] =
            if password.is_some() { &[VERSION, 2, NO_PASSWORD, PASSWORD] } else { &[VERSION, 1, NO_PASSWORD] };
        stream.write_all(methods).await?;
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await?;
        match (answer, password) {
            ([VERSION, NO_PASSWORD], _) => {}
            ([VERSION, PASSWORD], Some((username, password))) => {
                let mut message = vec![1];
                for text in [username, password] {
                    // The configuration was checked for the length.
                    message.push(text.len() as u8);
                    message.extend_from_slice(text.as_bytes());
                }
                stream.write_all(&message).await?;
                stream.read_exact(&mut answer).await?;
                if answer[1] != 0 {
                    return Err(io::Error::other("wrong user name or password"));
                }
            }
            ([VERSION, _], _) => return Err(io::Error::other("no accepted way to sign in")),
            _ => return Err(io::Error::other("not a SOCKS5 proxy")),
        }
        Ok(stream)
    }
}

/// Returns the address in the answer. Reads nothing beyond it, because data of the target follows.
async fn request(stream: &mut TcpStream, command: u8, target: SocketAddr) -> io::Result<Option<Address>> {
    let mut message = vec![VERSION, command, 0];
    // The tunnel encodes addresses the way SOCKS5 does.
    Address::from(target).encode(&mut message);
    stream.write_all(&message).await?;
    let mut head = [0; 5];
    stream.read_exact(&mut head[..2]).await?;
    if head[1] != 0 {
        return Err(refusal(head[1]).into());
    }
    // The type and one more byte, which is the length if the host is a domain.
    stream.read_exact(&mut head[2..]).await?;
    let rest = match head[3] {
        1 => 3 + 2,
        3 => usize::from(head[4]) + 2,
        4 => 15 + 2,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let mut address = head[3..].to_vec();
    address.resize(2 + rest, 0);
    stream.read_exact(&mut address[2..]).await?;
    Ok(Address::decode(&address).map(|(address, _)| address))
}

fn refusal(code: u8) -> io::ErrorKind {
    match code {
        2 => io::ErrorKind::PermissionDenied,
        3 => io::ErrorKind::NetworkUnreachable,
        4 => io::ErrorKind::HostUnreachable,
        5 => io::ErrorKind::ConnectionRefused,
        6 => io::ErrorKind::TimedOut,
        7 | 8 => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::Other,
    }
}

/// Replaces `out` with the datagram in the form the proxy expects.
pub fn wrap_datagram(target: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&[0; 3]);
    Address::from(target).encode(out);
    out.extend_from_slice(payload);
}

/// The sender and the payload. Fragments are not supported, as the standard permits.
pub fn unwrap_datagram(datagram: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let ([_, _, 0], rest) = datagram.split_first_chunk::<3>()? else { return None };
    match Address::decode(rest)? {
        (Address { host: Host::Ip(ip), port }, payload) => Some((SocketAddr::new(ip, port), payload)),
        _ => None,
    }
}
