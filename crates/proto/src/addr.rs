use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

const V4: u8 = 1;
const DOMAIN: u8 = 3;
const V6: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

/// Target address: one type byte, the host, then the port in network order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    pub host: Host,
    pub port: u16,
}

impl Address {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                out.push(V4);
                out.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                out.push(V6);
                out.extend_from_slice(&ip.octets());
            }
            Host::Domain(name) => {
                debug_assert!(name.len() <= 255);
                out.push(DOMAIN);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
    }

    /// Returns the address and the bytes following it.
    pub fn decode(buf: &[u8]) -> Option<(Self, &[u8])> {
        let (&kind, rest) = buf.split_first()?;
        let (host, rest) = match kind {
            V4 => {
                let (ip, rest) = rest.split_first_chunk::<4>()?;
                (Host::Ip(Ipv4Addr::from(*ip).into()), rest)
            }
            V6 => {
                let (ip, rest) = rest.split_first_chunk::<16>()?;
                (Host::Ip(Ipv6Addr::from(*ip).into()), rest)
            }
            DOMAIN => {
                let (&len, rest) = rest.split_first()?;
                let (name, rest) = rest.split_at_checked(len as usize)?;
                let name = std::str::from_utf8(name).ok()?;
                if name.is_empty() {
                    return None;
                }
                (Host::Domain(name.to_owned()), rest)
            }
            _ => return None,
        };
        let (port, rest) = rest.split_first_chunk::<2>()?;
        let port = u16::from_be_bytes(*port);
        Some((Self { host, port }, rest))
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Self { host: Host::Ip(addr.ip()), port: addr.port() }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).fmt(f),
            Host::Domain(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

/// UDP mode carries `length || address || payload`, where `length` covers address and payload.
pub fn encode_datagram(addr: SocketAddr, payload: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    Address::from(addr).encode(out);
    out.extend_from_slice(payload);
    match u16::try_from(out.len() - start - 2) {
        Ok(len) => {
            out[start..start + 2].copy_from_slice(&len.to_be_bytes());
            true
        }
        Err(_) => {
            out.truncate(start);
            false
        }
    }
}

/// Splits complete `u16`-length-prefixed records off the front of a byte stream. Used for UDP
/// datagrams and for DNS over TCP, which share this framing.
#[derive(Default)]
pub struct Records {
    buf: Vec<u8>,
    pos: usize,
}

impl Records {
    pub fn extend(&mut self, data: &[u8]) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    pub fn next_record(&mut self) -> Option<&[u8]> {
        let rest = &self.buf[self.pos..];
        let len = rest.first_chunk::<2>().map(|len| u16::from_be_bytes(*len) as usize);
        match len {
            Some(len) if rest.len() >= 2 + len => {
                let start = self.pos + 2;
                self.pos = start + len;
                Some(&self.buf[start..start + len])
            }
            _ => {
                if self.pos == self.buf.len() {
                    // Idle flows must not keep a grown buffer.
                    self.buf = Vec::new();
                    self.pos = 0;
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trip_and_truncation() {
        for text in ["1.2.3.4:80", "[2001:db8::1]:443"] {
            let addr = Address::from(text.parse::<SocketAddr>().unwrap());
            let mut buf = Vec::new();
            addr.encode(&mut buf);
            let full = buf.len();
            buf.extend_from_slice(b"rest");
            assert_eq!(Address::decode(&buf), Some((addr, &b"rest"[..])));
            for cut in 0..full {
                assert!(Address::decode(&buf[..cut]).is_none());
            }
        }
        let domain = Address { host: Host::Domain("example.com".into()), port: 22 };
        let mut buf = Vec::new();
        domain.encode(&mut buf);
        assert_eq!(Address::decode(&buf), Some((domain, &b""[..])));
    }

    #[test]
    fn records_survive_arbitrary_splits() {
        let mut wire = Vec::new();
        let addr: SocketAddr = "9.9.9.9:53".parse().unwrap();
        assert!(encode_datagram(addr, b"one", &mut wire));
        assert!(encode_datagram(addr, b"", &mut wire));
        assert!(!encode_datagram(addr, &vec![0; 65535], &mut wire));
        let mut records = Records::default();
        let mut seen = Vec::new();
        for byte in wire {
            records.extend(&[byte]);
            while let Some(record) = records.next_record() {
                let (from, payload) = Address::decode(record).unwrap();
                assert_eq!(from, addr.into());
                seen.push(payload.to_vec());
            }
        }
        assert_eq!(seen, [b"one".to_vec(), Vec::new()]);
    }
}
