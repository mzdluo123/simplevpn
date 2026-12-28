//! Which addresses clients may reach.

use std::{
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

/// An address range such as `10.0.0.0/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl Cidr {
    const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Self {
        Self { base: IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix }
    }

    const fn v6(a: u16, b: u16, prefix: u8) -> Self {
        Self { base: IpAddr::V6(Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0)), prefix }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, ip) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                (u32::from(base) ^ u32::from(ip)) & mask == 0
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                (u128::from(base) ^ u128::from(ip)) & mask == 0
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for Cidr {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let error = || format!("{text:?} is not an address range like 10.0.0.0/8");
        let (base, prefix) = text.split_once('/').ok_or_else(error)?;
        let base: IpAddr = base.parse().map_err(|_| error())?;
        let prefix: u8 = prefix.parse().map_err(|_| error())?;
        if prefix > if base.is_ipv4() { 32 } else { 128 } {
            return Err(error());
        }
        Ok(Self { base, prefix })
    }
}

/// Everything that is not public unicast, including cloud metadata services and the ranges that
/// embed IPv4 addresses.
const DENIED: &[Cidr] = &[
    Cidr::v4(0, 0, 0, 0, 8),
    Cidr::v4(10, 0, 0, 0, 8),
    Cidr::v4(100, 64, 0, 0, 10), // carrier NAT, also holds 100.100.100.200 (metadata)
    Cidr::v4(127, 0, 0, 0, 8),
    Cidr::v4(169, 254, 0, 0, 16), // link-local and 169.254.169.254 (metadata)
    Cidr::v4(172, 16, 0, 0, 12),
    Cidr::v4(192, 0, 0, 0, 24),
    Cidr::v4(192, 0, 2, 0, 24),
    Cidr::v4(192, 88, 99, 0, 24),
    Cidr::v4(192, 168, 0, 0, 16),
    Cidr::v4(198, 18, 0, 0, 15),
    Cidr::v4(198, 51, 100, 0, 24),
    Cidr::v4(203, 0, 113, 0, 24),
    Cidr::v4(224, 0, 0, 0, 3),  // multicast, reserved, broadcast
    Cidr::v6(0, 0, 32),         // unspecified, loopback, IPv4-compatible
    Cidr::v6(0x64, 0xff9b, 32), // NAT64
    Cidr::v6(0x100, 0, 64),
    Cidr::v6(0x2001, 0, 32), // Teredo
    Cidr::v6(0x2001, 0xdb8, 32),
    Cidr::v6(0x2002, 0, 16), // 6to4
    Cidr::v6(0xfc00, 0, 7),  // unique local, includes fd00:ec2::254 (metadata)
    Cidr::v6(0xfe80, 0, 9),  // link-local and site-local
    Cidr::v6(0xff00, 0, 8),
];

pub struct AccessPolicy {
    ipv6: bool,
    allowed: Vec<Cidr>,
    /// The server's own addresses; services behind them may trust local connections.
    own: Vec<IpAddr>,
}

impl AccessPolicy {
    pub fn new(ipv6: bool, allowed: Vec<Cidr>) -> io::Result<Self> {
        Ok(Self { ipv6, allowed, own: interface_addresses()? })
    }

    /// Must be asked with the final IP address, after any name resolution.
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if ip.is_ipv6() && !self.ipv6 {
            return false;
        }
        self.is_internal(ip) || !self.own.contains(&ip) && !DENIED.iter().any(|range| range.contains(ip))
    }

    /// Whether the address is in a range that was allowed explicitly.
    pub fn is_internal(&self, ip: IpAddr) -> bool {
        self.allowed.iter().any(|range| range.contains(ip))
    }
}

fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    let mut list: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `list` is a valid out-pointer.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addresses = Vec::new();
    let mut next = list;
    // SAFETY: getifaddrs returned a linked list that stays valid until freeifaddrs, and the
    // address family tells the actual type behind `ifa_addr`.
    unsafe {
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            let Some(addr) = entry.ifa_addr.as_ref() else { continue };
            match i32::from(addr.sa_family) {
                libc::AF_INET => {
                    let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                    addresses.push(IpAddr::from(addr.sin_addr.s_addr.to_ne_bytes()));
                }
                libc::AF_INET6 => {
                    let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                    addresses.push(IpAddr::from(addr.sin6_addr.s6_addr));
                }
                _ => log::debug!("skipping {:?}", CStr::from_ptr(entry.ifa_name)),
            }
        }
        libc::freeifaddrs(list);
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permits(policy: &AccessPolicy, ip: &str) -> bool {
        policy.permits(ip.parse().unwrap())
    }

    #[test]
    fn only_public_addresses_are_reachable() {
        let own: IpAddr = "8.8.4.4".parse().unwrap();
        let policy = AccessPolicy { ipv6: true, allowed: Vec::new(), own: vec![own] };
        for ip in ["1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "2001:4860:4860::8888"] {
            assert!(permits(&policy, ip), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.1.2.3",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.2",
            "8.8.4.4",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::7f00:1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "fe80::1",
            "fec0::1",
            "fd00:ec2::254",
            "ff02::1",
        ] {
            assert!(!permits(&policy, ip), "{ip}");
        }
    }

    #[test]
    fn allowed_ranges_and_missing_ipv6() {
        let policy = AccessPolicy { ipv6: false, allowed: vec!["10.1.0.0/16".parse().unwrap()], own: Vec::new() };
        assert!(permits(&policy, "10.1.2.3"));
        assert!(!permits(&policy, "10.2.0.1"));
        assert!(!permits(&policy, "2606:4700::1111"));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains("9.9.9.9".parse().unwrap()));
    }
}
