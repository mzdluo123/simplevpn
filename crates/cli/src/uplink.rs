//! Finds the interface that carries the outer connections, and notices when it changes.

use std::{
    collections::BTreeSet,
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::null_mut,
    sync::{Arc, Mutex},
};

use tunnel_core::{DNS_ADDR, Outside};
use tunnel_proto::Network;

use crate::system::{self, System};

/// The interface that outer connections of one address family use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Path {
    interface: String,
    addresses: BTreeSet<IpAddr>,
}

impl Path {
    fn find(interface: Option<String>, v4: bool) -> io::Result<Option<Self>> {
        let Some(interface) = interface else { return Ok(None) };
        let addresses = addresses(&interface, v4)?;
        Ok((!addresses.is_empty()).then_some(Self { interface, addresses }))
    }

    /// Whether connections made here still work with `new`. Additional addresses do no harm.
    fn survives(&self, new: Option<&Self>) -> bool {
        new.is_some_and(|new| new.interface == self.interface && self.addresses.is_subset(&new.addresses))
    }
}

/// How the computer reaches the network without the tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Uplink {
    v4: Option<Path>,
    v6: Option<Path>,
}

impl Uplink {
    fn detect(fixed: Option<&str>, tunnel: &str) -> io::Result<Self> {
        let find = |v4| {
            let interface = match fixed {
                Some(name) => Some(name.to_owned()),
                None => system::default_interface(v4)?.filter(|name| name != tunnel),
            };
            Path::find(interface, v4)
        };
        Ok(Self { v4: find(true)?, v6: find(false)? })
    }

    fn interfaces(&self) -> impl Iterator<Item = &str> {
        self.v4.iter().chain(&self.v6).map(|path| path.interface.as_str())
    }

    /// Whether the move to `new` breaks connections or brings back a lost network.
    fn is_interrupted_by(&self, new: &Self) -> bool {
        let broken =
            |old: &Option<Path>, new: &Option<Path>| old.as_ref().is_some_and(|old| !old.survives(new.as_ref()));
        self.interfaces().next() != new.interfaces().next() || broken(&self.v4, &new.v4) || broken(&self.v6, &new.v6)
    }
}

/// Usable addresses of an interface. For IPv6 only the prefixes: temporary addresses come and go
/// without breaking connections.
fn addresses(interface: &str, v4: bool) -> io::Result<BTreeSet<IpAddr>> {
    let mut list = null_mut();
    // SAFETY: `list` receives an allocation that is freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = BTreeSet::new();
    let mut next = list;
    // SAFETY: the list is valid until it is freed, and the family tells the type of an address.
    unsafe {
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            if entry.ifa_addr.is_null() || CStr::from_ptr(entry.ifa_name).to_bytes() != interface.as_bytes() {
                continue;
            }
            let ip = match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET if v4 => {
                    let address = entry.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                    IpAddr::from(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()))
                }
                libc::AF_INET6 if !v4 => {
                    let address = entry.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned();
                    IpAddr::from(Ipv6Addr::from(address.sin6_addr.s6_addr))
                }
                _ => continue,
            };
            found.extend(network_identity(ip));
        }
        libc::freeifaddrs(list);
    }
    Ok(found)
}

fn network_identity(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) => (!ip.is_link_local()).then_some(ip.into()),
        IpAddr::V6(ip) => {
            let prefix = Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX));
            (!ip.is_unicast_link_local()).then_some(prefix.into())
        }
    }
}

fn nameservers(interfaces: &[&str]) -> Vec<SocketAddr> {
    let servers = system::nameservers(interfaces).unwrap_or_else(|err| {
        log::warn!("reading DNS servers: {err}");
        Vec::new()
    });
    servers.iter().filter_map(|ip| ip.parse().ok()).filter(is_usable_nameserver).map(|ip| (ip, 53).into()).collect()
}

/// Local servers would ask through the tunnel as well, and link-local addresses need a scope.
fn is_usable_nameserver(ip: &IpAddr) -> bool {
    let is_link_local = matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
    !ip.is_loopback() && !ip.is_unspecified() && !is_link_local && *ip != DNS_ADDR
}

/// Keeps outer sockets on the current uplink while the tunnel runs.
pub struct Tracker {
    /// Chosen by the user instead of the system.
    fixed: Option<String>,
    tunnel: String,
    uplink: Mutex<Uplink>,
}

impl Tracker {
    pub fn new(fixed: Option<String>, tunnel: String) -> Arc<Self> {
        Arc::new(Self { fixed, tunnel, uplink: Mutex::default() })
    }

    /// Ties every outer socket to the uplink, whatever the routing table says. Names are looked
    /// up there as well, because the system resolver asks through the tunnel.
    pub fn outside(self: &Arc<Self>, nameserver: Option<SocketAddr>) -> Outside {
        let (tracker, same) = (self.clone(), self.clone());
        Outside::with_nameservers(
            Arc::new(move |socket, addr: SocketAddr| {
                let uplink = tracker.uplink.lock().unwrap();
                let path = if addr.is_ipv4() { &uplink.v4 } else { &uplink.v6 };
                system::bind(socket, addr, &path.as_ref().ok_or(io::ErrorKind::NetworkUnreachable)?.interface)
            }),
            Arc::new(move || match nameserver {
                Some(server) => vec![server],
                None => {
                    let uplink = same.uplink.lock().unwrap().clone();
                    let interfaces: Vec<&str> = uplink.interfaces().collect();
                    nameservers(&interfaces)
                }
            }),
        )
    }

    pub fn network(&self) -> Option<Network> {
        self.uplink.lock().unwrap().interfaces().next().map(system::kind)
    }

    /// Reads the current network. Returns whether the engine has to know.
    pub fn refresh(&self, system: &mut System) -> io::Result<bool> {
        let new = Uplink::detect(self.fixed.as_deref(), &self.tunnel)?;
        new.interfaces().for_each(|name| system.prepare_uplink(name));
        let mut uplink = self.uplink.lock().unwrap();
        let interrupted = uplink.is_interrupted_by(&new);
        *uplink = new;
        Ok(interrupted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(interface: &str, addresses: &[&str]) -> Option<Path> {
        let addresses = addresses.iter().map(|ip| ip.parse().unwrap()).collect();
        Some(Path { interface: interface.into(), addresses })
    }

    #[test]
    fn only_real_changes_interrupt() {
        let none = Uplink::default();
        let home = Uplink { v4: path("en0", &["10.0.0.2"]), v6: None };
        assert!(none.is_interrupted_by(&home));
        assert!(home.is_interrupted_by(&none));
        assert!(!none.is_interrupted_by(&none));
        assert!(!home.is_interrupted_by(&home));
        assert!(home.is_interrupted_by(&Uplink { v4: path("en0", &["10.0.0.3"]), v6: None }), "new address");
        assert!(home.is_interrupted_by(&Uplink { v4: path("en1", &["10.0.0.2"]), v6: None }), "other interface");

        // Router advertisements often arrive after DHCP is done.
        let dual = Uplink { v6: path("en0", &["2001:db8::"]), ..home.clone() };
        assert!(!home.is_interrupted_by(&dual));
        assert!(dual.is_interrupted_by(&home));
    }

    #[test]
    fn link_local_and_temporary_addresses_do_not_count() {
        let identity = |ip: &str| network_identity(ip.parse().unwrap());
        assert_eq!(identity("2001:db8::1234"), identity("2001:db8::abcd:1"));
        assert_ne!(identity("2001:db8::1"), identity("2001:db8:0:1::1"));
        assert_eq!(identity("fe80::1"), None);
        assert_eq!(identity("169.254.1.1"), None);
    }

    #[test]
    fn nameservers_that_need_the_tunnel_or_a_scope_are_skipped() {
        for (ip, usable) in [
            ("192.168.0.1", true),
            ("2001:db8::53", true),
            ("127.0.0.53", false),
            ("::1", false),
            ("fe80::1", false),
            ("198.18.0.2", false),
        ] {
            assert_eq!(is_usable_nameserver(&ip.parse().unwrap()), usable, "{ip}");
        }
    }
}
