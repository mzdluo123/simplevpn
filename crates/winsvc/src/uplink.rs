//! Finds the physical interface that carries the outer connections, and notices when it changes.

use std::{
    collections::BTreeSet,
    ffi::c_void,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    os::windows::io::AsRawSocket,
    ptr::null_mut,
    sync::{Arc, Mutex},
};

use tokio::sync::Notify;
use tunnel_core::{Engine, Outside};
use tunnel_proto::Network;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, HANDLE},
    NetworkManagement::{
        IpHelper::{
            CancelMibChangeNotify2, ConvertInterfaceAliasToLuid, FreeMibTable, GAA_FLAG_SKIP_ANYCAST,
            GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetIfEntry2, GetIfTable2,
            GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable, IF_TYPE_IEEE80211, IF_TYPE_PROP_VIRTUAL,
            IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IF_TYPE_WWANPP, IF_TYPE_WWANPP2, IP_ADAPTER_ADDRESSES_LH,
            MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
            NotifyIpInterfaceChange, NotifyRouteChange2,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
        IpDadStateDeprecated, IpDadStatePreferred, SOCKADDR_INET, setsockopt,
    },
};

use crate::win::{check, from_sockaddr, wide};

/// Pin both address families to the interface named by the user, even across route changes.
#[derive(Clone, Copy)]
pub struct Interface(u64);

impl Interface {
    pub fn named(alias: &str) -> io::Result<Self> {
        let mut luid = NET_LUID_LH::default();
        // SAFETY: the alias is NUL-terminated and the output lives through the call.
        check(unsafe { ConvertInterfaceAliasToLuid(wide(alias).as_ptr(), &mut luid) })?;
        // SAFETY: the call initialized the LUID.
        Ok(Self(unsafe { luid.Value }))
    }

    pub fn bind(self, socket: &socket2::Socket, addr: SocketAddr) -> io::Result<()> {
        Uplink::detect_on(None, Some(self))?.bind(socket, addr)
    }
}

/// A default route and its interface.
#[derive(Debug, Clone)]
struct Candidate {
    luid: u64,
    index: u32,
    if_type: u32,
    up: bool,
    /// Route plus interface metric; the system prefers the lowest.
    metric: u32,
    addresses: BTreeSet<IpAddr>,
}

/// The interface that outer connections of one address family use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Path {
    luid: u64,
    index: u32,
    kind: Network,
    addresses: BTreeSet<IpAddr>,
}

impl Path {
    /// Whether connections made here still work with `new`. Additional addresses do no harm.
    fn survives(&self, new: Option<&Self>) -> bool {
        new.is_some_and(|new| new.luid == self.luid && self.addresses.is_subset(&new.addresses))
    }
}

/// How the device reaches the network without the tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uplink {
    v4: Option<Path>,
    v6: Option<Path>,
}

fn kind(if_type: u32) -> Network {
    match if_type {
        IF_TYPE_IEEE80211 => Network::Wifi,
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => Network::Cellular,
        _ => Network::Other,
    }
}

/// Picks the best default route that does not lead into this or another tunnel.
fn select(candidates: Vec<Candidate>, tunnel: Option<u64>) -> Option<Path> {
    let virtual_types = [IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL];
    candidates
        .into_iter()
        .filter(|c| c.up && Some(c.luid) != tunnel && !virtual_types.contains(&c.if_type) && !c.addresses.is_empty())
        .min_by_key(|c| (c.metric, c.luid))
        .map(|c| Path { luid: c.luid, index: c.index, kind: kind(c.if_type), addresses: c.addresses })
}

impl Uplink {
    /// Reads the current routes; `tunnel` is the LUID of our own interface.
    pub fn detect(tunnel: Option<u64>) -> io::Result<Self> {
        Self::detect_on(tunnel, None)
    }

    fn detect_on(tunnel: Option<u64>, interface: Option<Interface>) -> io::Result<Self> {
        let path = |family| -> io::Result<_> {
            let mut routes = candidates(family)?;
            if let Some(interface) = interface {
                routes.retain(|route| route.luid == interface.0);
            }
            Ok(select(routes, tunnel))
        };
        Ok(Self { v4: path(AF_INET)?, v6: path(AF_INET6)? })
    }

    pub fn network(&self) -> Option<Network> {
        self.v4.as_ref().or(self.v6.as_ref()).map(|path| path.kind)
    }

    /// Whether the move to `new` breaks connections or brings back a lost network.
    fn is_interrupted_by(&self, new: &Self) -> bool {
        let broken =
            |old: &Option<Path>, new: &Option<Path>| old.as_ref().is_some_and(|old| !old.survives(new.as_ref()));
        self.network() != new.network() || broken(&self.v4, &new.v4) || broken(&self.v6, &new.v6)
    }

    /// Ties an outer socket to the physical interface, whatever the routing table says.
    pub fn bind(&self, socket: &socket2::Socket, addr: SocketAddr) -> io::Result<()> {
        let path = if addr.is_ipv4() { &self.v4 } else { &self.v6 };
        let index = path.as_ref().ok_or(io::ErrorKind::NetworkUnreachable)?.index;
        // The IPv4 option takes the index in network byte order, the IPv6 one in host byte order.
        let (level, option, value) = match addr {
            SocketAddr::V4(_) => (IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
            SocketAddr::V6(_) => (IPPROTO_IPV6, IPV6_UNICAST_IF, index),
        };
        // SAFETY: `value` is a DWORD, which is what both options expect.
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                level,
                option,
                (&raw const value).cast(),
                size_of_val(&value) as i32,
            )
        };
        if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    /// DNS servers of the physical interface. While the tunnel is up, the system resolver only
    /// asks through it, which cannot work when the tunnel's server has to be found.
    pub fn nameservers(&self) -> Vec<SocketAddr> {
        let luids: Vec<u64> = [&self.v4, &self.v6].into_iter().flatten().map(|path| path.luid).collect();
        nameservers(&luids).unwrap_or_else(|err| {
            log::warn!("reading DNS servers: {err}");
            Vec::new()
        })
    }
}

fn nameservers(luids: &[u64]) -> io::Result<Vec<SocketAddr>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    // The size that the documentation recommends; `u64` for the alignment.
    let mut buffer = vec![0u64; 15 * 1024 / 8];
    loop {
        let mut size = size_of_val(&*buffer) as u32;
        // SAFETY: `size` is the size of the buffer in bytes.
        let code =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, null_mut(), buffer.as_mut_ptr().cast(), &mut size) };
        if code != ERROR_BUFFER_OVERFLOW {
            check(code)?;
            break;
        }
        buffer.resize((size as usize).div_ceil(8), 0);
    }
    let mut found = Vec::new();
    let mut next: *const IP_ADAPTER_ADDRESSES_LH = buffer.as_ptr().cast();
    // SAFETY: on success the buffer starts with a list whose pointers stay inside the buffer.
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        // SAFETY: a LUID is always valid as an integer.
        if !luids.contains(&unsafe { adapter.Luid.Value }) {
            continue;
        }
        let mut next = adapter.FirstDnsServerAddress;
        // SAFETY: as above.
        while let Some(server) = unsafe { next.as_ref() } {
            next = server.Next;
            let mut addr = SOCKADDR_INET::default();
            let len = (server.Address.iSockaddrLength as usize).min(size_of_val(&addr));
            // SAFETY: the source has `iSockaddrLength` bytes, and any bytes are a valid address.
            unsafe { server.Address.lpSockaddr.cast::<u8>().copy_to(<*mut SOCKADDR_INET>::cast(&mut addr), len) };
            found.extend(from_sockaddr(&addr).filter(is_usable_nameserver).map(|ip| SocketAddr::new(ip, 53)));
        }
    }
    found.dedup();
    Ok(found)
}

/// Finds Tailscale Wintun adapters so inner tailnet traffic (100.64.0.0/10, MagicDNS, subnet
/// routes) can be permitted by WFP while physical adapters stay blocked. Tailscale's own outer
/// traffic follows SimpleVPN's metric-0 default route and rides inside the SimpleVPN tunnel.
pub fn tailscale_interfaces(tunnel: u64) -> io::Result<Vec<u64>> {
    let mut table: *mut MIB_IF_TABLE2 = null_mut();
    // SAFETY: `table` receives an allocation that `Table` frees.
    check(unsafe { GetIfTable2(&mut table) })?;
    let table = Table(table);
    // SAFETY: the table holds `NumEntries` rows.
    let rows = unsafe {
        std::slice::from_raw_parts((&raw const (*table.0).Table).cast::<MIB_IF_ROW2>(), (*table.0).NumEntries as usize)
    };
    let mut found = Vec::new();
    for row in rows {
        // SAFETY: a LUID is always valid as an integer.
        let luid = unsafe { row.InterfaceLuid.Value };
        if luid == tunnel || row.Type != IF_TYPE_PROP_VIRTUAL {
            continue;
        }
        let end = row.Description.iter().position(|&c| c == 0).unwrap_or(row.Description.len());
        let description = String::from_utf16_lossy(&row.Description[..end]);
        if description.contains("Tailscale Tunnel") {
            found.push(luid);
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// DNS search suffixes configured on the given adapters (used to preserve Tailscale MagicDNS
/// when stripping Tailscale's catch-all `.` NRPT rule).
pub fn adapter_dns_suffixes(luids: &[u64]) -> io::Result<Vec<String>> {
    if luids.is_empty() {
        return Ok(Vec::new());
    }
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buffer = vec![0u64; 15 * 1024 / 8];
    loop {
        let mut size = size_of_val(&*buffer) as u32;
        // SAFETY: `size` is the size of the buffer in bytes.
        let code =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, null_mut(), buffer.as_mut_ptr().cast(), &mut size) };
        if code != ERROR_BUFFER_OVERFLOW {
            check(code)?;
            break;
        }
        buffer.resize((size as usize).div_ceil(8), 0);
    }
    let mut found = Vec::new();
    let mut next: *const IP_ADAPTER_ADDRESSES_LH = buffer.as_ptr().cast();
    // SAFETY: on success the buffer starts with a list whose pointers stay inside the buffer.
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        // SAFETY: a LUID is always valid as an integer.
        if !luids.contains(&unsafe { adapter.Luid.Value }) {
            continue;
        }
        if !adapter.DnsSuffix.is_null() {
            // SAFETY: `DnsSuffix` is a NUL-terminated UTF-16 string inside the buffer.
            let mut len = 0usize;
            while unsafe { *adapter.DnsSuffix.add(len) } != 0 {
                len += 1;
            }
            let suffix = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(adapter.DnsSuffix, len) });
            if !suffix.is_empty() && !found.contains(&suffix) {
                found.push(suffix);
            }
        }
        let mut suffix_node = adapter.FirstDnsSuffix;
        // SAFETY: `FirstDnsSuffix` is a linked list inside the buffer.
        while let Some(node) = unsafe { suffix_node.as_ref() } {
            suffix_node = node.Next;
            let end = node.String.iter().position(|&c| c == 0).unwrap_or(node.String.len());
            let suffix = String::from_utf16_lossy(&node.String[..end]);
            if !suffix.is_empty() && !found.contains(&suffix) {
                found.push(suffix);
            }
        }
    }
    Ok(found)
}

/// Local servers would ask through the tunnel as well. Link-local addresses have lost their
/// scope, and Windows invents site-local ones for interfaces without a DNS server.
fn is_usable_nameserver(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_loopback() && !ip.is_unspecified(),
        IpAddr::V6(ip) => {
            let is_site_local = ip.segments()[0] & 0xffc0 == 0xfec0;
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_unicast_link_local() && !is_site_local
        }
    }
}

/// Frees a table allocated by IP Helper.
struct Table<T>(*mut T);

impl<T> Drop for Table<T> {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an IP Helper function that says to free it this way.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

fn candidates(family: ADDRESS_FAMILY) -> io::Result<Vec<Candidate>> {
    let mut table = null_mut();
    // SAFETY: `table` receives an allocation that `Table` frees.
    match unsafe { GetIpForwardTable2(family, &mut table) } {
        ERROR_NOT_FOUND => return Ok(Vec::new()),
        code => check(code)?,
    }
    let table = Table(table);
    // SAFETY: the table holds `NumEntries` rows.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut candidates = Vec::new();
    for route in rows.iter().filter(|row| row.DestinationPrefix.PrefixLength == 0) {
        // An interface may disappear between the calls, which only means that it is no candidate.
        if let Ok(candidate) = candidate(family, route) {
            candidates.push(candidate);
        }
    }
    Ok(candidates)
}

fn candidate(family: ADDRESS_FAMILY, route: &MIB_IPFORWARD_ROW2) -> io::Result<Candidate> {
    let mut interface = MIB_IF_ROW2 { InterfaceLuid: route.InterfaceLuid, ..Default::default() };
    // SAFETY: the LUID selects the row to fill in.
    check(unsafe { GetIfEntry2(&mut interface) })?;
    Ok(Candidate {
        // SAFETY: a LUID is always valid as an integer.
        luid: unsafe { route.InterfaceLuid.Value },
        index: route.InterfaceIndex,
        if_type: interface.Type,
        up: interface.OperStatus == IfOperStatusUp,
        metric: route.Metric.saturating_add(ip_interface(family, route.InterfaceLuid)?.Metric),
        addresses: addresses(family, route.InterfaceLuid)?,
    })
}

pub fn ip_interface(family: ADDRESS_FAMILY, luid: NET_LUID_LH) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW { Family: family, InterfaceLuid: luid, ..Default::default() };
    // SAFETY: family and LUID select the row to fill in.
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    Ok(row)
}

/// Usable addresses of an interface. For IPv6 only the prefixes: temporary addresses come and go
/// without breaking connections.
fn addresses(family: ADDRESS_FAMILY, luid: NET_LUID_LH) -> io::Result<BTreeSet<IpAddr>> {
    let mut table = null_mut();
    // SAFETY: `table` receives an allocation that `Table` frees.
    check(unsafe { GetUnicastIpAddressTable(family, &mut table) })?;
    let table = Table(table);
    // SAFETY: the table holds `NumEntries` rows, and LUIDs are valid as integers.
    let rows =
        unsafe { std::slice::from_raw_parts((&raw const (*table.0).Table).cast(), (*table.0).NumEntries as usize) };
    Ok(rows
        .iter()
        // SAFETY: as above.
        .filter(|row: &&windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW| unsafe {
            row.InterfaceLuid.Value == luid.Value
        })
        .filter(|row| [IpDadStatePreferred, IpDadStateDeprecated].contains(&row.DadState))
        .filter_map(|row| from_sockaddr(&row.Address))
        .filter_map(network_identity)
        .collect())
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

/// Signals `Notify` whenever a route or an IP interface changes.
pub struct Watch {
    handles: Vec<HANDLE>,
    /// The callbacks' context.
    changed: Arc<Notify>,
}

// SAFETY: the handles are only used to cancel the notifications, which any thread may do.
unsafe impl Send for Watch {}
unsafe impl Sync for Watch {}

unsafe extern "system" fn on_route(context: *const c_void, _: *const MIB_IPFORWARD_ROW2, _: MIB_NOTIFICATION_TYPE) {
    // SAFETY: `Watch` keeps the context alive until no callback can run.
    unsafe { &*context.cast::<Notify>() }.notify_one();
}

unsafe extern "system" fn on_interface(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as in `on_route`.
    unsafe { &*context.cast::<Notify>() }.notify_one();
}

impl Watch {
    pub fn new(changed: Arc<Notify>) -> io::Result<Self> {
        let mut watch = Self { handles: Vec::with_capacity(2), changed };
        let context = Arc::as_ptr(&watch.changed).cast();
        let mut handle = null_mut();
        // SAFETY: `watch` owns the context and cancels the notification before releasing it.
        check(unsafe { NotifyRouteChange2(AF_UNSPEC, Some(on_route), context, false, &mut handle) })?;
        watch.handles.push(handle);
        // SAFETY: as above.
        check(unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), context, false, &mut handle) })?;
        watch.handles.push(handle);
        Ok(watch)
    }

    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        for handle in &self.handles {
            // SAFETY: the handle came from a Notify function. This waits for running callbacks.
            unsafe { CancelMibChangeNotify2(*handle) };
        }
    }
}

struct Tracked {
    uplink: Uplink,
    suspended: bool,
}

/// Keeps the engine and its sockets on the current uplink while the tunnel runs.
pub struct Tracker {
    tunnel: u64,
    interface: Option<Interface>,
    state: Mutex<Tracked>,
}

impl Tracker {
    /// Starts without an uplink; call `refresh` once the engine runs.
    pub fn new(tunnel: u64, interface: Option<Interface>) -> Arc<Self> {
        Arc::new(Self { tunnel, interface, state: Mutex::new(Tracked { uplink: Uplink::default(), suspended: false }) })
    }

    pub fn outside(self: &Arc<Self>, nameserver: Option<SocketAddr>) -> Outside {
        let (tracker, same) = (self.clone(), self.clone());
        Outside::with_nameservers(
            Arc::new(move |socket, addr| tracker.state.lock().unwrap().uplink.bind(socket, addr)),
            Arc::new(move || {
                if let Some(server) = nameserver {
                    return vec![server];
                }
                let uplink = same.state.lock().unwrap().uplink.clone();
                uplink.nameservers()
            }),
        )
    }

    /// Tells the engine about the network if that really changed. Must be called inside the
    /// runtime.
    pub fn refresh(&self, engine: &Engine) {
        self.update(&mut self.state.lock().unwrap(), engine);
    }

    /// Before the computer sleeps, all outer connections are closed.
    pub fn set_suspended(&self, suspended: bool, engine: &Engine) {
        let mut state = self.state.lock().unwrap();
        state.suspended = suspended;
        self.update(&mut state, engine);
    }

    /// The lock is held until the engine knows, so that it hears about changes in order.
    fn update(&self, state: &mut Tracked, engine: &Engine) {
        let new = if state.suspended {
            Uplink::default()
        } else {
            match Uplink::detect_on(Some(self.tunnel), self.interface) {
                Ok(uplink) => uplink,
                Err(err) => return log::warn!("reading routes: {err}"),
            }
        };
        let interrupted = state.uplink.is_interrupted_by(&new);
        state.uplink = new;
        if interrupted {
            engine.set_network(state.uplink.network());
        }
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::{NetworkManagement::IpHelper::IF_TYPE_ETHERNET_CSMACD, Networking::WinSock::getsockopt};

    use super::*;

    const TUNNEL: u64 = 99;

    fn candidate(luid: u64, if_type: u32, metric: u32, address: &str) -> Candidate {
        let addresses = BTreeSet::from([address.parse().unwrap()]);
        Candidate { luid, index: luid as u32 + 100, if_type, up: true, metric, addresses }
    }

    fn uplink(v4: Option<Candidate>, v6: Option<Candidate>) -> Uplink {
        let path = |c: Option<Candidate>| select(c.into_iter().collect(), Some(TUNNEL));
        Uplink { v4: path(v4), v6: path(v6) }
    }

    #[test]
    fn lowest_metric_wins_outside_of_tunnels() {
        let ethernet = candidate(1, IF_TYPE_ETHERNET_CSMACD, 25, "10.0.0.2");
        let wifi = candidate(2, IF_TYPE_IEEE80211, 50, "10.0.1.2");
        let ours = candidate(TUNNEL, IF_TYPE_ETHERNET_CSMACD, 0, "198.18.0.1");
        let other_vpn = candidate(4, IF_TYPE_PROP_VIRTUAL, 1, "100.64.0.1");
        let all = vec![wifi.clone(), ours.clone(), ethernet.clone(), other_vpn.clone()];
        let path = select(all, Some(TUNNEL)).unwrap();
        assert_eq!((path.luid, path.index, path.kind), (1, 101, Network::Other));

        let unplugged = Candidate { up: false, ..ethernet.clone() };
        let path = select(vec![unplugged, wifi, ours.clone()], Some(TUNNEL)).unwrap();
        assert_eq!((path.luid, path.kind), (2, Network::Wifi));

        let no_address = Candidate { addresses: BTreeSet::new(), ..ethernet };
        assert_eq!(select(vec![no_address, ours, other_vpn], Some(TUNNEL)), None);
    }

    #[test]
    fn mobile_broadband_is_cellular() {
        let path = select(vec![candidate(1, IF_TYPE_WWANPP, 1, "10.0.0.2")], None).unwrap();
        assert_eq!(path.kind, Network::Cellular);
    }

    #[test]
    fn only_real_changes_interrupt() {
        let ethernet = |address: &str| Some(candidate(1, IF_TYPE_ETHERNET_CSMACD, 25, address));
        let wifi = Some(candidate(2, IF_TYPE_IEEE80211, 50, "10.0.0.2"));
        let none = uplink(None, None);
        let home = uplink(ethernet("10.0.0.2"), None);

        assert!(none.is_interrupted_by(&home));
        assert!(home.is_interrupted_by(&none));
        assert!(!none.is_interrupted_by(&none));
        assert!(!home.is_interrupted_by(&home));
        assert!(home.is_interrupted_by(&uplink(ethernet("10.0.0.3"), None)), "new address");
        assert!(home.is_interrupted_by(&uplink(wifi, None)), "same address on another interface");

        let mut metric = home.clone();
        metric.v4 = select(vec![candidate(1, IF_TYPE_ETHERNET_CSMACD, 99, "10.0.0.2")], None);
        assert!(!home.is_interrupted_by(&metric));

        // Router advertisements often arrive after DHCP is done.
        let dual = uplink(ethernet("10.0.0.2"), ethernet("2001:db8::"));
        assert!(!home.is_interrupted_by(&dual));
        assert!(dual.is_interrupted_by(&home));
        assert!(dual.is_interrupted_by(&uplink(ethernet("10.0.0.2"), ethernet("2001:db8:1::"))));
    }

    #[test]
    fn temporary_ipv6_addresses_do_not_count() {
        let identity = |ip: &str| network_identity(ip.parse().unwrap());
        assert_eq!(identity("2001:db8::1234"), identity("2001:db8::abcd:1"));
        assert_ne!(identity("2001:db8::1"), identity("2001:db8:0:1::1"));
        assert_eq!(identity("fe80::1"), None);
        assert_eq!(identity("169.254.1.1"), None);
    }

    #[test]
    fn sockets_are_bound_in_the_right_byte_order() {
        let path = |index| Some(Path { luid: 1, index, kind: Network::Other, addresses: BTreeSet::new() });
        // Interface 1 is the loopback interface, which every computer has.
        let uplink = Uplink { v4: path(1), v6: path(1) };
        for (addr, level, option) in
            [("127.0.0.1:1", IPPROTO_IP, IP_UNICAST_IF), ("[::1]:1", IPPROTO_IPV6, IPV6_UNICAST_IF)]
        {
            let addr: SocketAddr = addr.parse().unwrap();
            let domain = socket2::Domain::for_address(addr);
            let socket = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
            assert!(Uplink::default().bind(&socket, addr).is_err());
            uplink.bind(&socket, addr).unwrap();
            // Unlike writing, reading uses host byte order for both.
            let (mut value, mut len) = (0u32, 4);
            // SAFETY: `value` has room for the option's four bytes.
            let result = unsafe {
                getsockopt(socket.as_raw_socket() as usize, level, option, (&raw mut value).cast(), &mut len)
            };
            assert_eq!((result, value), (0, 1));
        }
    }

    #[test]
    fn detects_without_error() {
        let uplink = Uplink::detect(None).unwrap();
        nameservers(&[&uplink.v4, &uplink.v6].into_iter().flatten().map(|path| path.luid).collect::<Vec<_>>()).unwrap();
    }

    #[test]
    fn nameservers_that_need_the_tunnel_or_a_scope_are_skipped() {
        for (ip, usable) in [
            ("192.168.0.1", true),
            ("2001:db8::53", true),
            ("127.0.0.1", false),
            ("::1", false),
            ("fe80::1", false),
            ("fec0:0:0:ffff::1", false),
        ] {
            assert_eq!(is_usable_nameserver(&ip.parse().unwrap()), usable, "{ip}");
        }
    }
}
