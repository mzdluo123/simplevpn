//! The parts of the client that depend on macOS.

use std::{
    ffi::{CStr, c_void},
    io,
    net::SocketAddr,
    num::NonZeroU32,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{Arc, mpsc},
    thread,
};

use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    dictionary::{CFDictionary, CFMutableDictionary},
    propertylist::{CFPropertyList, CFPropertyListSubClass},
    runloop::{CFRunLoop, kCFRunLoopCommonModes},
    string::CFString,
};
use system_configuration::{
    dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext},
    network_configuration::{SCNetworkInterfaceType, get_interfaces},
};
use tokio::sync::Notify;
use tunnel_core::DNS_ADDR;
use tunnel_proto::Network;

use crate::up::tool;

/// As in the app.
pub const MTU: u16 = 8500;

/// More specific than the system's default route, which stays in place for the outer connections.
/// They must not contain 0.0.0.0 or ::, although two halves would be simpler: for a socket bound
/// to an interface, the kernel finds the default route by looking up that address, and a match in
/// the tunnel makes the network unreachable.
const ROUTES_V4: [&str; 8] =
    ["1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1"];
/// The first is for NAT64, the only part of ::/8 in use.
const ROUTES_V6: [&str; 9] =
    ["64:ff9b::/96", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1"];

const STORE: &str = "simplevpn";
const GLOBAL_V4: &str = "State:/Network/Global/IPv4";
const GLOBAL_V6: &str = "State:/Network/Global/IPv6";
/// A pattern for the DNS settings of all services, among them other VPNs.
const SERVICES_DNS: &str = "State:/Network/Service/[^/]+/DNS";

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

/// Creates a utun interface with the next free number. It lives as long as the descriptor.
pub fn create_tun() -> io::Result<(OwnedFd, String)> {
    // SAFETY: a new descriptor that nobody else owns.
    let fd = unsafe {
        OwnedFd::from_raw_fd(check(libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL))?)
    };
    // SAFETY: all-zero is a valid `ctl_info`, `sockaddr_ctl` and name. The calls get pointers to
    // these with their sizes.
    unsafe {
        check(libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (to, from) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
            *to = *from as libc::c_char;
        }
        check(libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info))?;
        let mut address: libc::sockaddr_ctl = std::mem::zeroed();
        address.sc_len = size_of_val(&address) as u8;
        address.sc_family = libc::AF_SYSTEM as u8;
        address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
        address.sc_id = info.ctl_id;
        check(libc::connect(fd.as_raw_fd(), (&raw const address).cast(), size_of_val(&address) as u32))?;
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        let mut len = name.len() as libc::socklen_t;
        check(libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut len,
        ))?;
        let name = CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned();
        Ok((fd, name))
    }
}

pub fn bind(socket: &socket2::Socket, addr: SocketAddr, interface: &str) -> io::Result<()> {
    let name = std::ffi::CString::new(interface)?;
    // SAFETY: `name` is a C string.
    let index = NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) });
    let index = Some(index.ok_or_else(io::Error::last_os_error)?);
    if addr.is_ipv4() { socket.bind_device_by_index_v4(index) } else { socket.bind_device_by_index_v6(index) }
}

fn open_store() -> io::Result<SCDynamicStore> {
    SCDynamicStoreBuilder::new(STORE).build().ok_or_else(|| io::Error::other("opening the dynamic store failed"))
}

fn read(store: &SCDynamicStore, key: &str, name: &'static str) -> Option<CFType> {
    let state = store.get(key).and_then(CFPropertyList::downcast_into::<CFDictionary>)?;
    let value = *state.find(CFString::from_static_string(name).as_CFTypeRef())?;
    // SAFETY: the values of a property list are CoreFoundation objects.
    Some(unsafe { CFType::wrap_under_get_rule(value) })
}

fn read_text(store: &SCDynamicStore, key: &str, name: &'static str) -> Option<String> {
    read(store, key, name)?.downcast::<CFString>().map(|text| text.to_string())
}

/// The interface of the service that the system prefers. Our routes do not influence it.
pub fn default_interface(v4: bool) -> io::Result<Option<String>> {
    Ok(read_text(&open_store()?, if v4 { GLOBAL_V4 } else { GLOBAL_V6 }, "PrimaryInterface"))
}

/// DNS servers of the preferred service, chosen by the user or else by the network. The global
/// ones may belong to another VPN and be out of reach from the physical interface.
pub fn nameservers(_interfaces: &[&str]) -> io::Result<Vec<String>> {
    let store = open_store()?;
    let service = [GLOBAL_V4, GLOBAL_V6].iter().find_map(|key| read_text(&store, key, "PrimaryService"));
    let Some(service) = service else { return Ok(Vec::new()) };
    let servers = ["Setup", "State"].iter().find_map(|domain| {
        let key = format!("{domain}:/Network/Service/{service}/DNS");
        read(&store, &key, "ServerAddresses")?.downcast::<CFArray>()
    });
    // SAFETY: as in `read`.
    let text = |item: *const c_void| unsafe { CFType::wrap_under_get_rule(item) }.downcast::<CFString>();
    let servers = servers.iter().flat_map(|servers| servers.iter().filter_map(|item| text(*item)));
    Ok(servers.map(|server| server.to_string()).collect())
}

pub fn kind(interface: &str) -> Network {
    let interfaces = get_interfaces();
    let found = interfaces.iter().find(|i| i.bsd_name().is_some_and(|name| name == interface));
    match found.and_then(|i| i.interface_type()) {
        Some(SCNetworkInterfaceType::IEEE80211) => Network::Wifi,
        Some(SCNetworkInterfaceType::WWAN) => Network::Cellular,
        _ => Network::Other,
    }
}

/// Leaves DNS settings only the domains they name. None if they do not match every query.
fn without_catch_all(settings: &CFDictionary) -> Option<CFDictionary> {
    // SAFETY: the keys are strings, and the values of a property list are CoreFoundation objects.
    let settings: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_get_rule(settings.as_concrete_TypeRef()) };
    let list = |name| -> Option<Vec<CFType>> {
        let list = settings.find(CFString::from_static_string(name))?.downcast::<CFArray>()?;
        // SAFETY: as above.
        Some(list.iter().map(|item| unsafe { CFType::wrap_under_get_rule(*item) }).collect())
    };
    let domains = list("SupplementalMatchDomains")?;
    let catch_all = |index: usize| {
        let domain = domains.get(index).and_then(|domain| domain.downcast::<CFString>());
        domain.is_some_and(|domain| domain.char_len() == 0)
    };
    if !(0..domains.len()).any(catch_all) {
        return None;
    }
    let mut result = CFMutableDictionary::from(&settings);
    // The orders belong to the domains at the same positions.
    for name in ["SupplementalMatchDomains", "SupplementalMatchOrders"] {
        if let Some(items) = list(name) {
            let kept = items.into_iter().enumerate().filter(|(index, _)| !catch_all(*index));
            let kept: Vec<CFType> = kept.map(|(_, item)| item).collect();
            result.set(CFString::from_static_string(name), CFArray::from_CFTypes(&kept).as_CFType());
        }
    }
    Some(result.to_immutable().into_untyped())
}

/// Signals changes of addresses, of the preferred interface and of DNS settings.
pub struct Watch(Arc<Notify>);

impl Watch {
    pub fn new() -> io::Result<Self> {
        let changed = Arc::new(Notify::new());
        let (ready, is_ready) = mpsc::channel();
        let info = changed.clone();
        // Runs until the process ends.
        thread::Builder::new().name("network".into()).spawn(move || {
            let context =
                SCDynamicStoreCallBackContext { callout: |_, _, changed: &mut Arc<Notify>| changed.notify_one(), info };
            let source = SCDynamicStoreBuilder::new(STORE).callback_context(context).build().and_then(|store| {
                let patterns =
                    ["State:/Network/Global/IPv[46]", "State:/Network/Interface/[^/]+/(IPv[46]|Link)", SERVICES_DNS];
                let patterns = CFArray::from_CFTypes(&patterns.map(CFString::from_static_string));
                let watching = store.set_notification_keys(&CFArray::<CFString>::from_CFTypes(&[]), &patterns);
                watching.then(|| store.create_run_loop_source())?
            });
            let _ = ready.send(source.is_some());
            if let Some(source) = source {
                // SAFETY: a constant of the system.
                CFRunLoop::get_current().add_source(&source, unsafe { kCFRunLoopCommonModes });
                CFRunLoop::run_current();
            }
        })?;
        if is_ready.recv() == Ok(true) {
            Ok(Self(changed))
        } else {
            Err(io::Error::other("watching the network failed"))
        }
    }

    pub async fn changed(&mut self) -> io::Result<bool> {
        self.0.notified().await;
        Ok(true)
    }
}

/// DNS settings of another service that no longer match every query.
struct Restricted {
    key: String,
    original: CFPropertyList,
    current: CFPropertyList,
}

/// Settings of the system that lead traffic into the tunnel. They disappear with the process,
/// however it ends. Only `restricted` needs an orderly end to be undone.
pub struct System {
    tunnel: String,
    /// Owns the DNS settings.
    dns: Option<SCDynamicStore>,
    restricted: Vec<Restricted>,
}

impl System {
    pub fn new(tunnel: &str) -> Self {
        Self { tunnel: tunnel.into(), dns: None, restricted: Vec::new() }
    }

    pub fn prepare_uplink(&mut self, _: &str) {}

    fn dns_key(&self) -> String {
        format!("State:/Network/Service/simplevpn-{}/DNS", self.tunnel)
    }

    /// Makes ours the only DNS server for every query. Among several, the system ignores
    /// SupplementalMatchOrders and prefers an arbitrary one, and that of another VPN may ask the
    /// physical network. Domains that other services name stay with them. They write their
    /// settings anew at any time, so this runs after every change.
    pub fn keep_dns(&mut self) -> io::Result<()> {
        let store = open_store()?;
        let own = self.dns_key();
        let Some(keys) = store.get_keys(SERVICES_DNS) else { return Ok(()) };
        for key in keys.iter().map(|key| key.to_string()).filter(|key| *key != own) {
            let Some(original) = store.get(key.as_str()) else { continue };
            let settings = original.downcast::<CFDictionary>();
            let Some(settings) = settings.and_then(|settings| without_catch_all(&settings)) else { continue };
            let current = settings.to_CFPropertyList();
            if !store.set_raw(key.as_str(), &current) {
                return Err(io::Error::other(format!("changing {key} failed")));
            }
            log::info!("{key} no longer receives every DNS query");
            self.restricted.retain(|other| other.key != key);
            self.restricted.push(Restricted { key, original, current });
        }
        Ok(())
    }

    pub fn redirect(&mut self) -> io::Result<()> {
        let tunnel = self.tunnel.as_str();
        let mtu = MTU.to_string();
        let v4 = [tunnel, "inet", "198.18.0.1", "198.18.0.1", "netmask", "255.255.255.255", "mtu", &mtu, "up"];
        tool("/sbin/ifconfig", &v4)?;
        tool("/sbin/ifconfig", &[tunnel, "inet6", "fc00::1", "prefixlen", "128"])?;
        for (family, routes) in [("-inet", &ROUTES_V4[..]), ("-inet6", &ROUTES_V6[..])] {
            for route in routes {
                tool("/sbin/route", &["-q", "-n", "add", family, route, "-interface", tunnel])?;
            }
        }
        self.dns = Some(self.set_dns()?);
        self.keep_dns()
    }

    fn set_dns(&self) -> io::Result<SCDynamicStore> {
        let failed = || io::Error::other("setting the DNS server failed");
        // Session keys are removed when the session ends.
        let store = SCDynamicStoreBuilder::new(STORE).session_keys(true).build().ok_or_else(failed)?;
        let list = |item: &str| CFArray::from_CFTypes(&[CFString::new(item)]).as_CFType();
        let settings = CFDictionary::from_CFType_pairs(&[
            (CFString::new("ServerAddresses"), list(&DNS_ADDR.to_string())),
            // The empty domain matches every query.
            (CFString::new("SupplementalMatchDomains"), list("")),
        ]);
        if store.set(self.dns_key().as_str(), settings.to_untyped()) { Ok(store) } else { Err(failed()) }
    }
}

impl Drop for System {
    fn drop(&mut self) {
        if self.restricted.is_empty() {
            return;
        }
        let Ok(store) = open_store() else { return log::warn!("restoring the DNS settings of other services failed") };
        for Restricted { key, original, current } in &self.restricted {
            // Otherwise the service has ended or replaced them.
            if store.get(key.as_str()).as_ref() == Some(current) && !store.set_raw(key.as_str(), original) {
                log::warn!("restoring {key} failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core_foundation::number::CFNumber;

    use super::*;

    fn dns(domains: &[&str], orders: Option<&[i32]>) -> CFDictionary {
        let domains: Vec<_> = domains.iter().map(|domain| CFString::new(domain)).collect();
        let servers = CFArray::from_CFTypes(&[CFString::new("100.100.100.100")]);
        let mut pairs = vec![
            (CFString::new("ServerAddresses"), servers.as_CFType()),
            (CFString::new("SupplementalMatchDomains"), CFArray::from_CFTypes(&domains).as_CFType()),
        ];
        if let Some(orders) = orders {
            let orders: Vec<_> = orders.iter().map(|order| CFNumber::from(*order)).collect();
            pairs.push((CFString::new("SupplementalMatchOrders"), CFArray::from_CFTypes(&orders).as_CFType()));
        }
        CFDictionary::from_CFType_pairs(&pairs).into_untyped()
    }

    #[test]
    fn other_services_keep_only_the_domains_they_name() {
        let check = |before: CFDictionary, after: Option<CFDictionary>| {
            let result = without_catch_all(&before);
            assert_eq!(result.map(|d| d.to_CFPropertyList()), after.map(|d| d.to_CFPropertyList()));
        };
        // As Tailscale sets them.
        check(dns(&["", "example.ts.net."], None), Some(dns(&["example.ts.net."], None)));
        check(
            dns(&["a.example", "", "b.example"], Some(&[1, 2, 3])),
            Some(dns(&["a.example", "b.example"], Some(&[1, 3]))),
        );
        check(dns(&[""], None), Some(dns(&[], None)));
        // Nothing to change, or each change would cause the next.
        check(dns(&["example.ts.net."], None), None);
        check(dns(&[], None), None);
        check(CFDictionary::from_CFType_pairs(&[] as &[(CFString, CFType)]).into_untyped(), None);
    }

    #[test]
    fn reads_the_network_without_error() {
        for v4 in [true, false] {
            if let Some(interface) = default_interface(v4).unwrap() {
                kind(&interface);
            }
        }
        for server in nameservers(&[]).unwrap() {
            assert!(server.split('%').next().unwrap().parse::<std::net::IpAddr>().is_ok(), "{server}");
        }
    }
}
