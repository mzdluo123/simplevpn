//! The parts of the client that depend on Linux.

use std::{
    fs::{self, OpenOptions},
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::io::{AsyncBufReadExt, BufReader, Interest, unix::AsyncFd};
use tunnel_core::{DNS_ADDR, Engine, EngineConfig, Outside, fd::FdDevice};
use tunnel_proto::Network;

use crate::{
    client::{Error, Terminal, print_status},
    up::tool,
};

/// A packet holds a whole frame of the tunnel, so nothing is split.
pub const MTU: u16 = 16444;

const TUNNEL: &str = "simplevpn";
/// Together they cover everything, but are more specific than the system's default route, which
/// stays in place for the outer connections.
const ROUTES_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const ROUTES_V6: [&str; 2] = ["::/1", "8000::/1"];

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Exists while the tunnel runs, and after a crash.
const RESOLV_CONF_BACKUP: &str = "/etc/resolv.conf.simplevpn";
const RESOLVED: &str = "/run/systemd/resolve";

/// Opens a TUN interface, creating it if necessary.
pub fn open_tun(name: &str) -> io::Result<OwnedFd> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    // SAFETY: all-zero is a valid `ifreq`.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= request.ifr_name.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes one `ifreq`.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

/// Creates the interface of `up`. It lives as long as the descriptor.
pub fn create_tun() -> io::Result<(OwnedFd, String)> {
    Ok((open_tun(TUNNEL)?, TUNNEL.into()))
}

pub fn bind(socket: &socket2::Socket, _: SocketAddr, interface: &str) -> io::Result<()> {
    socket.bind_device(Some(interface.as_bytes()))
}

/// Metric and interface of a line in the kernel's table, if it is a default route.
type Parse = fn(&str) -> Option<(u32, &str)>;

/// The interface of the best default route.
pub fn default_interface(v4: bool) -> io::Result<Option<String>> {
    let (path, parse) =
        if v4 { ("/proc/net/route", default_v4 as Parse) } else { ("/proc/net/ipv6_route", default_v6 as Parse) };
    let table = match fs::read_to_string(path) {
        // No IPv6 in this kernel.
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        table => table?,
    };
    let is_up =
        |name: &str| fs::read_to_string(format!("/sys/class/net/{name}/operstate")).is_ok_and(|s| s != "down\n");
    let best = table.lines().filter_map(parse).filter(|(_, name)| is_up(name)).min();
    Ok(best.map(|(_, name)| name.to_owned()))
}

const RTF_UP: u32 = 1;
const RTF_REJECT: u32 = 0x200;

fn is_usable(flags: &str) -> bool {
    u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & (RTF_UP | RTF_REJECT) == RTF_UP)
}

fn default_v4(line: &str) -> Option<(u32, &str)> {
    let fields: Vec<_> = line.split_whitespace().collect();
    let [name, "00000000", _, flags, _, _, metric, "00000000", ..] = fields[..] else { return None };
    is_usable(flags).then_some((metric.parse().ok()?, name))
}

fn default_v6(line: &str) -> Option<(u32, &str)> {
    let fields: Vec<_> = line.split_whitespace().collect();
    let ["00000000000000000000000000000000", "00", _, _, _, metric, _, _, flags, name] = fields[..] else {
        return None;
    };
    is_usable(flags).then_some((u32::from_str_radix(metric, 16).ok()?, name))
}

fn uses_resolved() -> bool {
    fs::canonicalize(RESOLV_CONF).is_ok_and(|path| path.starts_with(RESOLVED))
}

/// DNS servers of the network, also while `RESOLV_CONF` names our own.
pub fn nameservers() -> io::Result<Vec<String>> {
    let path = if uses_resolved() {
        // The servers of all interfaces, unlike the file that names the local resolver.
        Path::new(RESOLVED).join("resolv.conf")
    } else if is_ours(&fs::read_to_string(RESOLV_CONF)?) {
        RESOLV_CONF_BACKUP.into()
    } else {
        RESOLV_CONF.into()
    };
    Ok(parse_nameservers(&fs::read_to_string(path)?))
}

fn parse_nameservers(resolv_conf: &str) -> Vec<String> {
    let mut lines = resolv_conf.lines().map(str::split_whitespace);
    let servers =
        lines.by_ref().filter_map(|mut words| words.next().filter(|&word| word == "nameserver").and(words.next()));
    servers.map(str::to_owned).collect()
}

fn our_resolv_conf() -> String {
    format!("# Written by simplevpn, the original is in {RESOLV_CONF_BACKUP}\nnameserver {DNS_ADDR}\n")
}

fn is_ours(resolv_conf: &str) -> bool {
    resolv_conf == our_resolv_conf()
}

pub fn kind(interface: &str) -> Network {
    if Path::new("/sys/class/net").join(interface).join("wireless").exists() {
        Network::Wifi
    } else if interface.starts_with("ww") {
        Network::Cellular
    } else {
        Network::Other
    }
}

/// Signals changes of links, addresses and routes.
pub struct Watch(AsyncFd<OwnedFd>);

impl Watch {
    pub fn new() -> io::Result<Self> {
        let groups = libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV6_ROUTE;
        // SAFETY: the new descriptor has no other owner, and all-zero is a valid `sockaddr_nl`.
        let fd = unsafe {
            let kind = libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
            let fd = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(fd);
            let mut address: libc::sockaddr_nl = std::mem::zeroed();
            address.nl_family = libc::AF_NETLINK as u16;
            address.nl_groups = groups as u32;
            if libc::bind(fd.as_raw_fd(), (&raw const address).cast(), size_of_val(&address) as u32) < 0 {
                return Err(io::Error::last_os_error());
            }
            fd
        };
        // SAFETY: an `OwnedFd` keeps its descriptor open and never changes it.
        Ok(Self(unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?))
    }

    pub async fn changed(&mut self) -> io::Result<()> {
        let mut guard = self.0.readable().await?;
        // The content does not matter, and neither does the error after an overflow.
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is valid for writes of its length.
        while unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) } > 0 {}
        if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            guard.clear_ready();
        }
        Ok(())
    }
}

/// Settings of the system that lead traffic into the tunnel. The routes disappear with the
/// interface; the rest is restored when this is dropped.
pub struct System {
    tunnel: String,
    /// Changed settings of the kernel and their old values.
    kernel: Vec<(PathBuf, String)>,
    replaced_resolv_conf: bool,
}

impl System {
    pub fn new(tunnel: &str) -> Self {
        Self { tunnel: tunnel.into(), kernel: Vec::new(), replaced_resolv_conf: false }
    }

    /// Strict reverse path filtering drops the server's answers, because the best route to it
    /// leads into the tunnel.
    pub fn prepare_uplink(&mut self, interface: &str) {
        let path = |name: &str| Path::new("/proc/sys/net/ipv4/conf").join(name).join("rp_filter");
        let read = |name| fs::read_to_string(path(name)).unwrap_or_default().trim().to_owned();
        let own = read(interface);
        // The kernel uses the higher of the two.
        if own.as_str().max(&read("all")) != "1" {
            return;
        }
        match fs::write(path(interface), "2") {
            Ok(()) => self.kernel.push((path(interface), own)),
            Err(err) => log::warn!("strict reverse path filtering on {interface} may block the tunnel: {err}"),
        }
    }

    pub fn redirect(&mut self) -> io::Result<()> {
        let tunnel = self.tunnel.clone();
        tool("ip", &["address", "add", "198.18.0.1/32", "dev", &tunnel])?;
        tool("ip", &["link", "set", &tunnel, "mtu", &MTU.to_string(), "up"])?;
        for route in ROUTES_V4 {
            tool("ip", &["route", "add", route, "dev", &tunnel])?;
        }
        let v6_disabled = fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{tunnel}/disable_ipv6"));
        if v6_disabled.is_ok_and(|value| value.trim() == "0") {
            tool("ip", &["-6", "address", "add", "fc00::1/128", "dev", &tunnel, "nodad"])?;
            for route in ROUTES_V6 {
                tool("ip", &["-6", "route", "add", route, "dev", &tunnel])?;
            }
        } else {
            log::warn!("IPv6 is disabled and does not go through the tunnel");
        }
        self.set_dns()
    }

    fn set_dns(&mut self) -> io::Result<()> {
        // A crash may have left our own file behind.
        restore_resolv_conf()?;
        if uses_resolved() {
            // Settings of an interface disappear with it.
            tool("resolvectl", &["dns", &self.tunnel, &DNS_ADDR.to_string()])?;
            tool("resolvectl", &["domain", &self.tunnel, "~."])?;
            return tool("resolvectl", &["default-route", &self.tunnel, "yes"]);
        }
        self.replaced_resolv_conf = true;
        self.keep_dns()
    }

    /// Whoever manages the network may have written the DNS servers of a new one.
    pub fn keep_dns(&mut self) -> io::Result<()> {
        if !self.replaced_resolv_conf || is_ours(&fs::read_to_string(RESOLV_CONF)?) {
            return Ok(());
        }
        // Written in place: the file may be a link or a mount point.
        fs::copy(RESOLV_CONF, RESOLV_CONF_BACKUP)?;
        fs::write(RESOLV_CONF, our_resolv_conf())
    }
}

fn restore_resolv_conf() -> io::Result<()> {
    let original = match fs::read(RESOLV_CONF_BACKUP) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        original => original?,
    };
    // Somebody else's newer file is left alone.
    if is_ours(&fs::read_to_string(RESOLV_CONF)?) {
        fs::write(RESOLV_CONF, original)?;
    }
    fs::remove_file(RESOLV_CONF_BACKUP)
}

impl Drop for System {
    fn drop(&mut self) {
        if self.replaced_resolv_conf
            && let Err(err) = restore_resolv_conf()
        {
            log::error!("restoring {RESOLV_CONF}: {err}");
        }
        for (path, value) in self.kernel.drain(..).rev() {
            // Fails if the interface is gone, and the setting with it.
            let _ = fs::write(path, value);
        }
    }
}

/// Runs the tunnel on an existing interface, with standard input standing in for the system's
/// events.
pub async fn run(config: EngineConfig, terminal: Terminal, outside: Outside, tun: &str) -> Result<(), Error> {
    let device = FdDevice::new();
    let engine = Engine::start(config, Arc::new(terminal), outside, device.sink()).map_err(|err| format!("{err:?}"))?;
    device.attach(open_tun(tun)?, &engine, MTU)?;
    follow_commands(&engine).await?;
    engine.stop();
    Ok(())
}

async fn follow_commands(engine: &Arc<Engine>) -> Result<(), Error> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["network", "none"] => engine.set_network(None),
            ["network", name] => engine.set_network(Some(serde_json::from_value(name.into())?)),
            ["screen", state] => engine.set_interactive(state == "on"),
            ["status"] => print_status(&engine.status()),
            ["probe", seconds] => {
                let (engine, seconds) = (engine.clone(), seconds.parse()?);
                tokio::spawn(async move {
                    println!("probe {:?}", engine.probe(seconds).await);
                });
            }
            ["logout"] => println!("logout {:?}", engine.logout().await),
            ["quit"] => return Ok(()),
            _ => eprintln!("unknown command"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_routes_are_recognized() {
        let v4 = |line| default_v4(line);
        assert_eq!(v4("eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0"), Some((100, "eth0")));
        assert_eq!(v4("tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0"), None, "half of the addresses");
        assert_eq!(v4("eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0"), None);
        assert_eq!(v4("*\t00000000\t00000000\t0200\t0\t0\t0\t00000000\t0\t0\t0"), None, "unreachable");

        let zero = "00000000000000000000000000000000";
        let v6 = |len: &str, flags: &str| {
            default_v6(&format!("{zero} {len} {zero} 00 {zero} 00000400 00000001 00000000 {flags} eth0"))
                .map(|(metric, name)| (metric, name.to_owned()))
        };
        assert_eq!(v6("00", "00000003"), Some((1024, "eth0".into())));
        assert_eq!(v6("01", "00000001"), None);
        assert_eq!(v6("00", "00200200"), None, "unreachable");
    }

    #[test]
    fn nameservers_are_read_from_resolv_conf() {
        let text = "# nameserver 192.0.2.1\nsearch example.com\nnameserver 192.0.2.2\n nameserver\t2001:db8::1 # x\n";
        assert_eq!(parse_nameservers(text), ["192.0.2.2", "2001:db8::1"]);
    }
}
