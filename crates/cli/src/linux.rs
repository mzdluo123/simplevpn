//! The parts of the client that depend on Linux.

use std::{
    collections::VecDeque,
    ffi::{CString, OsStr, OsString},
    fs::{self, OpenOptions},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::io::{AsyncBufReadExt, BufReader, Interest, unix::AsyncFd};
use tunnel_core::{DNS_ADDR, Engine, EngineConfig, Outside, fd::FdDevice};
use tunnel_proto::Network;

use crate::{
    client::{Error, Terminal, print_status},
    up::{tool, tool_output},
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
const RESOLVED_NETIF: &str = "/run/systemd/resolve/netif";
const NETWORKD_LINKS: &str = "/run/systemd/netif/links";
/// Tailscale's local stub resolvers, which are unreachable over a physical interface.
const TAILSCALE_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const TAILSCALE_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
/// Stops an infinite rewrite loop if another daemon keeps overwriting `/etc/resolv.conf`.
const REWRITE_WINDOW: Duration = Duration::from_secs(30);
const MAX_REWRITES: usize = 15;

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

/// DNS servers of the uplink network, also while `RESOLV_CONF` names our own.
pub fn nameservers(interfaces: &[&str]) -> io::Result<Vec<String>> {
    if uses_resolved() {
        let mut servers = Vec::new();
        for interface in interfaces {
            if let Ok(output) = tool_output("resolvectl", &["--no-pager", "dns", interface]) {
                for server in parse_link_dns(&output) {
                    if !servers.contains(&server) {
                        servers.push(server);
                    }
                }
            }
        }
        if !servers.is_empty() {
            return Ok(servers);
        }
        // Fallback when no uplink interface is known yet or `resolvectl` is unavailable.
        let path = Path::new(RESOLVED).join("resolv.conf");
        return Ok(parse_nameservers(&fs::read_to_string(path)?));
    }
    let path = if is_ours(&fs::read_to_string(RESOLV_CONF)?) { RESOLV_CONF_BACKUP } else { RESOLV_CONF };
    Ok(parse_nameservers(&fs::read_to_string(path)?))
}

fn parse_link_dns(output: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut in_link = false;
    for line in output.lines() {
        let rest = if let Some((_, rest)) = line.split_once("):") {
            in_link = true;
            rest
        } else if in_link && line.starts_with(char::is_whitespace) {
            line
        } else {
            in_link = false;
            continue;
        };
        for token in rest.split_whitespace() {
            // Strip optional DoT SNI (`ip#servername`).
            let server = token.split('#').next().unwrap_or(token);
            if !server.is_empty() {
                servers.push(server.to_owned());
            }
        }
    }
    servers
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ResolvedDomains {
    global: Vec<String>,
    links: Vec<(String, Vec<String>)>,
}

fn parse_link_domains(output: &str) -> ResolvedDomains {
    enum Target {
        Global,
        Link(usize),
    }
    let mut result = ResolvedDomains::default();
    let mut current = None;
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("Global:") {
            result.global.extend(rest.split_whitespace().map(str::to_owned));
            current = Some(Target::Global);
        } else if let Some(rest) = line.strip_prefix("Link ")
            && let Some((_, after_paren)) = rest.split_once('(')
            && let Some((name, domains)) = after_paren.split_once("):")
        {
            let index = result.links.len();
            result.links.push((name.to_owned(), domains.split_whitespace().map(str::to_owned).collect()));
            current = Some(Target::Link(index));
        } else if line.starts_with(char::is_whitespace) {
            match current {
                Some(Target::Global) => result.global.extend(line.split_whitespace().map(str::to_owned)),
                Some(Target::Link(index)) => {
                    result.links[index].1.extend(line.split_whitespace().map(str::to_owned));
                }
                None => {}
            }
        } else {
            current = None;
        }
    }
    result
}

/// Leaves a link only the domains it names. `None` if it does not carry the catch-all `~.`.
fn without_catch_all(domains: &[String]) -> Option<Vec<String>> {
    if !domains.iter().any(|domain| domain == "~.") {
        return None;
    }
    Some(domains.iter().filter(|domain| domain.as_str() != "~.").cloned().collect())
}

fn set_link_domains(interface: &str, domains: &[String]) -> io::Result<()> {
    let mut args = vec!["domain", interface];
    if domains.is_empty() {
        // Without a domain argument `resolvectl domain <link>` queries instead of clearing.
        args.push("");
    } else {
        args.extend(domains.iter().map(String::as_str));
    }
    tool("resolvectl", &args)
}

fn parse_nameservers(resolv_conf: &str) -> Vec<String> {
    let mut lines = resolv_conf.lines().map(str::split_whitespace);
    let servers =
        lines.by_ref().filter_map(|mut words| words.next().filter(|&word| word == "nameserver").and(words.next()));
    servers.map(str::to_owned).collect()
}

fn should_update_backup(content: &str) -> bool {
    if content.contains("generated by tailscale") {
        return false;
    }
    parse_nameservers(content).iter().filter_map(|ip| ip.parse::<IpAddr>().ok()).any(|ip| match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && v4 != DNS_ADDR && v4 != TAILSCALE_DNS_V4,
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_unicast_link_local() && v6 != TAILSCALE_DNS_V6
        }
    })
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

struct WatchTarget {
    wd: i32,
    /// `None` matches every file in the watched directory.
    file: Option<OsString>,
}

/// Watches directories via `inotify` so atomic renames of `/etc/resolv.conf` and per-link
/// `systemd-resolved` state files are observed reliably.
struct DnsWatch {
    fd: AsyncFd<OwnedFd>,
    targets: Vec<WatchTarget>,
    resolved: bool,
}

#[repr(C, align(4))]
struct InotifyBuffer([u8; 4096]);

impl DnsWatch {
    fn new() -> io::Result<Self> {
        // SAFETY: `inotify_init1` returns a fresh descriptor or -1 on error.
        let fd = unsafe {
            let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        // SAFETY: `OwnedFd` keeps the descriptor open and constant.
        let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
        let resolved = uses_resolved();
        let mut watch = Self { fd, targets: Vec::new(), resolved };
        if resolved {
            let dir_mask = libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE | libc::IN_DELETE;
            watch.try_add(Path::new(RESOLVED), libc::IN_CREATE | libc::IN_MOVED_TO, Some(OsStr::new("netif")));
            watch.try_add(Path::new(RESOLVED), libc::IN_CREATE | libc::IN_MOVED_TO, Some(OsStr::new("resolv.conf")));
            watch.try_add(Path::new(RESOLVED_NETIF), dir_mask, None);
            watch.try_add(Path::new(NETWORKD_LINKS), dir_mask, None);
        } else {
            let mask = libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_CLOSE_WRITE | libc::IN_MODIFY;
            let resolv = Path::new(RESOLV_CONF);
            if let (Some(parent), Some(name)) = (resolv.parent(), resolv.file_name()) {
                watch.try_add(parent, mask, Some(name));
            }
            // If `/etc/resolv.conf` is a symlink elsewhere, watch its target's parent too.
            if let Ok(target) = fs::canonicalize(resolv)
                && target != resolv
                && let (Some(parent), Some(name)) = (target.parent(), target.file_name())
            {
                watch.try_add(parent, mask, Some(name));
            }
        }
        Ok(watch)
    }

    fn try_add(&mut self, dir: &Path, mask: u32, file: Option<&OsStr>) -> bool {
        let Ok(path) = CString::new(dir.as_os_str().as_bytes()) else { return false };
        // SAFETY: `path` is NUL-terminated and `fd` is a valid inotify descriptor.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path.as_ptr(), mask) };
        if wd < 0 {
            return false;
        }
        let file = file.map(OsStr::to_os_string);
        if !self.targets.iter().any(|target| target.wd == wd && target.file == file) {
            self.targets.push(WatchTarget { wd, file });
        }
        true
    }

    async fn changed(&mut self) -> io::Result<()> {
        let mut buf = InotifyBuffer([0u8; 4096]);
        let header = size_of::<libc::inotify_event>();
        loop {
            let mut guard = self.fd.readable().await?;
            let mut matched = false;
            let mut netif_created = false;
            loop {
                // SAFETY: `buf.0` is valid for writes of its length.
                let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.0.as_mut_ptr().cast(), buf.0.len()) };
                if n <= 0 {
                    if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                    }
                    break;
                }
                let n = n as usize;
                let mut offset = 0;
                while offset + header <= n {
                    // SAFETY: `offset + header <= n` and `read_unaligned` needs no alignment.
                    let event = unsafe { buf.0.as_ptr().add(offset).cast::<libc::inotify_event>().read_unaligned() };
                    let name_start = offset + header;
                    let name_end = name_start.saturating_add(event.len as usize).min(n);
                    let raw_name = &buf.0[name_start..name_end];
                    let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
                    let name = OsStr::from_bytes(&raw_name[..end]);
                    if event.mask & libc::IN_IGNORED != 0 {
                        self.targets.retain(|target| target.wd != event.wd);
                    } else if event.mask & libc::IN_Q_OVERFLOW != 0 {
                        matched = true;
                    } else if self.targets.iter().any(|target| {
                        target.wd == event.wd && target.file.as_deref().is_none_or(|expected| expected == name)
                    }) {
                        matched = true;
                        if self.resolved && name == OsStr::new("netif") {
                            netif_created = true;
                        }
                    }
                    offset = name_end;
                }
            }
            if netif_created {
                let dir_mask = libc::IN_MOVED_TO | libc::IN_CLOSE_WRITE | libc::IN_DELETE;
                self.try_add(Path::new(RESOLVED_NETIF), dir_mask, None);
            }
            if matched {
                return Ok(());
            }
        }
    }
}

/// Signals changes of links, addresses, routes and DNS settings.
pub struct Watch {
    netlink: AsyncFd<OwnedFd>,
    dns: DnsWatch,
}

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
        let netlink = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
        let dns = DnsWatch::new()?;
        Ok(Self { netlink, dns })
    }

    /// Returns `true` when links, addresses or routes changed, and `false` for DNS-only changes.
    pub async fn changed(&mut self) -> io::Result<bool> {
        tokio::select! {
            guard = self.netlink.readable() => {
                let mut guard = guard?;
                // The content does not matter, and neither does the error after an overflow.
                let mut buf = [0u8; 4096];
                // SAFETY: `buf` is valid for writes of its length.
                while unsafe { libc::recv(self.netlink.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) } > 0 {}
                if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                }
                Ok(true)
            }
            result = self.dns.changed() => {
                result?;
                Ok(false)
            }
        }
    }
}

/// Another link whose `~.` catch-all routing domain we temporarily stripped.
struct RestrictedLink {
    interface: String,
    original: Vec<String>,
    current: Vec<String>,
}

/// Settings of the system that lead traffic into the tunnel. The routes disappear with the
/// interface; the rest is restored when this is dropped.
pub struct System {
    tunnel: String,
    /// Changed settings of the kernel and their old values.
    kernel: Vec<(PathBuf, String)>,
    using_resolved: bool,
    warned_global_catch_all: bool,
    restricted: Vec<RestrictedLink>,
    replaced_resolv_conf: bool,
    resolv_rewrites: VecDeque<Instant>,
    warned_resolv_fight: bool,
}

impl System {
    pub fn new(tunnel: &str) -> Self {
        Self {
            tunnel: tunnel.into(),
            kernel: Vec::new(),
            using_resolved: false,
            warned_global_catch_all: false,
            restricted: Vec::new(),
            replaced_resolv_conf: false,
            resolv_rewrites: VecDeque::new(),
            warned_resolv_fight: false,
        }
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

    fn set_tunnel_dns(&self) -> io::Result<()> {
        // Settings of an interface disappear with it.
        tool("resolvectl", &["dns", &self.tunnel, &DNS_ADDR.to_string()])?;
        tool("resolvectl", &["domain", &self.tunnel, "~."])?;
        tool("resolvectl", &["default-route", &self.tunnel, "yes"])
    }

    fn set_dns(&mut self) -> io::Result<()> {
        // A crash may have left our own file behind.
        restore_resolv_conf()?;
        if uses_resolved() {
            self.using_resolved = true;
            self.set_tunnel_dns()?;
            return self.keep_dns();
        }
        self.replaced_resolv_conf = true;
        self.keep_dns()
    }

    /// Keeps our tunnel as the sole catch-all DNS resolver. Under `systemd-resolved`, another
    /// interface with `~.` receives every query in parallel with ours; under `/etc/resolv.conf`,
    /// another daemon may overwrite the file at any time.
    pub fn keep_dns(&mut self) -> io::Result<()> {
        if self.using_resolved {
            return self.keep_resolved_dns();
        }
        if !self.replaced_resolv_conf {
            return Ok(());
        }
        keep_resolv_conf(
            Path::new(RESOLV_CONF),
            Path::new(RESOLV_CONF_BACKUP),
            &mut self.resolv_rewrites,
            &mut self.warned_resolv_fight,
        )
    }

    fn keep_resolved_dns(&mut self) -> io::Result<()> {
        let output = tool_output("resolvectl", &["--no-pager", "domain"])?;
        let parsed = parse_link_domains(&output);
        if parsed.global.iter().any(|domain| domain == "~.") && !self.warned_global_catch_all {
            self.warned_global_catch_all = true;
            log::warn!("systemd-resolved has a global ~. routing domain; DNS queries may also go to global servers");
        }
        let mut changed = false;
        let has_own = parsed
            .links
            .iter()
            .any(|(name, domains)| name == &self.tunnel && domains.iter().any(|domain| domain == "~."));
        if !has_own {
            self.set_tunnel_dns()?;
            changed = true;
        }
        for (interface, original) in parsed.links {
            if interface == self.tunnel {
                continue;
            }
            let Some(current) = without_catch_all(&original) else { continue };
            set_link_domains(&interface, &current)?;
            log::info!("{interface} no longer receives every DNS query");
            self.restricted.retain(|other| other.interface != interface);
            self.restricted.push(RestrictedLink { interface, original, current });
            changed = true;
        }
        if changed {
            let _ = tool("resolvectl", &["flush-caches"]);
        }
        Ok(())
    }
}

fn keep_resolv_conf(
    resolv_conf: &Path,
    backup: &Path,
    rewrites: &mut VecDeque<Instant>,
    warned_fight: &mut bool,
) -> io::Result<()> {
    let content = fs::read_to_string(resolv_conf)?;
    if is_ours(&content) {
        return Ok(());
    }
    let initial = !backup.exists();
    if !initial {
        let now = Instant::now();
        while rewrites.front().is_some_and(|at| now.saturating_duration_since(*at) >= REWRITE_WINDOW) {
            rewrites.pop_front();
        }
        if rewrites.len() >= MAX_REWRITES {
            if !*warned_fight {
                *warned_fight = true;
                log::warn!(
                    "another program keeps overwriting {}; pausing rewrites to avoid a loop",
                    resolv_conf.display()
                );
            }
            return Ok(());
        }
        *warned_fight = false;
        rewrites.push_back(now);
    }
    if initial || should_update_backup(&content) {
        fs::write(backup, &content)?;
    }
    // Written in place: the file may be a link or a mount point.
    fs::write(resolv_conf, our_resolv_conf())
}

fn restore_resolv_conf() -> io::Result<()> {
    restore_resolv_conf_at(Path::new(RESOLV_CONF), Path::new(RESOLV_CONF_BACKUP))
}

fn restore_resolv_conf_at(resolv_conf: &Path, backup: &Path) -> io::Result<()> {
    let original = match fs::read(backup) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        original => original?,
    };
    // Somebody else's newer file is left alone.
    if is_ours(&fs::read_to_string(resolv_conf)?) {
        fs::write(resolv_conf, original)?;
    }
    fs::remove_file(backup)
}

impl Drop for System {
    fn drop(&mut self) {
        if self.using_resolved && !self.restricted.is_empty() {
            match tool_output("resolvectl", &["--no-pager", "domain"]) {
                Ok(output) => {
                    let parsed = parse_link_domains(&output);
                    let mut restored = false;
                    for RestrictedLink { interface, original, current } in &self.restricted {
                        let actual = parsed.links.iter().find(|(name, _)| name == interface).map(|(_, d)| d);
                        // Otherwise the interface is gone or another daemon replaced its domains.
                        if actual == Some(current) {
                            if let Err(err) = set_link_domains(interface, original) {
                                log::warn!("restoring DNS domains of {interface}: {err}");
                            } else {
                                restored = true;
                            }
                        }
                    }
                    if restored {
                        let _ = tool("resolvectl", &["flush-caches"]);
                    }
                }
                Err(err) => log::warn!("restoring the DNS settings of other links failed: {err}"),
            }
        }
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

    #[test]
    fn resolved_domains_and_catch_all_are_parsed() {
        let output = "\
Global: ~. corp.test
Link 2 (docker0):
Link 8 (tailscale0): example.ts.net ~.
        ~100.in-addr.arpa ~ts.net
Link 57 (eth0): incus
";
        let parsed = parse_link_domains(output);
        assert_eq!(parsed.global, ["~.", "corp.test"]);
        assert_eq!(
            parsed.links,
            [
                ("docker0".into(), Vec::<String>::new()),
                (
                    "tailscale0".into(),
                    vec!["example.ts.net".into(), "~.".into(), "~100.in-addr.arpa".into(), "~ts.net".into()],
                ),
                ("eth0".into(), vec!["incus".into()]),
            ]
        );
        assert_eq!(
            without_catch_all(&parsed.links[1].1),
            Some(vec!["example.ts.net".into(), "~100.in-addr.arpa".into(), "~ts.net".into()])
        );
        assert_eq!(without_catch_all(&["~.".into()]), Some(Vec::new()));
        assert_eq!(without_catch_all(&parsed.links[2].1), None);
        assert_eq!(without_catch_all(&[]), None);
    }

    #[test]
    fn resolved_link_dns_is_parsed() {
        let output =
            "Link 57 (eth0): 10.177.62.1 1.1.1.1#cloudflare-dns.com\n        2001:4860:4860::8888#dns.google\n";
        assert_eq!(parse_link_dns(output), ["10.177.62.1", "1.1.1.1", "2001:4860:4860::8888"]);
        assert!(parse_link_dns("Link 2 (docker0):\n").is_empty());
    }

    #[test]
    fn resolv_conf_backup_is_preserved_and_loop_bounded() {
        let dir = std::env::temp_dir().join(format!("simplevpn-resolv-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let resolv = dir.join("resolv.conf");
        let backup = dir.join("resolv.conf.simplevpn");
        let mut rewrites = VecDeque::new();
        let mut warned = false;

        fs::write(&resolv, "nameserver 192.0.2.1\n").unwrap();
        keep_resolv_conf(&resolv, &backup, &mut rewrites, &mut warned).unwrap();
        assert!(is_ours(&fs::read_to_string(&resolv).unwrap()));
        assert_eq!(fs::read_to_string(&backup).unwrap(), "nameserver 192.0.2.1\n");
        assert!(rewrites.is_empty());

        // Tailscale overwriting resolv.conf is reverted without clobbering the physical backup.
        fs::write(&resolv, "# resolv.conf(5) file generated by tailscale\nnameserver 100.100.100.100\n").unwrap();
        keep_resolv_conf(&resolv, &backup, &mut rewrites, &mut warned).unwrap();
        assert!(is_ours(&fs::read_to_string(&resolv).unwrap()));
        assert_eq!(fs::read_to_string(&backup).unwrap(), "nameserver 192.0.2.1\n");

        // A real network change updates the backup so restore and uplink lookup use it.
        fs::write(&resolv, "nameserver 198.51.100.2\n").unwrap();
        keep_resolv_conf(&resolv, &backup, &mut rewrites, &mut warned).unwrap();
        assert!(is_ours(&fs::read_to_string(&resolv).unwrap()));
        assert_eq!(fs::read_to_string(&backup).unwrap(), "nameserver 198.51.100.2\n");

        // Rapid repeated overwrites stop after MAX_REWRITES instead of looping forever.
        for _ in 0..MAX_REWRITES {
            fs::write(&resolv, "nameserver 100.100.100.100\n").unwrap();
            keep_resolv_conf(&resolv, &backup, &mut rewrites, &mut warned).unwrap();
        }
        assert!(warned);
        assert!(!is_ours(&fs::read_to_string(&resolv).unwrap()));

        // Restore replaces our file and removes the backup.
        fs::write(&resolv, our_resolv_conf()).unwrap();
        restore_resolv_conf_at(&resolv, &backup).unwrap();
        assert_eq!(fs::read_to_string(&resolv).unwrap(), "nameserver 198.51.100.2\n");
        assert!(!backup.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn inotify_observes_atomic_rename_in_parent_dir() {
        let dir = std::env::temp_dir().join(format!("simplevpn-inotify-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("resolv.conf");
        let temp = dir.join("resolv.conf.tmp");
        fs::write(&target, "nameserver 192.0.2.1\n").unwrap();

        let fd = unsafe { OwnedFd::from_raw_fd(libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC)) };
        let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }.unwrap();
        let mut watch = DnsWatch { fd, targets: Vec::new(), resolved: false };
        let mask = libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_CLOSE_WRITE | libc::IN_MODIFY;
        assert!(watch.try_add(&dir, mask, Some(OsStr::new("resolv.conf"))));

        fs::write(&temp, "nameserver 100.100.100.100\n").unwrap();
        fs::rename(&temp, &target).unwrap();
        tokio::time::timeout(Duration::from_secs(1), watch.changed()).await.unwrap().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}
