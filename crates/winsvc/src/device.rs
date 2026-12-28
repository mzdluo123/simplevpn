//! The Wintun interface and its addresses, routes and firewall rules. All of it belongs to the
//! process: Windows removes the interface, and with it the configuration, when the process ends.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::{runtime::Handle, sync::Notify, time::timeout};
use tunnel_core::{DNS_ADDR, Engine, PacketSink};
use windows_sys::Win32::{
    Foundation::ERROR_NOT_FOUND,
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry, InitializeIpForwardEntry,
            InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
            SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{ADDRESS_FAMILY, IpDadStatePreferred, RouterDiscoveryDisabled},
};
use wintun::{Adapter, Session, Wintun};

use crate::{
    firewall::Firewall,
    nrpt::{self, Nrpt},
    uplink::{Watch, adapter_dns_suffixes, ip_interface, tailscale_interfaces},
    win::{check, family, to_sockaddr},
};

pub const MTU: u16 = 8500;

const NAME: &str = "SimpleVPN";
/// Always the same, so that Windows does not record a new network with every connection.
const ADAPTER_GUID: u128 = 0x8a6d0f43_52c7_4be1_b0a4_6d7c1f29e35b;
const RING_CAPACITY: u32 = 4 << 20;
const V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const V6: Ipv6Addr = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1);
/// TCP/IP attaches to a new interface with some delay.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(10);
/// IPv6 attaches together with IPv4 unless it is disabled on this computer.
const ATTACH_TIMEOUT_V6: Duration = Duration::from_secs(2);

/// Loads the library that the installer put next to the service, never another one.
fn library() -> io::Result<Wintun> {
    // Never unloaded: Wintun may still be cleaning up on a thread of its own.
    static LIBRARY: Mutex<Option<Wintun>> = Mutex::new(None);
    let mut library = LIBRARY.lock().unwrap();
    if let Some(library) = &*library {
        return Ok(library.clone());
    }
    let path = std::env::current_exe()?.with_file_name("wintun.dll");
    // SAFETY: only administrators can write to the service's directory, and the installer puts
    // the official library there.
    let loaded = unsafe { wintun::load_from_path(path) }.map_err(io::Error::other)?;
    Ok(library.insert(loaded).clone())
}

/// Removes interfaces and NRPT edits that a crashed service left behind.
pub fn remove_stale() -> io::Result<()> {
    if let Err(err) = nrpt::restore_stale() {
        log::warn!("restoring stale NRPT backup: {err}");
    }
    // Wintun cleans up after opening as well as creating. The interface itself is long gone, so
    // opening is expected to fail.
    let _ = Adapter::open(&library()?, NAME);
    Ok(())
}

pub struct Device {
    session: Arc<Session>,
    luid: u64,
    firewall: Arc<Firewall>,
    nrpt: Arc<Nrpt>,
}

impl Device {
    /// Creates the interface and directs all traffic into it. Blocks for a second or more; must
    /// be called on a blocking thread of the runtime.
    pub fn open() -> io::Result<Self> {
        let adapter = Adapter::create(&library()?, NAME, NAME, Some(ADAPTER_GUID))
            .map_err(|err| io::Error::other(format!("{err}: {}", io::Error::last_os_error())))?;
        // SAFETY: a LUID is always valid as an integer.
        let luid = unsafe { adapter.get_luid().Value };
        configure(luid, V4.into(), ATTACH_TIMEOUT)?;
        let ipv6 = configure(luid, V6.into(), ATTACH_TIMEOUT_V6);
        adapter.set_dns_servers(&[DNS_ADDR.into()]).map_err(io::Error::other)?;
        let firewall = Arc::new(Firewall::block_outside(luid)?);
        let nrpt = Arc::new(Nrpt::new());
        let session = Arc::new(adapter.start_session(RING_CAPACITY).map_err(io::Error::other)?);
        add_default_route(luid, Ipv4Addr::UNSPECIFIED.into())?;
        match ipv6 {
            Ok(()) => add_default_route(luid, Ipv6Addr::UNSPECIFIED.into())?,
            // Without the interface there is no way out for IPv6: the firewall covers the others.
            Err(err) if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) => log::info!("IPv6 is disabled"),
            Err(err) => return Err(err),
        }
        let device = Self { session, luid, firewall, nrpt };
        device.sync_coexistence();
        Ok(device)
    }

    pub fn luid(&self) -> u64 {
        self.luid
    }

    pub fn firewall(&self) -> Arc<Firewall> {
        self.firewall.clone()
    }

    pub fn nrpt(&self) -> Arc<Nrpt> {
        self.nrpt.clone()
    }

    /// Permits Tailscale's virtual adapter in WFP and strips competing catch-all `.` NRPT rules.
    pub fn sync_coexistence(&self) {
        sync_coexistence(self.luid, &self.firewall, &self.nrpt);
    }

    /// Restores any NRPT catch-all rules modified while the tunnel ran.
    pub fn restore_nrpt(&self) {
        self.nrpt.restore();
    }

    /// Writes packets for the applications. Holds no claim on the session, because the engine's
    /// tasks may outlive it for a moment and the interface has to disappear when the tunnel stops.
    pub fn sink(&self) -> PacketSink {
        let session = Arc::downgrade(&self.session);
        Arc::new(move |data| write(&session, data))
    }

    /// Moves packets from the applications into the engine until `shutdown`. Runs on a thread of
    /// its own.
    pub fn reader(&self, engine: Arc<Engine>, runtime: Handle) -> impl FnOnce() -> Result<(), wintun::Error> + use<> {
        let session = self.session.clone();
        move || loop {
            // Waits for the driver's event when the ring is empty.
            match session.receive_blocking() {
                // Waiting for a busy stack leaves packets in the ring instead of dropping them.
                Ok(packet) => runtime.block_on(engine.input_wait(packet.bytes())),
                Err(wintun::Error::ShuttingDown) => return Ok(()),
                Err(err) => return Err(err),
            }
        }
    }

    /// Ends the reader.
    pub fn shutdown(&self) {
        if let Err(err) = self.session.shutdown() {
            log::error!("stopping the reader: {err}");
        }
    }
}

fn write(session: &Weak<Session>, data: &[u8]) {
    let (Some(session), Ok(len)) = (session.upgrade(), u16::try_from(data.len())) else { return };
    // Fails when the ring is full; the packet is dropped as by any network interface.
    if let Ok(mut packet) = session.allocate_send_packet(len) {
        packet.bytes_mut().copy_from_slice(data);
        session.send_packet(packet);
    }
}

/// Waits until the address family is available on the interface.
fn attached(family: ADDRESS_FAMILY, luid: NET_LUID_LH, patience: Duration) -> io::Result<MIB_IPINTERFACE_ROW> {
    let watch = Watch::new(Arc::new(Notify::new()))?;
    let wait = async {
        loop {
            match ip_interface(family, luid) {
                Err(err) if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) => watch.changed().await,
                result => return result,
            }
        }
    };
    Handle::current()
        .block_on(async { timeout(patience, wait).await })
        .unwrap_or_else(|_| Err(io::Error::from_raw_os_error(ERROR_NOT_FOUND as i32)))
}

fn configure(luid: u64, address: IpAddr, patience: Duration) -> io::Result<()> {
    let luid = NET_LUID_LH { Value: luid };
    let mut interface = attached(family(address), luid, patience)?;
    interface.UseAutomaticMetric = false;
    interface.Metric = 0;
    interface.NlMtu = MTU.into();
    interface.DadTransmits = 0;
    interface.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    // The value read for IPv4 is not accepted back.
    interface.SitePrefixLength = 0;
    // SAFETY: a complete row that was just read.
    check(unsafe { SetIpInterfaceEntry(&mut interface) })?;

    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: fills in the defaults of the row.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = to_sockaddr(address);
    row.OnLinkPrefixLength = if address.is_ipv4() { 32 } else { 128 };
    // Nobody else is on this link, so the address is usable at once.
    row.DadState = IpDadStatePreferred;
    // SAFETY: the row is initialized.
    check(unsafe { CreateUnicastIpAddressEntry(&row) })
}

/// `any` is the unspecified address of the family.
fn add_default_route(luid: u64, any: IpAddr) -> io::Result<()> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: fills in the defaults of the row.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.DestinationPrefix.Prefix = to_sockaddr(any);
    row.DestinationPrefix.PrefixLength = 0;
    row.NextHop = to_sockaddr(any);
    row.Metric = 0;
    // SAFETY: the row is initialized.
    check(unsafe { CreateIpForwardEntry2(&row) })
}

/// Keeps Tailscale's virtual adapter permitted in WFP (so inner tailnet traffic works while
/// physical adapters stay blocked) and strips competing catch-all `.` NRPT overrides.
pub(crate) fn sync_coexistence(tunnel: u64, firewall: &Firewall, nrpt: &Nrpt) {
    let tailscale = match tailscale_interfaces(tunnel) {
        Ok(luids) => luids,
        Err(err) => {
            log::warn!("scanning virtual interfaces: {err}");
            Vec::new()
        }
    };
    if let Err(err) = firewall.set_extra_interfaces(&tailscale) {
        log::warn!("updating firewall rules for Tailscale: {err}");
    }
    let suffixes = match adapter_dns_suffixes(&tailscale) {
        Ok(suffixes) => suffixes,
        Err(err) => {
            log::warn!("reading Tailscale DNS suffixes: {err}");
            Vec::new()
        }
    };
    if let Err(err) = nrpt.keep_dns(&suffixes) {
        log::warn!("updating NRPT rules: {err}");
    }
}
