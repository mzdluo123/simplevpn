//! Sends at a fixed rate with the tcp-brutal kernel module
//! (<https://github.com/HyNetworks/tcp-brutal>) instead of probing for bandwidth.

use std::{
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::fd::{AsFd, AsRawFd},
};

use socket2::SockRef;

const ALGORITHM: &[u8] = b"brutal";
const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
const TCP_BRUTAL_VERSION: libc::c_int = 23302;
/// The first version with groups. Older ones would give every connection the full rate.
const MIN_VERSION: u32 = 2 << 16;
/// Congestion window in tenths of what the rate needs; the default of the module.
const CWND_GAIN: u32 = 20;

/// Bounds of the module, within whole megabits per second.
pub const MAX_MBPS: u32 = 1_000_000;

#[repr(C, packed)]
struct Params {
    /// Bytes per second.
    rate: u64,
    cwnd_gain: u32,
    group_id: u64,
}

/// Checks that the module is loaded and recent enough, and returns its version. Uses a connection
/// of its own because the module only answers on connected sockets.
pub fn check() -> io::Result<String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let stream = TcpStream::connect(listener.local_addr()?)?;
    SockRef::from(&stream).set_tcp_congestion(ALGORITHM).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => io::Error::other("the kernel module is not loaded"),
        _ => err,
    })?;
    let mut version = 0u32;
    let mut len = size_of::<u32>() as libc::socklen_t;
    // SAFETY: the pointers refer to live values, and `len` is the size of `version`.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_BRUTAL_VERSION,
            (&raw mut version).cast(),
            &raw mut len,
        )
    };
    // Version 1 does not know the option.
    if result != 0 || version < MIN_VERSION {
        return Err(io::Error::other("the kernel module is too old, version 2 is required"));
    }
    Ok(format!("{}.{}.{}", version >> 16, version >> 8 & 0xff, version & 0xff))
}

/// Limits all connections of `group` to `mbps` in total. Requires a successful [`check`].
pub fn enable(stream: &impl AsFd, mbps: u32, group: u64) -> io::Result<()> {
    SockRef::from(stream).set_tcp_congestion(ALGORITHM)?;
    let params = Params { rate: u64::from(mbps) * 125_000, cwnd_gain: CWND_GAIN, group_id: group };
    // SAFETY: the pointer refers to a live value of the given size.
    let result = unsafe {
        libc::setsockopt(
            stream.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            (&raw const params).cast(),
            size_of::<Params>() as libc::socklen_t,
        )
    };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
