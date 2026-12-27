//! Packet transport over a TUN file descriptor (Linux and Android).

use std::{
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    sync::{Arc, Mutex, RwLock, Weak},
};

use tokio::{io::Interest, io::unix::AsyncFd, task::JoinHandle};

use crate::{Engine, PacketSink};

/// Holds the current TUN descriptor. The system may replace it while the tunnel runs.
#[derive(Default)]
pub struct FdDevice {
    fd: RwLock<Option<Arc<OwnedFd>>>,
    reader: Mutex<Option<JoinHandle<()>>>,
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn read(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for writes of its length.
    let len = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if len < 0 { Err(io::Error::last_os_error()) } else { Ok(len as usize) }
}

impl FdDevice {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Writes packets to whichever descriptor is attached. A full queue drops the packet, as a
    /// network interface would.
    pub fn sink(self: &Arc<Self>) -> PacketSink {
        let device = self.clone();
        Arc::new(move |packet| {
            if let Some(fd) = &*device.fd.read().unwrap() {
                // SAFETY: `packet` is valid for reads of its length.
                unsafe { libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
            }
        })
    }

    /// Starts reading from `fd`, replacing an earlier one. Must be called inside the runtime.
    pub fn attach(&self, fd: OwnedFd, engine: &Arc<Engine>, mtu: u16) -> io::Result<()> {
        set_nonblocking(&fd)?;
        let fd = Arc::new(fd);
        // SAFETY: `SharedFd` always returns the same descriptor and keeps it open.
        let source = unsafe { AsyncFd::register_with_interest(SharedFd(fd.clone()), Interest::READABLE) }?;
        *self.fd.write().unwrap() = Some(fd);
        let task = tokio::spawn(read_packets(source, Arc::downgrade(engine), mtu));
        if let Some(old) = self.reader.lock().unwrap().replace(task) {
            old.abort();
        }
        Ok(())
    }

    /// Closes the descriptor, which removes the interface.
    pub fn detach(&self) {
        if let Some(reader) = self.reader.lock().unwrap().take() {
            reader.abort();
        }
        *self.fd.write().unwrap() = None;
    }
}

struct SharedFd(Arc<OwnedFd>);

impl AsRawFd for SharedFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsFd for SharedFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

async fn read_packets(source: AsyncFd<SharedFd>, engine: Weak<Engine>, mtu: u16) {
    let mut buf = vec![0; mtu as usize];
    loop {
        let len = match source.async_io(Interest::READABLE, |fd| read(&fd.0, &mut buf)).await {
            Ok(0) => return,
            Ok(len) => len,
            Err(err) => return log::warn!("reading packets: {err}"),
        };
        let Some(engine) = engine.upgrade() else { return };
        engine.input_wait(&buf[..len]).await;
    }
}
