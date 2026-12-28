use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tunnel_proto::conn::Transport;

/// The next segment brings fewer missing bytes than this anyway.
const WORTH_WAITING: usize = 1500;

/// Outer socket that stays asleep until the rest of an encrypted frame has arrived. Large
/// downloads arrive in small pieces, and waking up for each costs far more than handling it.
pub struct OuterStream {
    stream: TcpStream,
    /// The socket is not reported as readable below this many bytes.
    threshold: usize,
}

impl OuterStream {
    pub fn new(stream: TcpStream) -> Self {
        Self { stream, threshold: 1 }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn set_threshold(&mut self, bytes: usize) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let value = bytes as libc::c_int;
        // SAFETY: the option value is a valid `c_int` of the given size.
        let result = unsafe {
            libc::setsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVLOWAT,
                (&raw const value).cast(),
                size_of_val(&value) as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        self.threshold = bytes;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn set_threshold(&mut self, _: usize) -> io::Result<()> {
        Ok(())
    }
}

impl Transport for OuterStream {
    fn expect(&mut self, missing: usize) {
        if missing >= WORTH_WAITING {
            // Without it the task wakes up more often than needed.
            let _ = self.set_threshold(missing);
        }
    }
}

impl AsyncRead for OuterStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.threshold > 1 {
            ready!(self.stream.poll_read_ready(cx))?;
            // Before reading: old kernels do not report bytes that arrived below the old
            // threshold, so they must be covered by this read.
            self.set_threshold(1)?;
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for OuterStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    use super::*;

    #[tokio::test]
    async fn sleeps_until_enough_bytes_or_the_end_arrive() {
        const QUIET: Duration = Duration::from_millis(100);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut near = OuterStream::new(TcpStream::connect(listener.local_addr().unwrap()).await.unwrap());
        let (mut far, _) = listener.accept().await.unwrap();
        let mut buf = [0; 32 * 1024];

        near.expect(10_000);
        far.write_all(&[1; 4000]).await.unwrap();
        assert!(timeout(QUIET, near.read(&mut buf)).await.is_err(), "too few bytes");
        far.write_all(&[1; 7000]).await.unwrap();
        assert_eq!(near.read(&mut buf).await.unwrap(), 11_000);

        // The threshold applies once; after that single bytes count again.
        far.write_all(&[1]).await.unwrap();
        assert_eq!(timeout(QUIET, near.read(&mut buf)).await.unwrap().unwrap(), 1);

        near.expect(10_000);
        far.write_all(&[1; 5]).await.unwrap();
        drop(far);
        assert_eq!(timeout(QUIET, near.read(&mut buf)).await.unwrap().unwrap(), 5);
        assert_eq!(timeout(QUIET, near.read(&mut buf)).await.unwrap().unwrap(), 0);
    }
}
