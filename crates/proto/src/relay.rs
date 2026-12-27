//! Copies bytes between a local stream and a tunnel connection, preserving half-close and
//! turning every abnormal end into an error the caller must report with RST.

use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::Conn;

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// A backlog buffer larger than this is freed once drained.
const KEEP_BACKLOG: usize = 16 * 1024;
/// Rounds before yielding to other tasks.
const MAX_ROUNDS: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("tunnel: {0}")]
    Outer(io::Error),
    #[error("local: {0}")]
    Local(io::Error),
    #[error("aborted")]
    Aborted,
}

pub enum Command {
    Ping,
    Abort,
}

/// Where the two ends differ: the server pings and closes idle connections, the client batches
/// small writes while the screen is off. Both count traffic.
pub trait Hooks {
    /// Application bytes received from the tunnel; 0 for control frames only.
    fn on_receive(&mut self, _data: usize) {}

    /// Application bytes read from the local side. An error aborts the connection.
    fn on_send(&mut self, _data: usize) -> io::Result<()> {
        Ok(())
    }

    fn poll_command(&mut self, _cx: &mut Context<'_>) -> Poll<Command> {
        Poll::Pending
    }

    /// Whether `pending` bytes of ciphertext may be written now.
    fn poll_send_permit(&mut self, _cx: &mut Context<'_>, _pending: usize) -> Poll<()> {
        Poll::Ready(())
    }
}

struct Relay<'a, S, L, H> {
    conn: &'a mut Conn<S>,
    local: &'a mut L,
    hooks: &'a mut H,
    /// Received from the tunnel but not accepted by the local side; bounded by the window.
    backlog: VecDeque<u8>,
    local_eof: bool,
    local_shut: bool,
}

fn poll_write_local<L: AsyncWrite + Unpin>(
    cx: &mut Context<'_>,
    local: &mut L,
    data: &[u8],
) -> Poll<io::Result<usize>> {
    match Pin::new(local).poll_write(cx, data) {
        Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        other => other,
    }
}

impl<S, L, H> Relay<'_, S, L, H>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: AsyncRead + AsyncWrite + Unpin,
    H: Hooks,
{
    fn drain_backlog(&mut self, cx: &mut Context<'_>) -> Result<bool, RelayError> {
        let mut written = 0;
        while !self.backlog.is_empty() {
            match poll_write_local(cx, self.local, self.backlog.as_slices().0) {
                Poll::Ready(Ok(len)) => {
                    self.backlog.drain(..len);
                    written += len;
                }
                Poll::Ready(Err(err)) => return Err(RelayError::Local(err)),
                Poll::Pending => break,
            }
        }
        if written > 0 {
            if self.backlog.is_empty() && self.backlog.capacity() > KEEP_BACKLOG {
                self.backlog = VecDeque::new();
            }
            self.conn.consumed(written).map_err(RelayError::Outer)?;
        }
        Ok(written > 0)
    }

    fn receive(&mut self, cx: &mut Context<'_>) -> Result<bool, RelayError> {
        let (mut received, mut written, mut local_error) = (0, 0, None);
        let (backlog, local) = (&mut self.backlog, &mut *self.local);
        // The sink runs inside `poll_read`, whose context is already borrowed.
        let waker = cx.waker().clone();
        let result = self.conn.poll_read(cx, |mut data| {
            received += data.len();
            while backlog.is_empty() && !data.is_empty() {
                match poll_write_local(&mut Context::from_waker(&waker), local, data) {
                    Poll::Ready(Ok(len)) => {
                        written += len;
                        data = &data[len..];
                    }
                    Poll::Ready(Err(err)) => {
                        local_error = Some(err);
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    Poll::Pending => break,
                }
            }
            backlog.extend(data);
            Ok(())
        });
        if let Some(err) = local_error {
            return Err(RelayError::Local(err));
        }
        match result {
            Poll::Pending => Ok(false),
            Poll::Ready(Err(err)) => Err(RelayError::Outer(err)),
            Poll::Ready(Ok(_)) => {
                self.hooks.on_receive(received);
                if written > 0 {
                    self.conn.consumed(written).map_err(RelayError::Outer)?;
                }
                Ok(true)
            }
        }
    }

    fn send(&mut self, cx: &mut Context<'_>) -> Result<bool, RelayError> {
        let mut progress = false;
        while !self.local_eof && self.conn.send_capacity() > 0 {
            match self.conn.poll_fill(cx, self.local) {
                Poll::Pending => break,
                Poll::Ready(Err(err)) => return Err(RelayError::Local(err)),
                Poll::Ready(Ok(0)) => {
                    self.local_eof = true;
                    self.conn.queue_fin().map_err(RelayError::Outer)?;
                }
                Poll::Ready(Ok(len)) => self.hooks.on_send(len).map_err(RelayError::Local)?,
            }
            progress = true;
        }
        let pending = self.conn.pending_out();
        if pending > 0 && (self.conn.is_urgent() || self.hooks.poll_send_permit(cx, pending).is_ready()) {
            let flushed = self.conn.poll_flush(cx).map_err(RelayError::Outer)?;
            // An emptied buffer makes room for more local data.
            progress |= flushed.is_ready() && !self.local_eof;
        }
        Ok(progress)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), RelayError>> {
        for _ in 0..MAX_ROUNDS {
            match self.hooks.poll_command(cx) {
                Poll::Ready(Command::Ping) => self.conn.queue_ping().map_err(RelayError::Outer)?,
                Poll::Ready(Command::Abort) => return Poll::Ready(Err(RelayError::Aborted)),
                Poll::Pending => {}
            }
            let mut progress = self.drain_backlog(cx)?;
            if !(self.conn.fin_sent() && self.conn.fin_received()) {
                progress |= self.receive(cx)?;
            }
            if self.conn.fin_received() && self.backlog.is_empty() && !self.local_shut {
                match Pin::new(&mut *self.local).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => self.local_shut = true,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(RelayError::Local(err))),
                    Poll::Pending => {}
                }
            }
            progress |= self.send(cx)?;
            if self.local_eof && self.local_shut && self.conn.pending_out() == 0 {
                return Poll::Ready(Ok(()));
            }
            if !progress {
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Runs until both directions finished or anything went wrong. On error the caller must close
/// both sides abruptly: RST towards the local side, and dropping `conn` without FIN.
pub async fn relay<S, L, H>(conn: &mut Conn<S>, local: &mut L, hooks: &mut H) -> Result<(), RelayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: AsyncRead + AsyncWrite + Unpin,
    H: Hooks,
{
    let mut relay = Relay { conn, local, hooks, backlog: VecDeque::new(), local_eof: false, local_shut: false };
    poll_fn(|cx| relay.poll(cx)).await?;
    // All data is delivered; a peer that does not close in time changes nothing.
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, relay.conn.close()).await;
    Ok(())
}
