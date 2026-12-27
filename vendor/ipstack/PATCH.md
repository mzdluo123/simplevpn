# Local changes to ipstack 1.1.1

Additions:

- `IpStackTcpStream::reset()` closes a connection with RST. Dropping the stream
  sends FIN, which makes an application accept truncated data as complete.
- `IpStackTcpStream::is_closed()` tells a peer RST apart from a peer FIN; both
  read as end-of-stream.

Fixes:

- Partial acknowledgments repeat the next lost segment (NewReno, RFC 6582).
  Every further loss in a window took a timeout of its own, each twice as long
  as the one before: 16 lost segments stopped a download for over a minute.
- Out-of-order data no longer shrinks the advertised window, and while data is
  missing the window does not follow the reader. Linux ignores duplicate ACKs
  whose window changed and waited for its own timeout instead.

Less work, for battery life:

- In-order segments that are already queued share one ACK. No timer is involved.
- Readers take data from the connection itself instead of a second queue. This
  halves the memory limit per connection, and an emptied buffer is freed.
- Window updates are sent for a quarter of the buffer, and blocked writers wake
  up for a quarter of the window, not for every ACK.
- Writes copy one segment, not everything that is left to send.

`build.rs`, examples and benches are removed.

`tests/stack/run.sh` runs the stack against the TCP of the Linux kernel. Offer
the changes upstream, and drop this copy once they are released.
