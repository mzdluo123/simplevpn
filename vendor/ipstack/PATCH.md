# Local changes to ipstack 1.1.1

- `IpStackTcpStream::reset()` closes a connection with RST. Dropping the stream
  sends FIN, which makes an application accept truncated data as complete.
- `IpStackTcpStream::is_closed()` tells a peer RST apart from a peer FIN; both
  read as end-of-stream.
- `build.rs`, examples and benches are removed.

Both methods should be offered upstream; drop this copy once they are released.
