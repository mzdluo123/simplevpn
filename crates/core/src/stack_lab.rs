//! The stack against the TCP of the Linux kernel, which plays the application. Needs its own
//! network namespace: `tests/stack/run.sh`.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

use etherparse::{SlicedPacket, TransportSlice};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd},
    runtime::Runtime,
};

use crate::stack::{self, AppStream, PacketSink, Policy, StackInput};

const BUFFER: usize = 256 * 1024;

/// What the peer of an application does, by destination port.
const ECHO: u16 = 1;
/// Reads everything, then answers with the length and a checksum.
const SINK: u16 = 2;
/// Reads a length and sends that many bytes, then FIN.
const SOURCE: u16 = 3;
/// Closes at once without waiting for the application.
const CLOSE: u16 = 4;
const RESET: u16 = 5;
/// Like `SINK`, but starts reading after two seconds.
const SLOW: u16 = 6;
/// Reports how the application ended the connection.
const OBSERVE: u16 = 7;

/// Loses a burst of new segments. It ends early if the sender repeats one: Linux sends two new
/// segments after a timeout to test the path, and losing these as well doubles the next timeout.
#[derive(Default)]
struct Loss {
    left: AtomicU32,
    highest_seq: AtomicU32,
}

impl Loss {
    fn hits(&self, packet: &[u8]) -> bool {
        let Ok(SlicedPacket { transport: Some(TransportSlice::Tcp(tcp)), .. }) = SlicedPacket::from_ip(packet) else {
            return false;
        };
        if !tcp.syn() && tcp.payload().len() <= 100 {
            return false;
        }
        let seq = tcp.sequence_number();
        let is_new = (seq.wrapping_sub(self.highest_seq.load(Relaxed)) as i32) > 0;
        if is_new || tcp.syn() {
            self.highest_seq.store(seq, Relaxed);
        } else {
            self.left.store(0, Relaxed);
        }
        is_new && self.left.fetch_update(Relaxed, Relaxed, |left| left.checked_sub(1)).is_ok()
    }
}

#[derive(Default)]
struct Counters {
    packets: AtomicU64,
    /// Segments without data, SYN, FIN or RST.
    acks: AtomicU64,
    bytes: AtomicU64,
}

impl Counters {
    fn count(&self, packet: &[u8]) {
        self.packets.fetch_add(1, Relaxed);
        if let Ok(SlicedPacket { transport: Some(TransportSlice::Tcp(tcp)), .. }) = SlicedPacket::from_ip(packet) {
            self.bytes.fetch_add(tcp.payload().len() as u64, Relaxed);
            if tcp.payload().is_empty() && !tcp.syn() && !tcp.fin() && !tcp.rst() {
                self.acks.fetch_add(1, Relaxed);
            }
        }
    }

    fn get(&self) -> [u64; 3] {
        [self.packets.load(Relaxed), self.acks.load(Relaxed), self.bytes.load(Relaxed)]
    }
}

#[derive(Default)]
struct Wire {
    /// From the application to the stack, and back.
    up: Counters,
    down: Counters,
    up_loss: Loss,
    down_loss: Loss,
}

struct Lab {
    /// Its tasks end with it.
    _runtime: Runtime,
    wire: Arc<Wire>,
    threads: Arc<Mutex<Vec<libc::pid_t>>>,
    observed: Arc<Mutex<Vec<String>>>,
}

struct Usage {
    up: [u64; 3],
    down: [u64; 3],
    cpu: Duration,
    wakeups: u64,
}

fn ip(args: &str) {
    assert!(Command::new("ip").args(args.split(' ')).status().unwrap().success(), "ip {args}");
}

fn open_tun(name: &str) -> OwnedFd {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun").unwrap();
    // SAFETY: all-zero is a valid `ifreq`, and TUNSETIFF reads and writes one.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *to = from as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        assert_eq!(libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request), 0);
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    file.into()
}

fn checksum(sum: u64, data: &[u8]) -> u64 {
    data.iter().fold(sum, |sum, byte| (sum ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3))
}

/// Differs at every position, so that swapped or repeated segments are noticed.
fn pattern(len: usize) -> Vec<u8> {
    let mut state = 1u32;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

async fn serve(mut app: AppStream, observed: Arc<Mutex<Vec<String>>>) -> io::Result<()> {
    let mut buf = vec![0; 16 * 1024];
    match app.target().port() {
        ECHO => loop {
            let len = app.read(&mut buf).await?;
            if len == 0 {
                return app.shutdown().await;
            }
            app.write_all(&buf[..len]).await?;
        },
        port @ (SINK | SLOW) => {
            if port == SLOW {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let (mut total, mut sum) = (0, 0);
            loop {
                let len = app.read(&mut buf).await?;
                if len == 0 {
                    break;
                }
                total += len as u64;
                sum = checksum(sum, &buf[..len]);
            }
            app.write_all(&[total.to_be_bytes(), sum.to_be_bytes()].concat()).await?;
            app.shutdown().await
        }
        SOURCE => {
            let len = app.read_u64().await? as usize;
            app.write_all(&pattern(len)).await?;
            app.shutdown().await
        }
        CLOSE => app.shutdown().await,
        RESET => {
            app.read_u8().await?;
            app.reset();
            Ok(())
        }
        OBSERVE => {
            let end = loop {
                match app.read(&mut buf).await {
                    Ok(0) => break "eof".to_owned(),
                    Ok(_) => {}
                    Err(err) => break format!("{:?}", err.kind()),
                }
            };
            observed.lock().unwrap().push(end);
            Ok(())
        }
        _ => {
            app.reset();
            Ok(())
        }
    }
}

async fn read_tun(tun: Arc<File>, input: StackInput, wire: Arc<Wire>) {
    // SAFETY: `tun` always returns the same descriptor and keeps it open.
    let fd = unsafe { AsyncFd::register_with_interest(tun.clone(), Interest::READABLE) }.unwrap();
    let mut buf = vec![0; 65536];
    loop {
        let len = fd.async_io(Interest::READABLE, |_| (&*tun).read(&mut buf)).await.unwrap();
        wire.up.count(&buf[..len]);
        if !wire.up_loss.hits(&buf[..len]) {
            input.push_wait(&buf[..len]).await;
        }
    }
}

impl Lab {
    fn new(mtu: u16) -> Self {
        // The interface disappears with the descriptor of the previous lab, but not at once.
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let name = format!("lab{}", NUMBER.fetch_add(1, Relaxed));
        let tun = Arc::new(File::from(open_tun(&name)));
        ip(&format!("addr add 10.9.0.1/24 dev {name}"));
        ip(&format!("-6 addr add fd09::1/64 dev {name} nodad"));
        ip(&format!("link set {name} up mtu {mtu}"));
        let threads = Arc::new(Mutex::new(Vec::new()));
        let started = threads.clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            // SAFETY: gettid has no preconditions.
            .on_thread_start(move || started.lock().unwrap().push(unsafe { libc::gettid() }))
            .build()
            .unwrap();
        let wire = Arc::new(Wire::default());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let (out, out_wire) = (tun.clone(), wire.clone());
        let sink: PacketSink = Arc::new(move |packet| {
            out_wire.down.count(packet);
            if !out_wire.down_loss.hits(packet) {
                (&*out).write_all(packet).unwrap();
            }
        });
        let guard = runtime.enter();
        let policy = Policy::default();
        policy.ipv6.store(true, Relaxed);
        let mut stack = stack::start(mtu, BUFFER, Arc::new(policy), sink);
        tokio::spawn(read_tun(tun, stack.input.clone(), wire.clone()));
        let seen = observed.clone();
        tokio::spawn(async move {
            while let Some(app) = stack.tcp.accept().await {
                tokio::spawn(serve(app, seen.clone()));
            }
        });
        drop(guard);
        Self { _runtime: runtime, wire, threads, observed }
    }

    fn connect(&self, port: u16) -> TcpStream {
        self.connect_to(SocketAddr::new([10, 9, 0, 2].into(), port))
    }

    fn connect_to(&self, target: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect_timeout(&target, Duration::from_secs(10)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(60))).unwrap();
        stream
    }

    fn usage(&self) -> Usage {
        let (mut cpu, mut wakeups) = (Duration::ZERO, 0);
        for tid in self.threads.lock().unwrap().iter() {
            let run = std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat")).unwrap();
            cpu += Duration::from_nanos(run.split(' ').next().unwrap().parse().unwrap());
            let status = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).unwrap();
            let line = status.lines().find_map(|line| line.strip_prefix("voluntary_ctxt_switches:")).unwrap();
            wakeups += line.trim().parse::<u64>().unwrap();
        }
        Usage { up: self.wire.up.get(), down: self.wire.down.get(), cpu, wakeups }
    }

    /// Runs `work` and prints what it cost.
    fn measure(&self, name: &str, work: impl FnOnce()) -> (Duration, Usage) {
        let (before, start) = (self.usage(), Instant::now());
        work();
        let (elapsed, after) = (start.elapsed(), self.usage());
        let diff = |a: [u64; 3], b: [u64; 3]| [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
        let used = Usage {
            up: diff(after.up, before.up),
            down: diff(after.down, before.down),
            cpu: after.cpu - before.cpu,
            wakeups: after.wakeups - before.wakeups,
        };
        println!(
            "  {name}: {:.0} ms, cpu {:.1} ms, {} wake-ups, up {} packets ({} acks), down {} packets ({} acks)",
            elapsed.as_secs_f64() * 1e3,
            used.cpu.as_secs_f64() * 1e3,
            used.wakeups,
            used.up[0],
            used.up[1],
            used.down[0],
            used.down[1]
        );
        (elapsed, used)
    }
}

fn upload(mut stream: TcpStream, len: usize) {
    let data = pattern(len);
    stream.write_all(&data).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    assert_eq!(answer, [(len as u64).to_be_bytes(), checksum(0, &data).to_be_bytes()].concat());
}

fn download(mut stream: TcpStream, len: usize) {
    stream.write_all(&(len as u64).to_be_bytes()).unwrap();
    let mut data = Vec::with_capacity(len);
    stream.read_to_end(&mut data).unwrap();
    assert_eq!(data.len(), len);
    assert!(data == pattern(len), "content differs");
}

fn nstat() -> String {
    let out = Command::new("nstat").args(["-az"]).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| {
            ["Drop", "Prune", "RetransSegs", "Timeouts", "FastRetrans", "OFOQueue", "CsumErr"]
                .iter()
                .any(|word| line.contains(word))
        })
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (name, value) = (words.next()?, words.next()?);
            (value != "0").then(|| format!("{name}={value}"))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

const MB: usize = 1 << 20;

#[test]
#[ignore = "needs a network namespace"]
fn bulk() {
    for mtu in [16444, 8500, 1500] {
        println!("mtu {mtu}");
        let lab = Lab::new(mtu);
        let (_, used) = lab.measure("upload 256 MB", || upload(lab.connect(SINK), 256 * MB));
        assert!(used.down[1] < used.up[0], "segments that arrive together share an ACK");
        lab.measure("download 256 MB", || download(lab.connect(SOURCE), 256 * MB));
        lab.measure("upload 64 MB, IPv6", || upload(lab.connect_to("[fd09::2]:2".parse().unwrap()), 64 * MB));
        lab.measure("download 64 MB, IPv6", || download(lab.connect_to("[fd09::2]:3".parse().unwrap()), 64 * MB));
        lab.measure("16 connections at once", || {
            thread::scope(|scope| {
                for i in 0..16 {
                    let lab = &lab;
                    scope.spawn(move || {
                        if i % 2 == 0 {
                            upload(lab.connect(SINK), 8 * MB)
                        } else {
                            download(lab.connect(SOURCE), 8 * MB)
                        }
                    });
                }
            })
        });
        println!("  kernel: {}", nstat());
    }
}

#[test]
#[ignore = "needs a network namespace"]
fn interactive() {
    let lab = Lab::new(8500);
    let mut stream = lab.connect(ECHO);
    stream.set_nodelay(true).unwrap();
    let mut buf = [0; 100];
    lab.measure("1000 round trips of 100 bytes", || {
        for _ in 0..1000 {
            stream.write_all(&buf).unwrap();
            stream.read_exact(&mut buf).unwrap();
        }
    });
    lab.measure("1000 connections with one round trip", || {
        for _ in 0..1000 {
            let mut stream = lab.connect(ECHO);
            stream.write_all(&buf).unwrap();
            stream.read_exact(&mut buf).unwrap();
        }
    });
    lab.measure("3 s after closing them", || thread::sleep(Duration::from_secs(3)));
    lab.measure("1000 connections closed by the peer first", || {
        for _ in 0..1000 {
            let mut stream = lab.connect(CLOSE);
            assert_eq!(stream.read(&mut buf).unwrap(), 0);
        }
    });
    let (_, used) = lab.measure("3 s after closing them", || thread::sleep(Duration::from_secs(3)));
    assert!(used.wakeups < 20, "closed connections must not leave timers");
    let idle: Vec<_> = (0..200)
        .map(|_| {
            let mut stream = lab.connect(ECHO);
            stream.write_all(&buf).unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream
        })
        .collect();
    thread::sleep(Duration::from_secs(1));
    let (_, used) = lab.measure("200 idle connections for 5 s", || thread::sleep(Duration::from_secs(5)));
    assert!(used.wakeups < 20, "idle connections must not use timers");
    drop(idle);
}

/// Buffers that were full once must not stay allocated while the connection is idle.
#[test]
#[ignore = "needs a network namespace"]
fn memory() {
    // SAFETY: mallinfo2 has no preconditions.
    let used = || unsafe { libc::mallinfo2() }.uordblks + unsafe { libc::mallinfo2() }.hblkhd;
    let lab = Lab::new(8500);
    let before = used();
    let streams: Vec<_> = (0..100)
        .map(|_| {
            let mut stream = lab.connect(SLOW);
            // Fills the buffer of the stack, whose reader starts after two seconds.
            stream.write_all(&vec![7; 512 * 1024]).unwrap();
            stream
        })
        .collect();
    thread::sleep(Duration::from_millis(500));
    let full = used() - before;
    thread::sleep(Duration::from_secs(4));
    let idle = used() - before;
    println!("  per connection: {} KiB with a full buffer, {} KiB idle", full / 102_400, idle / 102_400);
    assert!(idle / streams.len() < 32 * 1024, "16 KiB belong to the reader of the lab");
}

#[test]
#[ignore = "needs a network namespace"]
fn lost_segments() {
    let lab = Lab::new(8500);
    for lost in [4, 16] {
        for (name, loss) in [("upload", &lab.wire.up_loss), ("download", &lab.wire.down_loss)] {
            let (elapsed, _) = lab.measure(&format!("{name} 32 MB, {lost} segments lost in a row"), || {
                thread::scope(|scope| {
                    scope.spawn(|| {
                        thread::sleep(Duration::from_millis(20));
                        loss.left.store(lost, Relaxed);
                    });
                    if name == "upload" {
                        upload(lab.connect(SINK), 32 * MB)
                    } else {
                        download(lab.connect(SOURCE), 32 * MB)
                    }
                })
            });
            assert_eq!(loss.left.load(Relaxed), 0, "the loss must have happened");
            // Timeouts of 1 and 2 s if the loss spans two windows. One per segment would take minutes.
            assert!(elapsed < Duration::from_secs(5), "every lost segment waited for a timeout");
        }
    }
}

fn set_linger(stream: &TcpStream) {
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: the option takes a `linger`.
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of::<libc::linger>() as u32,
        )
    };
    assert_eq!(result, 0);
}

/// Connects from a fixed source port.
fn connect_from(port: u16, target: SocketAddr) -> io::Result<TcpStream> {
    // SAFETY: plain socket calls with valid arguments; the descriptor is owned by the stream.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let stream = TcpStream::from_raw_fd(fd);
        let one = 1;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const one).cast(), 4);
        let address = |ip: [u8; 4], port: u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
            sin_zero: [0; 8],
        };
        let from = address([10, 9, 0, 1], port);
        let to = address([10, 9, 0, 2], target.port());
        if libc::bind(fd, (&raw const from).cast(), 16) != 0 || libc::connect(fd, (&raw const to).cast(), 16) != 0 {
            return Err(io::Error::last_os_error());
        }
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        Ok(stream)
    }
}

#[test]
#[ignore = "needs a network namespace"]
fn endings() {
    let lab = Lab::new(8500);
    let mut buf = [0; 100];

    let mut stream = lab.connect(RESET);
    stream.write_all(b"x").unwrap();
    assert_eq!(stream.read(&mut buf).unwrap_err().kind(), io::ErrorKind::ConnectionReset);

    for (name, linger, data) in [
        ("close", false, false),
        ("close after data", false, true),
        ("abort", true, false),
        ("abort after data", true, true),
    ] {
        let mut stream = lab.connect(OBSERVE);
        if data {
            stream.write_all(&pattern(100_000)).unwrap();
        }
        if linger {
            set_linger(&stream);
        }
        drop(stream);
        thread::sleep(Duration::from_millis(200));
        let expected = if linger { "ConnectionReset" } else { "eof" };
        assert_eq!(lab.observed.lock().unwrap().pop().as_deref(), Some(expected), "application: {name}");
    }

    // The application closes with unread data, so its kernel sends RST.
    let mut stream = lab.connect(ECHO);
    stream.write_all(&buf).unwrap();
    thread::sleep(Duration::from_millis(100));
    drop(stream);

    lab.measure("slow reader, upload 4 MB", || upload(lab.connect(SLOW), 4 * MB));

    lab.measure("application pauses reading for 5 s", || {
        let mut stream = lab.connect(SOURCE);
        let len = 32 * MB;
        stream.write_all(&(len as u64).to_be_bytes()).unwrap();
        thread::sleep(Duration::from_secs(5));
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        assert!(data == pattern(len));
    });

    // We close first, so the application's kernel may use the same port again at once.
    for round in 0..3 {
        let start = Instant::now();
        let mut stream = connect_from(40_000, SocketAddr::new([10, 9, 0, 2].into(), CLOSE)).unwrap();
        assert!(start.elapsed() < Duration::from_millis(500), "round {round}");
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
        drop(stream);
        thread::sleep(Duration::from_millis(50));
    }
}
