#!/usr/bin/env python3
"""End-to-end tests of the command line client and the server.

Needs no root: everything runs in private network namespaces, so the tests run in parallel, each
with a client and a server of its own.

    cargo build --release -p tunnel-server -p tunnel-cli
    tests/e2e/run.py [name ...]

    client --tun0--> core --10.0.0.0/24--> middlebox --10.0.1.0/24--> server --8.8.0.0/24--> internet

The middlebox only passes HTTP Upgrade requests and drops connections that stay silent.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import queue
import re
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("BIN_DIR", ROOT / "target/release"))

INET, INET2 = "8.8.0.2", "8.8.0.3"
MOVED_FROM = "10.0.0.3"  # second address of the middlebox
PASSWORD = "correct horse battery"
IDLE_LIMIT = 14  # seconds until the middlebox drops a silent connection
PING = 6


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def ip(ns, *args):
    sh("ip", "-n", ns, *args)


def setup_network():
    sh("mount", "-t", "tmpfs", "tmpfs", "/run")
    for ns in ("cli", "mbox", "srv", "inet"):
        sh("ip", "netns", "add", ns)
        ip(ns, "link", "set", "lo", "up")
    for a, addr_a, b, addr_b in (
        ("cli", "10.0.0.2", "mbox", "10.0.0.1"),
        ("mbox", "10.0.1.1", "srv", "10.0.1.2"),
        ("srv", "8.8.0.1", "inet", INET),
    ):
        sh("ip", "link", "add", f"to{b}", "netns", a, "type", "veth", "peer", "name", f"to{a}", "netns", b)
        for ns, dev, addr in ((a, f"to{b}", addr_a), (b, f"to{a}", addr_b)):
            ip(ns, "addr", "add", f"{addr}/24", "dev", dev)
            ip(ns, "link", "set", dev, "up")
    ip("inet", "addr", "add", f"{INET2}/24", "dev", "tosrv")
    ip("mbox", "addr", "add", f"{MOVED_FROM}/32", "dev", "tocli")
    ip("cli", "tuntap", "add", "dev", "tun0", "mode", "tun")
    ip("cli", "link", "set", "tun0", "mtu", "16444", "up")
    ip("cli", "addr", "add", "198.18.0.1/32", "dev", "tun0")
    ip("cli", "route", "add", "default", "dev", "tun0")
    with contextlib.suppress(subprocess.CalledProcessError):
        ip("cli", "-6", "addr", "add", "fc00::1/128", "dev", "tun0", "nodad")
        ip("cli", "-6", "route", "add", "default", "dev", "tun0")


@contextlib.contextmanager
def netns(name):
    """Sockets created inside belong to the namespace. Affects the current thread only."""
    old = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    new = os.open(f"/run/netns/{name}", os.O_RDONLY)
    try:
        os.setns(new, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(old, os.CLONE_NEWNET)
        os.close(old)
        os.close(new)


def client_socket(kind=socket.SOCK_STREAM, family=socket.AF_INET, timeout=15):
    with netns("cli"):
        sock = socket.socket(family, kind)
    sock.settimeout(timeout)
    return sock


def connect(port, host=INET, timeout=15):
    sock = client_socket(timeout=timeout)
    sock.connect((host, port))
    return sock


class Loop(threading.Thread):
    """Asyncio services living in one namespace."""

    def __init__(self, ns, main):
        super().__init__(daemon=True)
        self.ns, self.main, self.ready = ns, main, threading.Event()
        self.start()
        assert self.ready.wait(10)

    def run(self):
        with netns(self.ns):
            self.loop = asyncio.new_event_loop()
            self.loop.run_until_complete(self.main())
            self.ready.set()
            self.loop.run_forever()


class Middlebox:
    def __init__(self):
        self.hosts, self.requests, self.live = [], [], 0
        self.accepted = self.opened = 0
        self.blocked = False
        self.delay = 0  # seconds added in each direction after the TCP handshake
        self.loop = Loop("mbox", self.main)

    async def main(self):
        for port in (80, 81):
            await asyncio.start_server(self.handle, "0.0.0.0", port, limit=1 << 20)

    async def handle(self, reader, writer):
        self.accepted += 1
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            if self.blocked or b"\r\nupgrade:" not in head.lower():
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return writer.close()
            self.hosts.append(re.search(rb"\r\nHost: ([^\r]*)", head)[1].decode())
            self.requests.append(head)
            upstream = "fd02::2" if writer.get_extra_info("socket").family == socket.AF_INET6 else "10.0.1.2"
            up_reader, up_writer = await asyncio.open_connection(upstream, 9443)
        except (OSError, asyncio.IncompleteReadError):
            return writer.close()
        await asyncio.sleep(self.delay)
        up_writer.write(head)
        self.opened += 1
        self.live += 1
        last = [time.monotonic()]

        async def pump(src, dst):
            chunks = asyncio.Queue()

            async def deliver():
                while item := await chunks.get():
                    due, data = item
                    if (left := due - time.monotonic()) > 0:
                        await asyncio.sleep(left)
                    dst.write(data)
                    await dst.drain()
                with contextlib.suppress(OSError):
                    dst.write_eof()

            delivery = asyncio.ensure_future(deliver())
            try:
                while data := await src.read(65536):
                    last[0] = time.monotonic()
                    chunks.put_nowait((last[0] + self.delay, data))
                chunks.put_nowait(None)
                await delivery
            finally:
                delivery.cancel()

        async def watchdog():
            while (left := last[0] + IDLE_LIMIT - time.monotonic()) > 0:
                await asyncio.sleep(left)

        pumps = asyncio.gather(pump(reader, up_writer), pump(up_reader, writer), return_exceptions=True)
        pumps.add_done_callback(lambda done: done.cancelled() or done.exception())
        await asyncio.wait([pumps, asyncio.ensure_future(watchdog())], return_when=asyncio.FIRST_COMPLETED)
        pumps.cancel()
        for w in (writer, up_writer):
            w.transport.abort() if not pumps.done() else w.close()
        self.live -= 1


class Internet:
    """Targets: 7 echo, 9 sink returning a digest, 19 generator, 21 truncated, 5228 echo."""

    def __init__(self):
        self.loop = Loop("inet", self.main)

    async def main(self):
        for port, handler in ((7, self.echo), (5228, self.echo), (9, self.sink), (19, self.generate), (21, self.cut)):
            await asyncio.start_server(handler, INET, port)
        loop = asyncio.get_running_loop()
        internet = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(data, addr)
                if data == b"other peer":
                    internet.second[0].sendto(b"hello from another peer", addr)

        self.second = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=(INET2, 4000))
        await loop.create_datagram_endpoint(Udp, local_addr=(INET, 7))

    async def echo(self, reader, writer):
        with contextlib.suppress(OSError):
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        writer.close()

    async def sink(self, reader, writer):
        digest = hashlib.sha256()
        while data := await reader.read(1 << 18):
            digest.update(data)
        writer.write(digest.hexdigest().encode())
        writer.close()

    async def generate(self, reader, writer):
        size = int((await reader.readline()).strip())
        block = bytes(range(256)) * 256
        with contextlib.suppress(OSError):
            while size > 0:
                writer.write(block[:size])
                size -= len(block)
                await writer.drain()
        writer.close()

    async def cut(self, reader, writer):
        writer.write(b"x" * 100_000)
        await writer.drain()
        await asyncio.sleep(0.2)
        writer.transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()


class Resolver:
    """Minimal DNS over TCP server standing in for Unbound. Names in "six" have no IPv4 address,
    and looking for one in "broken" fails."""

    def __init__(self, ns="srv", address="127.0.0.1"):
        self.address, self.queries = address, []
        Loop(ns, self.main)

    async def main(self):
        await asyncio.start_server(self.handle, self.address, 53)

    async def handle(self, reader, writer):
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            while True:
                size = struct.unpack("!H", await reader.readexactly(2))[0]
                query = await reader.readexactly(size)
                name, qtype, end = parse_question(query)
                self.queries.append((name, qtype))
                rdata = socket.inet_aton(INET) if qtype == 1 else b"\xff" + b"t" * 255
                if qtype == 28:
                    rdata = socket.inet_pton(socket.AF_INET6, "2600::2")
                count = 8 if name.startswith("big") else 1
                failed = qtype == 1 and name.startswith("broken")
                if failed or qtype == 1 and name.startswith("six"):
                    count = 0
                flags = b"\x81\x82" if failed else b"\x81\x80"
                answer = query[:2] + flags + struct.pack("!4H", 1, count, 0, 0) + query[12:end]
                answer += (b"\xc0\x0c" + struct.pack("!2HIH", qtype, 1, 77, len(rdata)) + rdata) * count
                writer.write(struct.pack("!H", len(answer)) + answer)


class SocksProxy:
    """SOCKS5 proxy on the internet. Targets see its address instead of the server's."""

    def __init__(self, udp=True, password=None):
        self.udp, self.password = udp, password
        self.requests, self.controls = [], []
        self.loop = Loop("inet", self.main)

    async def main(self):
        self.listener = await asyncio.start_server(self.handle, INET2, 1080)

    def stop(self):
        def close():
            self.listener.close()
            for writer in self.controls:
                writer.transport.abort()

        self.loop.loop.call_soon_threadsafe(close)

    async def handle(self, reader, writer):
        self.controls.append(writer)
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            await self.serve(reader, writer)
        writer.close()

    async def serve(self, reader, writer):
        methods = await reader.readexactly((await reader.readexactly(2))[1])
        method = 2 if self.password else 0
        assert method in methods
        writer.write(bytes([5, method]))
        if self.password:
            given = [(await reader.readexactly(n)) for n in (await reader.readexactly(2))[1:]]
            given += [await reader.readexactly((await reader.readexactly(1))[0])]
            good = given == [text.encode() for text in self.password]
            writer.write(bytes([1, not good]))
            if not good:
                return
        _, command, _, kind = await reader.readexactly(4)
        host = socket.inet_ntop(*((socket.AF_INET, await reader.readexactly(4)) if kind == 1 else (socket.AF_INET6, await reader.readexactly(16))))
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        self.requests.append((command, host, port))
        if command == 3:
            return await self.associate(reader, writer)
        try:
            up_reader, up_writer = await asyncio.open_connection(host, port, local_addr=(INET2, 0))
        except OSError:
            return writer.write(b"\5\5\0\1" + bytes(6))
        # The length of a domain has to be respected, or the stream is out of step.
        writer.write(b"\5\0\0\3\5proxy\0\0")

        async def pump(src, dst):
            while data := await src.read(65536):
                dst.write(data)
                await dst.drain()
            dst.write_eof()

        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer), return_exceptions=True)
        up_writer.close()

    async def associate(self, reader, writer):
        if not self.udp:
            return writer.write(b"\5\7\0\1" + bytes(6))
        ends = {}

        class End(asyncio.DatagramProtocol):
            def __init__(self, name):
                self.name = name

            def connection_made(self, transport):
                ends[self.name] = transport

            def datagram_received(self, data, addr):
                if self.name == "near":
                    ends["client"] = addr
                    assert data[:4] == b"\0\0\0\1"
                    ends["far"].sendto(data[10:], (socket.inet_ntoa(data[4:8]), struct.unpack("!H", data[8:10])[0]))
                else:
                    head = b"\0\0\0\1" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])
                    ends["near"].sendto(head + data, ends["client"])

        for name in ("near", "far"):
            await asyncio.get_running_loop().create_datagram_endpoint(lambda: End(name), local_addr=(INET2, 0))
        # An unspecified address stands for the one of the proxy.
        port = ends["near"].get_extra_info("sockname")[1]
        writer.write(b"\5\0\0\1" + bytes(4) + struct.pack("!H", port))
        await reader.read(1)
        ends["near"].close()
        ends["far"].close()


class PublicDns:
    """DNS over UDP outside of the tunnel; every name has the same address."""

    def __init__(self, address, listen="10.0.0.1"):
        self.address, self.queries, self.listen = address, [], listen
        Loop("mbox", self.main)

    async def main(self):
        names = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, query, addr):
                name, qtype, end = parse_question(query)
                names.queries.append((name, qtype))
                if names.address is None:
                    return
                v6 = ":" in names.address
                count = int(qtype == (28 if v6 else 1))
                answer = query[:2] + b"\x81\x80" + struct.pack("!4H", 1, count, 0, 0) + query[12:end]
                if count:
                    data = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, names.address)
                    answer += b"\xc0\x0c" + struct.pack("!2HIH", qtype, 1, 77, len(data)) + data
                self.transport.sendto(answer, addr)

        await asyncio.get_running_loop().create_datagram_endpoint(Udp, local_addr=(self.listen, 53))


def parse_question(msg):
    at, labels = 12, []
    while msg[at]:
        labels.append(msg[at + 1 : at + 1 + msg[at]].decode())
        at += 1 + msg[at]
    return ".".join(labels), struct.unpack("!H", msg[at + 1 : at + 3])[0], at + 5


def dns_query(ident, name, qtype=1):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", qtype, 1)


class World:
    def __init__(self, tmp):
        self.tmp = tmp
        self.server = self.client = None
        self.lines = queue.Queue()
        self.log = open(tmp / "client.log", "ab")
        self.config = tmp / "server.toml"
        self.config.write_text(f"""
listen = "10.0.1.2:9443"
path = "/tunnel"
private_key_file = "{tmp}/server.key"
database = "{tmp}/db/tunnel.db"
client_config = "{tmp}/client.json"
ping_seconds = {{ wifi = {PING}, cellular = {PING} }}
""")
        (tmp / "db").mkdir()
        self.key = self.admin("keygen").split()[-1]
        self.start_server()
        self.publish(["one.example.com"])
        self.admin("user", "add", "alice", "--password-stdin", stdin=PASSWORD + "\n")
        self.bootstrap = self.admin("bootstrap").split()[0]
        self.login()
        self.start_client()

    def admin(self, *args, stdin="", ok=True):
        cmd = ["ip", "netns", "exec", "srv", BIN / "tunnel-server", "--config", self.config, *args]
        done = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
        assert (done.returncode == 0) == ok, done.stdout + done.stderr
        return done.stdout + done.stderr

    def write_config(self, hosts, port=80, **extra):
        endpoints = [
            {"address": "10.0.0.1", "port": port, "host": h, "path": "/tunnel", "server_public_key": self.key}
            for h in hosts
        ]
        (self.tmp / "client.json").write_text(json.dumps({"endpoints": extra.pop("endpoints", endpoints), **extra}))

    def publish(self, hosts, ok=True, force=False, **extra):
        self.write_config(hosts, **extra)
        # The server reaches the endpoints through the middlebox as well.
        subprocess.run(["ip", "-n", "srv", "route", "replace", "10.0.0.0/24", "via", "10.0.1.1"], check=True)
        return self.admin("config", "publish", *(["--force"] if force else []), ok=ok)

    def adopt(self, hosts, **extra):
        """Publishes a configuration and waits until the client uses it."""
        self.drain()
        self.publish(hosts, **extra)
        echo_works()
        self.wait_for("configuration")

    def start_server(self):
        log = open(self.tmp / "server.log", "ab")
        cmd = ["ip", "netns", "exec", "srv", BIN / "tunnel-server", "--config", self.config, "run"]
        self.server = subprocess.Popen(cmd, stdout=log, stderr=log)
        for _ in range(100):
            with netns("srv"), socket.socket() as probe:
                if probe.connect_ex(("10.0.1.2", 9443)) == 0:
                    return
            time.sleep(0.05)
        raise AssertionError((self.tmp / "server.log").read_text())

    def login(self, password=PASSWORD, ok=True, profile="profile.json", replace=None, env=None, options=()):
        cmd = ["ip", "netns", "exec", "cli", BIN / "tunnel-cli", *options, "--profile", self.tmp / profile, "login"]
        cmd += ["--replace", replace] if replace else []
        done = subprocess.run(cmd, input=f"{self.bootstrap}\nalice\n{password}\n", capture_output=True, text=True, env=env)
        assert (done.returncode == 0) == ok, done.stdout + done.stderr
        return done.stdout + done.stderr

    def start_client(self, env=None, options=(), command="run"):
        cmd = ["ip", "netns", "exec", "cli", BIN / "tunnel-cli", *options, "--profile", self.tmp / "profile.json"]
        cmd.append(command)
        self.client = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True, env=env)
        client = self.client
        threading.Thread(target=lambda: [self.lines.put(line) for line in client.stdout], daemon=True).start()
        self.wait_for('"connected"')

    def stop_client(self):
        self.client.stdin.close()
        self.client.wait(10)

    def tell(self, command):
        self.client.stdin.write(command + "\n")
        self.client.stdin.flush()

    def drain(self):
        with contextlib.suppress(queue.Empty):
            while True:
                self.lines.get_nowait()

    def wait_for(self, text, timeout=15):
        end = time.monotonic() + timeout
        seen = []
        while True:
            try:
                line = self.lines.get(timeout=max(0, end - time.monotonic()))
            except queue.Empty:
                raise AssertionError(f"no {text!r} in {seen}") from None
            seen.append(line)
            if text in line:
                return line

    def profile(self):
        return json.loads((self.tmp / "profile.json").read_text())


def echo_works(timeout=5, port=7):
    with connect(port, timeout=timeout) as sock:
        sock.sendall(b"hi")
        assert sock.recv(10) == b"hi"


def switch_network(w, kind):
    """Returns after the client has dropped the connections of the old network."""
    with connect(5228) as old:
        old.sendall(b"a")
        assert old.recv(1) == b"a"
        w.tell(f"network {kind}")
        expect_reset(lambda: old.recv(1))


def is_resumed(request):
    """Whether the connection used the keys of an earlier handshake."""
    message = re.search(rb"X-Tunnel: (\S+)", request)[1]
    return {1: False, 2: True}[base64.urlsafe_b64decode(message[:4])[0]]


@contextlib.contextmanager
def round_trip(ms):
    """Delays every packet between client and middlebox, including TCP handshakes."""
    links = (("cli", "tombox"), ("mbox", "tocli"))
    for ns, dev in links:
        sh("ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", dev, "root", "netem", "delay", f"{ms / 2}ms")
    try:
        yield
    finally:
        for ns, dev in links:
            sh("ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev", dev, "root")


def expect_reset(action):
    try:
        action()
    except ConnectionResetError:
        return
    raise AssertionError("expected a connection reset")


def read_all(sock):
    chunks = []
    while data := sock.recv(1 << 20):
        chunks.append(data)
    return b"".join(chunks)


# --- tests, run in order ------------------------------------------------------------------


def test_bulk_transfer(w):
    size = 256 << 20
    data = os.urandom(1 << 20)
    with connect(9, timeout=60) as sock:
        start = time.monotonic()
        digest = hashlib.sha256()
        for _ in range(size >> 20):
            sock.sendall(data)
            digest.update(data)
        sock.shutdown(socket.SHUT_WR)
        assert read_all(sock).decode() == digest.hexdigest()
        up = size / (time.monotonic() - start)
    with connect(19, timeout=60) as sock:
        start = time.monotonic()
        sock.sendall(b"%d\n" % size)
        pattern, got = bytes(range(256)) * 8192, 0
        while chunk := sock.recv(1 << 20):
            offset = got % 256
            assert chunk == pattern[offset : offset + len(chunk)]
            got += len(chunk)
        assert got == size
        down = size / (time.monotonic() - start)
    print(f"    up {up / 1e6:.0f} MB/s, down {down / 1e6:.0f} MB/s")


def test_both_directions_at_once(w):
    data = os.urandom(32 << 20)
    with connect(7, timeout=60) as sock:
        sender = threading.Thread(target=lambda: (sock.sendall(data), sock.shutdown(socket.SHUT_WR)))
        sender.start()
        assert read_all(sock) == data
        sender.join()


def test_truncated_stream_is_a_reset(w):
    with connect(21) as sock:
        expect_reset(lambda: read_all(sock))


def test_refused_and_forbidden_targets_are_resets(w):
    for host, port in ((INET, 1), ("10.0.1.2", 9443), ("8.8.0.1", 9443), ("169.254.169.253", 80), ("127.0.0.2", 53)):
        if host.startswith(("127", "169.254")):
            continue  # never leaves the client's own stack
        with connect(port, host) as sock:
            sock.sendall(b"x")
            expect_reset(lambda: read_all(sock))


def test_many_short_connections(w):
    errors = []

    def worker(n):
        try:
            for i in range(100):
                body = os.urandom(1 + (n * 131 + i * 977) % 20000)
                with connect(7) as sock:
                    sock.sendall(body)
                    sock.shutdown(socket.SHUT_WR)
                    assert read_all(sock) == body
        except Exception as err:
            errors.append(repr(err))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(30)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors, errors[:3]


def test_udp_uses_one_public_port_for_all_peers(w):
    with client_socket(socket.SOCK_DGRAM) as sock:
        for i in range(20):
            sock.sendto(b"%d" % i, (INET, 7))
            assert sock.recvfrom(100) == (b"%d" % i, (INET, 7))
        big = os.urandom(8000)
        sock.sendto(big, (INET, 7))
        assert sock.recv(9000) == big
        # NAT traversal: a peer we never contacted reaches the same port.
        sock.sendto(b"other peer", (INET, 7))
        got = {sock.recvfrom(100) for _ in range(2)}
        assert (b"hello from another peer", (INET2, 4000)) in got, got


def test_quic_is_refused_at_once(w):
    with client_socket(socket.SOCK_DGRAM) as sock:
        sock.connect((INET, 443))
        sock.send(b"quic")
        start = time.monotonic()
        try:
            sock.recv(100)
        except ConnectionRefusedError:
            assert time.monotonic() - start < 0.5
        else:
            raise AssertionError("no ICMP error")


def test_dns_shares_one_connection(w):
    time.sleep(0.3)
    before = w.mbox.opened
    with client_socket(socket.SOCK_DGRAM) as sock:
        for i in range(100):
            sock.sendto(dns_query(i, f"host{i}.example.com"), ("198.18.0.2", 53))
        seen = set()
        for _ in range(100):
            answer = sock.recv(4096)
            ident = struct.unpack("!H", answer[:2])[0]
            assert parse_question(answer)[0] == f"host{ident}.example.com" and answer.endswith(socket.inet_aton(INET))
            seen.add(ident)
        assert len(seen) == 100
        assert w.mbox.opened - before == 1, w.mbox.opened - before
        # AAAA is answered locally as "no data" because the server has no IPv6.
        sock.sendto(dns_query(7, "v6.example.com", 28), ("198.18.0.2", 53))
        answer = sock.recv(4096)
        assert answer[3] & 15 == 0 and answer[6:8] == b"\0\0"
        assert ("v6.example.com", 28) not in w.resolver.queries
        # An answer that does not fit is truncated and then fetched over TCP.
        sock.sendto(dns_query(8, "big.example.com", 16), ("198.18.0.2", 53))
        assert sock.recv(4096)[2] & 2
    with connect(53, "198.18.0.2") as sock:
        query = dns_query(9, "big.example.com", 16)
        sock.sendall(struct.pack("!H", len(query)) + query)
        size = struct.unpack("!H", sock.recv(2, socket.MSG_WAITALL))[0]
        assert len(sock.recv(size, socket.MSG_WAITALL)) == size > 2000
    assert w.mbox.opened - before == 1
    try:
        connect(853, "198.18.0.2").close()
    except ConnectionRefusedError:
        return
    raise AssertionError("port 853 accepted a connection")


def test_ipv6_is_refused_before_connecting(w):
    sock = client_socket(family=socket.AF_INET6)
    try:
        sock.connect(("2001:db8::1", 80))
    except ConnectionRefusedError:
        return
    except OSError as err:
        return print(f"    skipped, no IPv6 here: {err}")
    raise AssertionError("connected")


def test_replayed_request_gets_404(w):
    with connect(7) as sock:
        sock.sendall(b"hi")
        assert sock.recv(10) == b"hi"
        assert b"hi" not in w.mbox.requests[-1]
        # The last of each kind.
        requests = {is_resumed(request): request for request in w.mbox.requests}
        assert len(requests) == 2
        for request in requests.values():
            with netns("mbox"):
                again = socket.create_connection(("10.0.1.2", 9443))
            again.settimeout(5)
            again.sendall(request)
            assert read_all(again).startswith(b"HTTP/1.1 404 ")
        for bad in (b"GET / HTTP/1.1\r\n\r\n", b"GET /tunnel HTTP/1.1\r\nX-Tunnel: AAAA\r\n\r\n"):
            with netns("mbox"):
                other = socket.create_connection(("10.0.1.2", 9443))
            other.sendall(bad)
            assert read_all(other).startswith(b"HTTP/1.1 404 ")


def test_keepalive_and_idle_close(w):
    push, web = connect(5228, timeout=60), connect(7, timeout=60)
    for sock in (push, web):
        sock.sendall(b"a")
        assert sock.recv(1) == b"a"
    start = time.monotonic()
    expect_reset(lambda: web.recv(1))
    idle = time.monotonic() - start
    assert PING - 1 <= idle <= 2 * PING + 1, idle
    time.sleep(2 * IDLE_LIMIT - idle)
    push.sendall(b"b")
    assert push.recv(1) == b"b", "the kept connection must survive the middlebox"


def test_idle_connections_do_not_wake_the_client(w):
    socks = [connect(5228) for _ in range(200)]
    for sock in socks:
        sock.sendall(b"a")
        assert sock.recv(1) == b"a"
    time.sleep(1.5)
    pid = client_pid(w)

    def switches():
        total = 0
        for task in Path(f"/proc/{pid}/task").iterdir():
            total += int(re.search(r"^voluntary_ctxt_switches:\s*(\d+)", (task / "status").read_text(), re.M)[1])
        return total

    # Between two pings nothing at all should run. Find a quiet window.
    counts = []
    for _ in range(10):
        before = switches()
        time.sleep(1)
        counts.append(switches() - before)
    print(f"    wake-ups per second: {counts}")
    assert sorted(counts)[len(counts) // 2] <= 2, counts
    rss = int(re.search(r"VmRSS:\s*(\d+)", Path(f"/proc/{pid}/status").read_text())[1])
    print(f"    {rss // 1024} MiB resident")
    for sock in socks:
        sock.close()


def client_pid(w):
    # `ip netns exec` replaces itself with the command.
    return w.client.pid


def test_network_change(w):
    old = connect(5228)
    old.sendall(b"a")
    old.recv(1)
    w.tell("network cellular")
    expect_reset(lambda: old.recv(1))
    start = time.monotonic()
    echo_works(3)
    assert time.monotonic() - start < 3
    w.drain()
    w.tell("network none")
    w.wait_for("waitingNetwork")
    before = w.mbox.opened
    waiting = connect(7)
    waiting.sendall(b"later")
    time.sleep(2)
    assert w.mbox.opened == before, "no attempts without a network"
    w.tell("network wifi")
    assert waiting.recv(10) == b"later", "the application's connection is held"
    w.wait_for('"connected"')


def test_backoff_while_unreachable(w):
    w.drain()
    w.mbox.blocked = True
    held = connect(7, timeout=40)
    held.sendall(b"held")
    w.wait_for("unreachable")
    time.sleep(2)
    w.mbox.blocked = False
    assert held.recv(10) == b"held"
    w.wait_for('"connected"')


def test_server_crash_resets_connections(w):
    sock = connect(5228)
    sock.sendall(b"a")
    sock.recv(1)
    w.server.kill()
    w.server.wait()
    expect_reset(lambda: sock.recv(1))
    w.start_server()
    echo_works(10)


def test_probe_sets_the_interval(w):
    w.tell("probe 15")
    line = w.wait_for("probe", 40)
    # 15 s is just beyond what this middlebox allows.
    assert "alive: false" in line, line
    assert "alive: true" not in line


def test_screen_off_batches_small_writes(w):
    with connect(7) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"a")
        assert sock.recv(1) == b"a"

        def delay():
            time.sleep(2.5)
            start = time.monotonic()
            sock.sendall(b"b")
            assert sock.recv(1) == b"b"
            return time.monotonic() - start

        assert delay() < 0.2
        w.tell("screen off")
        # Another connection may have the radio awake, so allow a retry.
        held = max(delay() for _ in range(2))
        assert 0.8 < held < 1.3, held
        w.tell("screen on")
        time.sleep(0.1)
        assert delay() < 0.2


def test_host_change_is_adopted(w):
    out = w.publish(["bad\nX-Evil: 1"], ok=False)
    assert "host" in out, out
    w.publish(["two.example.com", "one.example.com"])
    echo_works()
    w.wait_for("configuration")
    assert w.profile()["config"]["endpoints"][0]["host"] == "two.example.com"
    before = len(w.mbox.hosts)
    echo_works()
    assert w.mbox.hosts[before:] == ["two.example.com"], w.mbox.hosts[before:]


def test_broken_config_is_not_adopted(w):
    version = w.profile()["config"]["version"]
    assert "nothing was published" in w.publish(["three.example.com"], ok=False, port=1234)
    w.publish(["three.example.com"], force=True, port=1234)
    for _ in range(3):
        echo_works()
        time.sleep(0.5)
    assert w.profile()["config"]["version"] == version
    w.publish(["four.example.com"])
    echo_works()
    w.wait_for("configuration")
    assert w.profile()["config"]["endpoints"][0]["host"] == "four.example.com"


def test_latency_with_150_ms_round_trip(w):
    w.mbox.delay = 0.075
    try:
        with connect(7) as sock:
            start = time.monotonic()
            sock.sendall(b"hi")
            assert sock.recv(2) == b"hi"
            first_byte = time.monotonic() - start
        with client_socket(socket.SOCK_DGRAM) as sock:
            times = []
            for i in range(3):
                start = time.monotonic()
                sock.sendto(dns_query(i, f"latency{i}.example.com"), ("198.18.0.2", 53))
                sock.recv(4096)
                times.append(time.monotonic() - start)
        print(f"    first byte {first_byte * 1000:.0f} ms, DNS {', '.join(f'{t * 1000:.0f}' for t in times)} ms")
        assert first_byte < 0.22, "early data must travel with the request"
        assert max(times[1:]) < 0.2, "a warm DNS connection needs one round trip"
    finally:
        w.mbox.delay = 0


def download_speed(size):
    with connect(19, timeout=60) as sock:
        start = time.monotonic()
        sock.sendall(b"%d\n" % size)
        assert len(read_all(sock)) == size
        return size / (time.monotonic() - start)


def test_window_grows_on_long_paths(w):
    w.mbox.delay = 0.075
    try:
        # 256 KiB per round trip would be 1.7 MB/s, 1 MiB is 7 MB/s.
        normal = download_speed(24 << 20)
        w.adopt(["five.example.com"], window_kb={"initial": 512, "max": 4096})
        large = download_speed(64 << 20)
        print(f"    at most 1 MiB: {normal / 1e6:.1f} MB/s, at most 4 MiB: {large / 1e6:.1f} MB/s")
        assert normal > 4e6 and large > 1.8 * normal
    finally:
        w.mbox.delay = 0


def test_brutal_rate_is_shared_by_all_connections_of_a_device(w):
    w.config.write_text(w.config.read_text() + "brutal_mbps = { wifi = 80 }\n")
    w.server.terminate()
    w.server.wait()
    w.start_server()
    log = (w.tmp / "server.log").read_text()

    def total_speed(connections, size):
        start = time.monotonic()
        with ThreadPoolExecutor(connections) as pool:
            list(pool.map(download_speed, [size // connections] * connections))
        return size / (time.monotonic() - start)

    if "tcp-brutal 2." not in log:
        assert "brutal_mbps has no effect" in log, log
        assert total_speed(4, 32 << 20) > 20e6, "the default algorithm must stay in use"
        return print("    only the fallback was tested, tcp-brutal is not loaded")
    one, four = total_speed(1, 32 << 20), total_speed(4, 32 << 20)
    w.tell("network cellular")
    time.sleep(0.5)
    unlimited = total_speed(4, 32 << 20)
    print(f"    1 connection {one / 1e6:.1f} MB/s, 4 connections {four / 1e6:.1f}, not configured {unlimited / 1e6:.0f}")
    assert 8e6 < one < 11e6 and 8e6 < four < 11e6 and unlimited > 20e6


def test_next_endpoint_is_used_when_the_first_fails(w):
    def endpoint(port, host):
        return {"address": "10.0.0.1", "port": port, "host": host, "path": "/tunnel", "server_public_key": w.key}

    w.adopt([], endpoints=[endpoint(82, "dead.example.com"), endpoint(81, "alive.example.com")])
    start = time.monotonic()
    echo_works()
    assert time.monotonic() - start < 1
    before = len(w.mbox.hosts)
    for _ in range(5):
        echo_works()
    assert w.mbox.hosts[before:] == ["alive.example.com"] * 5, w.mbox.hosts[before:]


def test_server_is_found_again_when_its_domain_moves(w):
    assert "address" in w.admin("bootstrap", "--address", "vpn.example.com:80", ok=False)
    w.bootstrap = w.admin("bootstrap", "--address", "vpn.example.com").split()[0]
    names = PublicDns(MOVED_FROM)
    options = ["--nameserver", "10.0.0.1:53"]
    w.stop_client()
    w.login(options=options)
    lookup = [("vpn.example.com", 1), ("vpn.example.com", 28)]
    assert sorted(names.queries) == lookup, names.queries

    # Without the published IP address, which would help out.
    profile = w.profile()
    profile["config"]["endpoints"] = profile["bootstrap"]["endpoints"]
    (w.tmp / "profile.json").write_text(json.dumps(profile))
    names.queries.clear()
    w.drain()
    w.start_client(options=options)
    for _ in range(5):
        echo_works()
    assert sorted(names.queries) == lookup, "connections share one lookup"

    # The known address still works while the DNS server does not answer.
    names.address = None
    switch_network(w, "cellular")
    echo_works(timeout=10)
    assert len(names.queries) > len(lookup)

    names.address = "10.0.0.1"
    ip("mbox", "addr", "del", f"{MOVED_FROM}/32", "dev", "tocli")
    echo_works(timeout=30)


def test_connections_share_the_keys_of_one_handshake(w):
    echo_works()
    before = len(w.mbox.requests)
    for _ in range(30):
        echo_works()
    switch_network(w, "cellular")
    echo_works()
    switch_network(w, "wifi")
    echo_works()
    kinds = [is_resumed(request) for request in w.mbox.requests[before:]]
    assert len(kinds) >= 32
    # The session may have reached its age limit in between.
    assert kinds.count(False) <= 1, kinds

    # A new server process does not know the session. The application must not notice.
    w.drain()
    w.server.kill()
    w.server.wait()
    w.start_server()
    before = len(w.mbox.requests)
    echo_works()
    echo_works()
    kinds = [is_resumed(request) for request in w.mbox.requests[before:]]
    assert kinds[:2] == [True, False] and kinds[-1], kinds


def test_dns_query_prepares_a_connection(w):
    w.adopt(["six.example.com"], preconnect=3)
    lookups = client_socket(socket.SOCK_DGRAM)

    def lookup(kind=1):
        start = time.monotonic()
        lookups.sendto(dns_query(lookup.count, f"page{lookup.count}.example.com", kind), ("198.18.0.2", 53))
        lookup.count += 1
        lookups.recv(4096)
        return time.monotonic() - start

    def first_byte():
        start = time.monotonic()
        echo_works()
        return time.monotonic() - start

    lookup.count = 0
    text = 16  # not followed by a connection
    lookup(text)
    echo_works()
    with round_trip(150):
        without = [first_byte() for _ in range(5)]
        accepted = w.mbox.accepted
        queries, prepared = zip(*[(lookup(), first_byte()) for _ in range(5)])
        assert w.mbox.accepted == accepted + 5, "every prepared connection was used"
    show = lambda times: " ".join(f"{t * 1000:.0f}" for t in sorted(times))
    print(f"    150 ms round trip: first byte after {show(without)} ms, with a query before {show(prepared)} ms")
    print(f"    the queries took {show(queries)} ms")
    assert 0.29 < sorted(without)[2] < 0.35 and sorted(prepared)[2] < 0.2 and sorted(queries)[2] < 0.2

    # Applications also look up names they never connect to.
    accepted = w.mbox.accepted
    for _ in range(10):
        lookup()
    time.sleep(0.2)
    assert w.mbox.accepted == accepted + 3, "the number of unused connections is limited"
    time.sleep(9)
    # They have expired and must not be used; the next connection is a new one.
    echo_works()
    assert w.mbox.accepted == accepted + 4
    w.tell("screen off")
    time.sleep(0.1)
    lookup()
    time.sleep(0.2)
    assert w.mbox.accepted == accepted + 4, "nothing is prepared while the screen is off"
    w.tell("screen on")


def test_connections_reopened_after_idle_close_are_kept(w):
    for _ in range(2):
        with connect(7, timeout=60) as sock:
            sock.sendall(b"a")
            assert sock.recv(1) == b"a"
            expect_reset(lambda: sock.recv(1))
        echo_works()  # reconnects at once, as an application with a push channel would
    with connect(7, timeout=60) as sock:
        sock.sendall(b"a")
        assert sock.recv(1) == b"a"
        time.sleep(1.5 * IDLE_LIMIT)
        sock.sendall(b"b")
        assert sock.recv(1) == b"b"


def test_no_descriptors_or_memory_leak(w):
    def usage():
        return [
            (len(list(Path(f"/proc/{p.pid}/fd").iterdir())), int(re.search(r"VmRSS:\s*(\d+)", Path(f"/proc/{p.pid}/status").read_text())[1]))
            for p in (w.client, w.server)
        ]

    test_many_short_connections(w)
    time.sleep(3)
    before = usage()
    for _ in range(3):
        test_many_short_connections(w)
    time.sleep(3)
    after = usage()
    print(f"    (descriptors, KiB) client {before[0]} -> {after[0]}, server {before[1]} -> {after[1]}")
    for (fds_before, rss_before), (fds_after, rss_after) in zip(before, after):
        assert fds_after <= fds_before + 5 and rss_after < rss_before * 1.3 + 4096


def test_ipv6_only_uplink(w):
    w.stop_client()
    for ns, dev, address in (
        ("cli", "tombox", "fd01::2"), ("mbox", "tocli", "fd01::1"),
        ("mbox", "tosrv", "fd02::1"), ("srv", "tombox", "fd02::2"),
    ):
        ip(ns, "-6", "addr", "add", f"{address}/64", "dev", dev, "nodad")
    ip("cli", "addr", "del", "10.0.0.2/24", "dev", "tombox")
    ip("srv", "-6", "route", "add", "fd01::/64", "via", "fd02::1")
    w.server.terminate()
    w.server.wait()
    w.config.write_text(w.config.read_text().replace("10.0.1.2:9443", "[::]:9443"))
    w.start_server()  # The readiness probe still connects over IPv4.
    listener = asyncio.start_server(w.mbox.handle, "fd01::1", 80)
    asyncio.run_coroutine_threadsafe(listener, w.mbox.loop.loop).result(5)
    names = PublicDns("fd01::1", listen="fd01::1")
    options = ["--nameserver", "[fd01::1]:53"]
    endpoint = dict(w.profile()["config"]["endpoints"][0], address="fd01::1")
    w.publish([], endpoints=[endpoint], ipv6=True)
    assert not json.loads(w.admin("config", "show"))["ipv6"]
    w.bootstrap = w.admin("bootstrap", "--address", "vpn.example.com").split()[0]
    w.login(options=options)
    w.start_client(options=options)
    echo_works()
    assert ("vpn.example.com", 28) in names.queries
    test_ipv6_is_refused_before_connecting(w)


def test_ipv6_through_the_tunnel(w):
    ip("srv", "-6", "addr", "add", "2600::1/64", "dev", "toinet", "nodad")
    ip("inet", "-6", "addr", "add", "2600::2/64", "dev", "tosrv", "nodad")
    w.config.write_text(w.config.read_text() + "ipv6 = true\n")
    w.server.terminate()
    w.server.wait()
    w.start_server()
    w.adopt(["eight.example.com"])
    w.stop_client()
    names = PublicDns("10.0.0.1")
    w.start_client(options=["--nameserver", "10.0.0.1:53"])
    with client_socket(socket.SOCK_DGRAM) as sock:
        for name in ("six.example.com", "broken.example.com"):
            sock.sendto(dns_query(7, name, 28), ("198.18.0.2", 53))
            assert sock.recv(4096).endswith(socket.inet_pton(socket.AF_INET6, "2600::2")), name
            assert (name, 28) in w.resolver.queries
        for kind in (28, 65):
            sock.sendto(dns_query(kind, "both.example.com", kind), ("198.18.0.2", 53))
            answer = sock.recv(4096)
            assert answer[1] == kind and answer[3] & 15 == 0 and answer[6:8] == b"\0\0", answer
        # Applications ask for both families at once.
        for i in range(50):
            sock.sendto(dns_query(2 * i, f"both{i}.example.com"), ("198.18.0.2", 53))
            sock.sendto(dns_query(2 * i + 1, f"both{i}.example.com", 28), ("198.18.0.2", 53))
        found = {answer[1]: answer[7] for answer in (sock.recv(4096) for _ in range(100))}
        assert found == {i: (i + 1) % 2 for i in range(100)}, found
    assert not any(name.startswith("both") and kind != 1 for name, kind in w.resolver.queries)
    assert not names.queries, names.queries

    class Udp(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.transport.sendto(data, addr)

    async def serve():
        await asyncio.start_server(w.internet.echo, "2600::2", 7)
        await asyncio.get_running_loop().create_datagram_endpoint(Udp, local_addr=("2600::2", 7))

    asyncio.run_coroutine_threadsafe(serve(), w.internet.loop.loop).result(5)
    with client_socket(family=socket.AF_INET6) as sock:
        sock.connect(("2600::2", 7))
        sock.sendall(b"six")
        assert sock.recv(10) == b"six"
    with client_socket(socket.SOCK_DGRAM, socket.AF_INET6) as sock:
        sock.sendto(b"six", ("2600::2", 7))
        assert sock.recvfrom(10)[0] == b"six"


def test_up_configures_and_restores_the_system(w):
    # The server is only known by name, which the system resolver would look up in the tunnel.
    w.bootstrap = w.admin("bootstrap", "--address", "vpn.example.com").split()[0]
    names = PublicDns("10.0.0.1")
    options = ["--nameserver", "10.0.0.1:53"]

    def sign_in():
        w.login(options=options)
        profile = w.profile()
        profile["config"]["endpoints"] = profile["bootstrap"]["endpoints"]
        (w.tmp / "profile.json").write_text(json.dumps(profile))

    w.stop_client()
    sign_in()
    ip("cli", "link", "del", "tun0")
    ip("cli", "route", "add", "default", "via", "10.0.0.1")
    sh("mount", "-t", "tmpfs", "tmpfs", "/etc")
    resolv_conf, backup = Path("/etc/resolv.conf"), Path("/etc/resolv.conf.simplevpn")
    original = "nameserver 10.0.0.1\n"
    resolv_conf.write_text(original)

    def rp_filter(value=None, interface="tombox"):
        # A process of its own, because /proc/sys/net shows the namespace of the main thread.
        action = "cat" if value is None else f"echo {value} >"
        command = ["ip", "netns", "exec", "cli", "sh", "-c", f"{action} /proc/sys/net/ipv4/conf/{interface}/rp_filter"]
        return sh(*command, capture_output=True, text=True).stdout.strip()

    def tunnel_exists():
        return subprocess.run(["ip", "-n", "cli", "link", "show", "simplevpn"], capture_output=True).returncode == 0

    def echo_soon():
        end = time.monotonic() + 10
        while "198.18.0.2" not in resolv_conf.read_text() and time.monotonic() < end:
            time.sleep(0.05)
        while True:
            try:
                return echo_works(2)
            except OSError:
                if time.monotonic() > end:
                    raise
                time.sleep(0.2)

    rp_filter(1)
    # The higher value counts, and some distributions start with 2 here.
    rp_filter(0, "all")
    names.queries.clear()
    w.drain()
    w.start_client(command="up")
    echo_soon()
    assert "nameserver 198.18.0.2" in resolv_conf.read_text() and backup.read_text() == original
    with client_socket(socket.SOCK_DGRAM) as sock:
        sock.sendto(dns_query(1, "up.example.com"), ("198.18.0.2", 53))
        assert sock.recv(4096).endswith(socket.inet_aton(INET))
    assert rp_filter() == "2"
    assert {name for name, _ in names.queries} == {"vpn.example.com"}, names.queries

    # Another address breaks the old connections, and losing the route pauses the tunnel.
    old = connect(5228)
    old.sendall(b"a")
    old.recv(1)
    ip("cli", "addr", "add", "10.0.0.4/24", "dev", "tombox")
    time.sleep(1.5)
    old.sendall(b"b")
    assert old.recv(1) == b"b", "an additional address does no harm"
    w.drain()
    ip("cli", "route", "del", "default")
    expect_reset(lambda: old.recv(1))
    w.wait_for("waitingNetwork")
    # The next network comes with other DNS servers, written by its manager.
    original = "# new network\nnameserver 10.0.0.1\n"
    resolv_conf.write_text(original)
    names.queries.clear()
    ip("cli", "route", "add", "default", "via", "10.0.0.1")
    w.wait_for('"connected"')
    echo_works()
    assert "nameserver 198.18.0.2" in resolv_conf.read_text() and backup.read_text() == original
    assert ("vpn.example.com", 1) in names.queries, "looked up again in the new network"

    # Nothing but the backup may be left after a crash, and the next start uses it.
    w.client.kill()
    w.client.wait()
    assert not tunnel_exists() and backup.exists()
    w.start_client(command="up")
    echo_soon()
    assert backup.read_text() == original
    w.client.terminate()
    assert w.client.wait(5) == 0
    assert not tunnel_exists() and not backup.exists() and resolv_conf.read_text() == original

    # A revoked device must not keep the computer offline.
    w.start_client(command="up")
    echo_soon()
    w.admin("device", "revoke", w.profile()["device_id"])
    for _ in range(3):
        with contextlib.suppress(OSError):
            echo_works(2)
    assert w.client.wait(20) != 0
    assert not tunnel_exists() and resolv_conf.read_text() == original

    sign_in()
    device = w.profile()["device_id"]
    command = ["ip", "netns", "exec", "cli", BIN / "tunnel-cli", *options, "--profile", w.tmp / "profile.json", "logout"]
    sh(*command)
    assert device not in w.admin("device", "list", "alice") and not (w.tmp / "profile.json").exists()


def test_named_profiles(w):
    home, cwd = w.tmp / "home", w.tmp / "cwd"
    home.mkdir()
    cwd.mkdir()
    env = {name: value for name, value in os.environ.items() if not name.startswith("SUDO_")} | {"HOME": str(home)}
    sh("mount", "-t", "tmpfs", "tmpfs", "/etc")
    Path("/etc/resolv.conf").write_text("nameserver 10.0.0.1\n")
    command = ["ip", "netns", "exec", "cli", BIN / "tunnel-cli"]

    def cli(*args, stdin="", ok=True):
        done = subprocess.run([*command, *args], input=stdin, capture_output=True, text=True, env=env, cwd=cwd)
        assert (done.returncode == 0) == ok, done.stdout + done.stderr
        return done.stdout + done.stderr

    def marked():
        return [line.split()[1] for line in cli("list").splitlines() if line.startswith("*")]

    account = f"{w.bootstrap}\nalice\n{PASSWORD}\n"
    saved = home / ".config/simplevpn"
    cli("login", "work", stdin=account)
    cli("login", "home", stdin=account)
    work, other = (json.loads((saved / f"{name}.json").read_text()) for name in ("work", "home"))
    assert work["device_id"] != other["device_id"] and (saved / "home.json").stat().st_mode & 0o777 == 0o600
    devices = w.admin("device", "list", "alice")
    assert "command line (work)" in devices and "command line (home)" in devices
    assert marked() == ["work"], "the first one stays selected"
    cli("use", "home")
    assert marked() == ["home"]

    assert "already exists" in cli("login", "work", stdin=account, ok=False)
    assert json.loads((saved / "work.json").read_text()) == work
    assert "either" in cli("--profile", saved / "work.json", "up", "home", ok=False)
    (saved / "broken.json").write_text("{")
    assert "broken" in cli("list") and "error" in cli("list")

    # The running one may still be written, so it must stay. Others may change.
    w.stop_client()
    w.lines = queue.Queue()
    with open(w.tmp / "up.log", "wb") as log:
        running = subprocess.Popen([*command, "up", "work"], stdout=log, stderr=log, env=env, cwd=cwd)
    try:
        end = time.monotonic() + 10
        while "all traffic" not in (w.tmp / "up.log").read_text():
            assert running.poll() is None and time.monotonic() < end, (w.tmp / "up.log").read_text()
            time.sleep(0.05)
        assert "in use" in cli("logout", "work", ok=False)
        assert "in use" in cli("login", "work", "--overwrite", stdin=account, ok=False)
        cli("logout")
        assert not (saved / "home.json").exists() and (saved / "work.json").exists()
    finally:
        running.terminate()
        assert running.wait(5) == 0

    # Empty answers keep the server and the user.
    cli("login", "work", "--overwrite", stdin=f"\n\n{PASSWORD}\n")
    assert json.loads((saved / "work.json").read_text())["device_id"] != work["device_id"]
    assert marked() == ["work"], "selected, because the selected one is gone"
    shutil.copy(saved / "work.json", cwd / "profile.json")
    assert marked() == ["work"]
    (saved / "selected").unlink()
    assert marked() == [str(cwd / "profile.json")], "where earlier versions kept it"


SERVER = "8.8.0.1"
INTERNAL = "8.8.0.4"


def use_proxy(w, text):
    """Restarts the server and starts targets on port 13 that tell who contacted them."""
    ip("inet", "addr", "add", f"{INTERNAL}/24", "dev", "tosrv")

    class Udp(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.transport.sendto(addr[0].encode(), addr)

    async def tell(reader, writer):
        writer.write(writer.get_extra_info("peername")[0].encode())
        writer.close()

    async def serve():
        for host in (INET, INTERNAL):
            await asyncio.start_server(tell, host, 13)
            await asyncio.get_running_loop().create_datagram_endpoint(Udp, local_addr=(host, 13))

    asyncio.run_coroutine_threadsafe(serve(), w.internet.loop.loop).result(5)
    w.config.write_text(f'{w.config.read_text()}allow_networks = ["{INTERNAL}/32"]\n{text}')
    w.server.terminate()
    w.server.wait()
    w.start_server()


def tcp_source(host=INET):
    with connect(13, host) as sock:
        return read_all(sock).decode()


def udp_source(host=INET):
    with client_socket(socket.SOCK_DGRAM, timeout=3) as sock:
        sock.sendto(b"who", (host, 13))
        return sock.recv(100).decode()


def resolve(name):
    with client_socket(socket.SOCK_DGRAM, timeout=3) as sock:
        sock.sendto(dns_query(1, name), ("198.18.0.2", 53))
        assert sock.recv(4096).endswith(socket.inet_aton(INET))


def server_log(w, text):
    end = time.monotonic() + 5
    while text not in (log := (w.tmp / "server.log").read_text()):
        assert time.monotonic() < end, log
        time.sleep(0.05)


def test_socks5_carries_everything_but_internal_networks(w):
    proxy, dns = SocksProxy(password=("name", "secret")), Resolver("inet", INET)
    login = 'username = "name"\npassword = "secret"\n'
    use_proxy(w, f'resolver = "{INET}:53"\n[socks5]\naddress = "{INET2}:1080"\n{login}dns = true\n')
    server_log(w, "socks5: ready, including UDP")
    assert (tcp_source(), udp_source()) == (INET2, INET2)
    assert (tcp_source(INTERNAL), udp_source(INTERNAL)) == (SERVER, SERVER)
    assert not any(host == INTERNAL for _, host, _ in proxy.requests)
    resolve("proxied.example.com")
    assert ("proxied.example.com", 1) in dns.queries and (1, INET, 53) in proxy.requests
    assert not w.resolver.queries
    test_udp_uses_one_public_port_for_all_peers(w)
    test_both_directions_at_once(w)
    test_refused_and_forbidden_targets_are_resets(w)

    # Nothing may leave directly while the proxy is down.
    proxy.stop()
    time.sleep(0.5)
    with connect(13) as sock:
        expect_reset(lambda: read_all(sock))
    try:
        source = udp_source()
    except TimeoutError:
        source = None
    assert source is None, source
    SocksProxy(password=("name", "secret"))
    assert (tcp_source(), udp_source()) == (INET2, INET2)


def test_socks5_without_udp_sends_datagrams_directly(w):
    proxy = SocksProxy(udp=False)
    use_proxy(w, f'[socks5]\naddress = "{INET2}:1080"\n')
    server_log(w, "refuses UDP")
    assert (tcp_source(), udp_source()) == (INET2, SERVER)
    test_udp_uses_one_public_port_for_all_peers(w)
    resolve("direct.example.com")
    assert ("direct.example.com", 1) in w.resolver.queries
    assert not any(port == 53 for _, _, port in proxy.requests)


def test_socks5_settings(w):
    SocksProxy(password=("name", "secret"))
    start = f'[socks5]\naddress = "{INET2}:1080"\n'
    plain = w.config.read_text()
    for bad in ('[socks5]\naddress = "127.0.0.1"\n', start + 'username = "name"\n', start + 'username = ""\npassword = "x"\n'):
        w.config.write_text(plain + bad)
        assert "socks5: " in w.admin("user", "list", ok=False)
    w.config.write_text(plain)
    use_proxy(w, start + 'username = "name"\npassword = "secret"\nudp = false\n')
    server_log(w, "UDP is sent directly as configured")
    assert (tcp_source(), udp_source()) == (INET2, SERVER)
    w.config.write_text(w.config.read_text().replace('"secret"', '"wrong"'))
    w.server.terminate()
    w.server.wait()
    w.start_server()
    server_log(w, "wrong user name or password")
    with connect(13) as sock:
        expect_reset(lambda: read_all(sock))


def test_wrong_passwords_and_device_limit(w):
    assert "bad_credentials" in w.login("wrong password", ok=False, profile="other.json")
    for i in range(4):
        w.login(profile=f"extra{i}.json")
    out = w.login(ok=False, profile="extra5.json")
    assert "device_limit" in out
    oldest_extra = json.loads((w.tmp / "extra0.json").read_text())["device_id"]
    assert oldest_extra in out
    w.login(profile="extra5.json", replace=oldest_extra)
    listed = w.admin("device", "list", "alice")
    assert oldest_extra not in listed and len(listed.splitlines()) == 5, listed
    for _ in range(5):
        assert "bad_credentials" in w.login("wrong password", ok=False, profile="other.json")
    assert "too_many_attempts" in w.login(ok=False, profile="other.json")


def test_password_is_stored_nowhere(w):
    for path in w.tmp.rglob("*"):
        if path.is_file():
            assert PASSWORD.encode() not in path.read_bytes(), path
    logs = (w.tmp / "server.log").read_text() + (w.tmp / "client.log").read_text()
    for secret in ("example.com", INET, w.profile()["private_key"]):
        assert secret not in logs, secret


def test_wrong_clock_is_corrected(w):
    source = w.tmp / "shift.c"
    source.write_text(
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <time.h>\n"
        "int clock_gettime(clockid_t c, struct timespec *t) {\n"
        "  static int (*real)(clockid_t, struct timespec *);\n"
        '  if (!real) real = dlsym(RTLD_NEXT, "clock_gettime");\n'
        "  int r = real(c, t); if (c == CLOCK_REALTIME) t->tv_sec += 7200; return r; }\n"
    )
    sh("cc", "-shared", "-fPIC", "-o", str(w.tmp / "shift.so"), str(source))
    w.stop_client()
    w.start_client(env={**os.environ, "LD_PRELOAD": str(w.tmp / "shift.so")})
    echo_works()
    w.stop_client()
    w.start_client()


def test_administration_survives_running_out_of_descriptors(w):
    limits = resource.prlimit(w.server.pid, resource.RLIMIT_NOFILE)
    log = w.tmp / "server.log"
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(5)
        # No new descriptor fits below 3, so accepting fails.
        resource.prlimit(w.server.pid, resource.RLIMIT_NOFILE, (3, limits[1]))
        try:
            control.connect(str(w.tmp / "db" / "control.sock"))
            control.sendall(b"reload\n")
            control.shutdown(socket.SHUT_WR)
            time.sleep(0.5)
        finally:
            resource.prlimit(w.server.pid, resource.RLIMIT_NOFILE, limits)
        assert control.recv(100) == b"ok\n"
    errors = log.read_text().count("control socket: ")
    assert 1 <= errors < 10, f"{errors} errors: accepting must fail and be retried without spinning"


def test_revoked_device_is_disconnected(w):
    device = w.profile()["device_id"]
    sock = connect(5228)
    sock.sendall(b"a")
    sock.recv(1)
    w.drain()
    start = time.monotonic()
    w.admin("device", "revoke", device)
    expect_reset(lambda: sock.recv(1))
    assert time.monotonic() - start < 2
    again = connect(7, timeout=20)
    again.sendall(b"x")
    expect_reset(lambda: again.recv(1))
    assert "failed" in w.wait_for("device_revoked")
    w.stop_client()


def test_password_change_can_revoke_all_devices(w):
    w.admin("user", "passwd", "alice", "--password-stdin", stdin=PASSWORD + " 2\n")
    assert len(w.admin("device", "list", "alice").splitlines()) == 4
    w.admin("user", "passwd", "alice", "--revoke-devices", "--password-stdin", stdin=PASSWORD + "\n")
    assert not w.admin("device", "list", "alice")


def test_logout_removes_the_device(w):
    # The account is locked after the failed attempts above; a restart forgets that.
    w.server.terminate()
    w.server.wait()
    w.start_server()
    w.login()
    w.start_client()
    device = w.profile()["device_id"]
    assert device in w.admin("device", "list", "alice")
    w.tell("logout")
    assert "Ok" in w.wait_for("logout")
    assert device not in w.admin("device", "list", "alice")


# These build on each other and share one client and server.
ACCOUNTS = [
    test_wrong_passwords_and_device_limit,
    test_password_is_stored_nowhere,
    test_wrong_clock_is_corrected,
    test_administration_survives_running_out_of_descriptors,
    test_revoked_device_is_disconnected,
    test_password_change_can_revoke_all_devices,
    test_logout_removes_the_device,
]


def run_group(names):
    """Runs tests one after another. Called in namespaces of its own."""
    setup_network()
    tmp = Path(tempfile.mkdtemp(prefix="tunnel-e2e-"))
    world, failed = None, []
    mbox, internet, resolver = Middlebox(), Internet(), Resolver()
    try:
        world = World(tmp)
        world.mbox, world.internet, world.resolver = mbox, internet, resolver
        for name in names:
            start = time.monotonic()
            try:
                globals()[name](world)
                print(f"ok   {name} ({time.monotonic() - start:.1f} s)", flush=True)
            except Exception as err:
                failed.append(name)
                line = traceback.extract_tb(err.__traceback__)[1].lineno
                print(f"FAIL {name}, line {line}: {type(err).__name__}: {err}", flush=True)
                if world.client.poll() is not None or world.server.poll() is not None:
                    break
    finally:
        for process in (world and world.client, world and world.server):
            if process:
                process.send_signal(signal.SIGKILL)
        if failed or world is None:
            print(f"logs kept in {tmp}")
        else:
            shutil.rmtree(tmp)
    sys.exit(bool(failed))


def main():
    wanted = sys.argv[1:]
    tests = [name for name in globals() if name.startswith("test_")]
    accounts = [test.__name__ for test in ACCOUNTS]
    groups = [[name] for name in tests if name not in accounts] + [accounts]
    groups = [[name for name in group if not wanted or any(part in name for part in wanted)] for group in groups]

    def start(names):
        command = ["unshare", "-Urnm", "--propagation", "private", sys.executable, __file__, *names]
        env = {**os.environ, "E2E_INNER": "1"}
        return subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    began, failures = time.monotonic(), 0
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        for done in as_completed([pool.submit(start, group) for group in groups if group]):
            print(done.result().stdout, end="", flush=True)
            failures += done.result().returncode != 0
    print(f"{'FAILED' if failures else 'all passed'} in {time.monotonic() - began:.0f} s")
    sys.exit(bool(failures))


if __name__ == "__main__":
    if "E2E_INNER" in os.environ:
        run_group(sys.argv[1:])
    else:
        main()
