"""Runs inside the VM only. Measure the phone-facing veth, not TUN or the server."""

import argparse
import contextlib
import json
import os
import queue
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, '/tests/e2e')
import run as lab


class Push(lab.Internet):
    def __init__(self):
        self.peers = queue.Queue()
        super().__init__()

    async def echo(self, reader, writer):
        self.peers.put(writer)
        await super().echo(reader, writer)


class Trace:
    def __init__(self):
        with lab.netns('cli'):
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            self.sock.bind(('tombox', 0))
        self.sock.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS on Linux amd64
        self.sock.settimeout(0.2)
        self.events = []

    def capture(self):
        while True:
            try:
                packet, ancillary, _, addr = self.sock.recvmsg(65536, 128)
            except TimeoutError:
                if self.done.is_set():
                    break
                continue
            if packet[12:14] != b'\x08\x00':  # IPv4 only; exclude ARP and IPv6 link-local chatter
                continue
            sec, ns = struct.unpack('ll', ancillary[0][2])
            self.events.append((sec + ns / 1e9, len(packet) if addr[2] == socket.PACKET_OUTGOING else -len(packet)))

    @contextlib.contextmanager
    def record(self):
        self.done = threading.Event()
        with self.sock, ThreadPoolExecutor(1) as pool:
            job = pool.submit(self.capture)
            self.start_time = time.time()
            try:
                yield
            finally:
                self.done.set()
            job.result()
            _, drops = struct.unpack('II', self.sock.getsockopt(263, 6, 8))  # SOL_PACKET / PACKET_STATISTICS
            assert not drops, f'capture lost {drops} frames'

    def frames(self, duration):
        return [[round(t - self.start_time, 4), size] for t, size in self.events if 0 <= t - self.start_time < duration]


def client_stats(world):
    if not world:
        return None
    pid = lab.client_pid(world)
    stat = Path(f'/proc/{pid}/stat').read_text().split()
    return sum(map(int, stat[13:15])) / os.sysconf('SC_CLK_TCK')


def exercise(args, internet, peers):
    delays = []
    start = time.monotonic()

    def until(offset):
        time.sleep(max(0, start + offset - time.monotonic()))

    for index, offset in enumerate(range(args.period, args.duration, args.period)):
        if args.scenario == 'idle':
            break
        until(offset)
        sent = time.monotonic()
        message = struct.pack('!I', index)
        if args.scenario == 'browse':
            with lab.connect(7) as web:
                web.sendall(message)
                assert web.recv(4, socket.MSG_WAITALL) == message
        elif args.scenario == 'media':
            with lab.connect(19) as stream:
                stream.sendall(b'65536\n')
                assert len(lab.read_all(stream)) == 65536
        elif args.scenario == 'udp':
            with lab.client_socket(socket.SOCK_DGRAM) as udp:
                udp.sendto(message, (lab.INET, 7))
                assert udp.recv(4) == message
        else:
            sock, writer = peers[index % len(peers)]
            if args.scenario == 'chat':
                sock.sendall(message)
            else:
                internet.loop.loop.call_soon_threadsafe(writer.write, message)
            assert sock.recv(4, socket.MSG_WAITALL) == message
        delays.append(round((time.monotonic() - sent) * 1000, 2))
    until(args.duration)
    assert time.monotonic() - start < args.duration + 0.1, 'workload overran the sample'
    return delays


def workload(args, internet, world):
    with contextlib.ExitStack() as stack:
        peers = []
        for _ in range(args.connections):
            sock = stack.enter_context(lab.connect(5228))
            sock.sendall(b'a')
            assert sock.recv(1) == b'a'
            peers.append((sock, internet.peers.get(timeout=2)))
        time.sleep(0.5)  # exclude handshake, initial echo and delayed ACKs
        trace = Trace()
        with trace.record():
            cpu = client_stats(world)
            latencies = exercise(args, internet, peers)
            cpu_ms = round((client_stats(world) - cpu) * 1000) if world else None
        events = trace.frames(args.duration)
        # Verify liveness outside the measurement window, even on completely idle sockets.
        for sock, _ in peers:
            sock.sendall(b'z')
            assert sock.recv(1) == b'z'
        return dict(vars(args), cpu_ms=cpu_ms, latency_ms=latencies, frames=events)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('scenario', choices=['idle', 'push', 'chat', 'browse', 'media', 'udp'])
    parser.add_argument('--direct', action='store_true')
    parser.add_argument('--connections', type=int, default=1)
    parser.add_argument('--duration', type=int, default=39)
    parser.add_argument('--period', type=int, default=8)
    parser.add_argument('--ping', type=int, default=12)
    parser.add_argument('--rtt', type=int, default=40)
    parser.add_argument('--loss', type=float, default=0, help='independent loss percentage per direction')
    args = parser.parse_args(Path('/args').read_text().splitlines())
    if args.ping < 5 or min(args.connections, args.period, args.duration) < 1 or args.rtt < 0 or not 0 <= args.loss < 100:
        parser.error('invalid network or workload parameters')
    lab.PING, lab.IDLE_LIMIT = args.ping, args.ping + 8
    lab.setup_network()
    internet = Push()
    world = None
    if args.direct:
        for name in ('mbox', 'srv'):
            with lab.netns(name):
                Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
        for name, destination, gateway in [('cli', '8.8.0.0/24', '10.0.0.1'), ('mbox', '8.8.0.0/24', '10.0.1.2'),
                                           ('srv', '10.0.0.0/24', '10.0.1.1'), ('inet', '10.0.0.0/24', '8.8.0.1')]:
            lab.ip(name, 'route', 'add', destination, 'via', gateway)
    else:
        lab.Middlebox()
        world = lab.World(Path('/tmp'))
        world.tell('screen on' if args.scenario == 'browse' else 'screen off')
    for ns, dev in [('cli', 'tombox'), ('mbox', 'tocli')]:
        lab.sh('ip', 'netns', 'exec', ns, 'tc', 'qdisc', 'add', 'dev', dev, 'root', 'netem',
               'delay', f'{args.rtt / 2}ms', 'loss', f'{args.loss}%')
    result = workload(args, internet, world)
    print('POWER ' + json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    if os.getppid() != 1 or not Path('/args').exists():
        sys.exit('run through qemu.sh')
    main()
