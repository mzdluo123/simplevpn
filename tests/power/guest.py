"""Runs inside the VM only. Measure the phone-facing veth, not TUN or the server."""

import argparse
import contextlib
import json
import math
import os
import queue
import socket
import statistics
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
            try:
                yield
            finally:
                self.done.set()
            job.result()
            _, drops = struct.unpack('II', self.sock.getsockopt(263, 6, 8))  # SOL_PACKET / PACKET_STATISTICS
            assert not drops, f'capture lost {drops} frames'

    def window(self, start, duration):
        # A completed handshake still has a radio tail when measurement starts.
        prior = max((t for t, _ in self.events if t < start), default=None)
        frames = [[round(t - start, 4), size] for t, size in self.events if 0 <= t - start < duration]
        return round(prior - start, 4) if prior is not None else None, frames


def client_stats(world):
    if not world:
        return None
    pid = lab.client_pid(world)
    stat = Path(f'/proc/{pid}/stat').read_text().split()
    return sum(map(int, stat[13:15])) / os.sysconf('SC_CLK_TCK')


def probe_link():
    """Measure the cli–mbox veth pair before login, excluding VPN and application work."""
    with lab.netns('cli'):
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with lab.netns('mbox'):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with client, server:
        client.settimeout(1)
        server.settimeout(1)
        server.bind(('10.0.0.1', 0))
        client.connect(server.getsockname())
        samples = []
        for _ in range(101):
            start = time.monotonic_ns()
            client.send(b'x' * 64)
            data, addr = server.recvfrom(64)
            server.sendto(data, addr)
            client.recv(64)
            samples.append((time.monotonic_ns() - start) / 1e6)
    samples = samples[1:]  # skip ARP
    return dict(mean_ms=statistics.mean(samples), sd_ms=statistics.stdev(samples), median_ms=statistics.median(samples))


def configure_link(args):
    baseline = probe_link()
    jitter = 0
    if args.link == 'wifi' and args.rtt is None:
        # Huang §4.3: phone to remote server over Wi-Fi, not just the local AP.
        up = down = 30 - baseline['median_ms'] / 2
    elif args.link == 'lte-becker':
        # Measured one-way medians, not a symmetric split of a measured RTT.
        half = baseline['median_ms'] / 2
        up, down = 30 - half, 10 - half
    elif args.link == 'sa-edge':
        # Fit RTT mean and variance assuming independent, identically distributed legs.
        up = down = (12.8 - baseline['mean_ms']) / 2
        if baseline['sd_ms'] >= 2.5:
            raise ValueError(f'guest jitter exceeds SA target: {baseline}')
        jitter = math.sqrt((2.5**2 - baseline['sd_ms']**2) / 2)
    else:
        up = down = args.rtt / 2
    if min(up, down) < 0:
        raise ValueError(f'guest delay exceeds target: {baseline}')
    for ns, dev, delay in [('cli', 'tombox', up), ('mbox', 'tocli', down)]:
        options = ['delay', f'{round(delay * 1000)}us']
        if jitter:
            options.extend([f'{round(jitter * 1000)}us', 'distribution', 'normal'])
        lab.sh('ip', 'netns', 'exec', ns, 'tc', 'qdisc', 'add', 'dev', dev, 'root', 'netem',
               *options, 'loss', f'{args.loss}%')
    return dict(baseline=baseline, up_ms=up, down_ms=down, jitter_ms=jitter,
                observed=probe_link() if not args.loss else None)


def lookup(index, direct):
    name = f'host{index}.example.com'
    query = lab.dns_query(index % 65536, name)
    with lab.client_socket(socket.SOCK_DGRAM) as sock:
        sock.connect(('10.0.0.1' if direct else '198.18.0.2', 53))
        sock.sendall(query)
        answer = sock.recv(4096)
    assert answer[:2] == query[:2] and answer[2:8] == b'\x81\x80\x00\x01\x00\x01'
    assert lab.parse_question(answer)[:2] == (name, 1) and answer.endswith(socket.inet_aton(lab.INET))


def background(args, peers):
    # Independent apps issue staggered writes without waiting for one another's echoes.
    with ThreadPoolExecutor(len(peers)) as pool:
        start = time.monotonic()

        def app(number, sock):
            events = []
            phase = 0.6 * number / (len(peers) - 1)
            for offset in range(args.period, args.duration - 1, args.period):
                time.sleep(max(0, start + offset + phase - time.monotonic()))
                message = struct.pack('!II', number, offset)
                sent = time.monotonic()
                sock.sendall(message)
                assert sock.recv(len(message), socket.MSG_WAITALL) == message
                events.append((round(sent - start, 4), number, round((time.monotonic() - sent) * 1000, 2)))
            return events

        jobs = [pool.submit(app, number, sock) for number, (sock, _) in enumerate(peers)]
        events = sorted(event for job in jobs for event in job.result())
    time.sleep(max(0, start + args.duration - time.monotonic()))
    assert time.monotonic() - start < args.duration + 0.1, 'workload overran the sample'
    return dict(app_sends=[[t, app] for t, app, _ in events], latency_ms=[delay for _, _, delay in events])


def exercise(args, internet, peers):
    delays = []
    start = time.monotonic()

    def until(offset):
        time.sleep(max(0, start + offset - time.monotonic()))

    for index, offset in enumerate(range(args.period, args.duration, args.period)):
        if args.scenario in ('idle', 'standby'):
            break
        until(offset)
        sent = time.monotonic()
        message = struct.pack('!I', index)
        if args.scenario == 'gcm':
            message = message[-args.size:].ljust(args.size, b'\0')
        if args.scenario == 'dns':
            lookup(index, args.direct)
        elif args.scenario == 'browse':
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
            assert sock.recv(len(message), socket.MSG_WAITALL) == message
        delays.append(round((time.monotonic() - sent) * 1000, 2))
    until(args.duration)
    assert time.monotonic() - start < args.duration + 0.1, 'workload overran the sample'
    return dict(latency_ms=delays)


def workload(args, internet, world):
    with contextlib.ExitStack() as stack:
        peers = []
        trace = Trace()
        with trace.record():
            for _ in range(args.connections):
                sock = stack.enter_context(lab.connect(7 if args.scenario == 'background' else 5228))
                sock.sendall(b'a')
                assert sock.recv(1) == b'a'
                peers.append((sock, internet.peers.get(timeout=2)))
            time.sleep(0.5)  # exclude handshake, initial echo and delayed ACKs
            cpu = client_stats(world)
            start = time.time()
            sample = background(args, peers) if args.scenario == 'background' else exercise(args, internet, peers)
            cpu_ms = round((client_stats(world) - cpu) * 1000) if world else None
        prior, events = trace.window(start, args.duration)
        # Verify liveness outside the measurement window, even on completely idle sockets.
        for sock, _ in peers:
            sock.sendall(b'z')
            assert sock.recv(1) == b'z'
        if not peers and world:
            world.drain()
            world.tell('status')
            world.wait_for('"connected"')
            with lab.connect(7) as check:
                check.sendall(b'z')
                assert check.recv(1) == b'z'
        return dict(vars(args), cpu_ms=cpu_ms, prior_s=prior, frames=events, **sample)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('scenario', choices=['idle', 'standby', 'dns', 'background', 'push', 'gcm',
                                             'chat', 'browse', 'media', 'udp'])
    parser.add_argument('--size', type=int, choices=[1, 512, 1024], help='GCM application bytes')
    parser.add_argument('--direct', action='store_true')
    parser.add_argument('--connections', type=int)
    parser.add_argument('--duration', type=int)
    parser.add_argument('--period', type=int)
    parser.add_argument('--ping', type=int, default=40)
    parser.add_argument('--link', choices=['lte-becker', 'sa-edge', 'wifi'])
    parser.add_argument('--rtt', type=float, help='fixed symmetric netem delay, round trip in ms')
    parser.add_argument('--loss', type=float, default=0, help='independent loss percentage per direction')
    args = parser.parse_args(Path('/args').read_text().splitlines())
    if args.connections is None:
        args.connections = {'dns': 0, 'standby': 0, 'background': 3}.get(args.scenario, 1)
    if args.scenario == 'standby' and (args.connections or args.period is not None):
        parser.error('standby has no application connections or messages; use idle for push connections')
    if args.scenario == 'background' and not 2 <= args.connections <= 32:
        parser.error('background requires 2 to 32 independent TCP streams')
    if args.scenario == 'gcm':
        args.size = args.size or 512
        if args.period not in (None, 60, 480, 720) or args.connections != 1:
            parser.error('gcm requires one stream and a 60, 480 or 720 second period')
    elif args.size is not None:
        parser.error('--size is only valid for gcm')
    if args.period is None:
        args.period = {'gcm': 60, 'dns': 45}.get(args.scenario, 8)
    if args.duration is None:
        args.duration = {'gcm': 2 * args.period + 15, 'dns': 2 * args.period + 10,
                         'standby': 3600}.get(args.scenario, 39)
    if args.rtt is None:
        args.link = args.link or 'lte-becker'
    elif args.link not in (None, 'wifi'):
        parser.error('--rtt cannot override a calibrated cellular profile')
    elif not math.isfinite(args.rtt) or args.rtt < 0:
        parser.error('invalid round trip time')
    if args.scenario not in ('idle', 'standby') and args.period >= args.duration:
        parser.error('window must include at least one message')
    if args.scenario == 'background' and (args.period + 2 > args.duration or args.period + 2 > args.ping):
        parser.error('allow two seconds after a background round before the sample ends or TCP goes idle')
    minimum = 0 if args.scenario in ('dns', 'standby') else 1
    if (args.ping < 5 or args.connections < minimum or min(args.period, args.duration) < 1
            or not 0 <= args.loss < 100):
        parser.error('invalid network or workload parameters')
    lab.PING, lab.IDLE_LIMIT = args.ping, args.ping + 8
    lab.setup_network()
    network = configure_link(args)
    internet = Push()
    if args.scenario == 'dns':
        if args.direct:
            lab.PublicDns(lab.INET)
        else:
            lab.Resolver()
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
        world.tell('network wifi' if args.link == 'wifi' else 'network cellular')
        world.tell('screen on' if args.scenario == 'browse' else 'screen off')
        time.sleep(0.5)
    result = workload(args, internet, world)
    result['network'] = network
    print('POWER ' + json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    if os.getppid() != 1 or not Path('/args').exists():
        sys.exit('run through qemu.sh')
    main()
