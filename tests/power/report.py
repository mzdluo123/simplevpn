#!/usr/bin/env python3
"""Replay guest traces under different tail assumptions. No wall-clock waiting."""

import argparse
import json
import math
from pathlib import Path


def replay(frames, duration, tail):
    # Count the union of [packet, packet + tail) clipped to the sample window.
    end = busy = 0.0
    bursts = 0
    for t, _ in frames:
        if not 0 <= t <= duration:
            raise ValueError('packet outside sample window')
        if not bursts or t >= end:
            bursts += 1
        next_end = min(t + tail, duration)
        busy += next_end - max(t, end)
        end = next_end
    return bursts, busy


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('traces', nargs='+', type=Path)
    parser.add_argument('--tail', type=float, default=2, help='seconds after each packet')
    parser.add_argument('--mw', type=float, default=400, help='tail power above idle')
    parser.add_argument('--mj', type=float, default=100, help='energy per activation')
    args = parser.parse_args()
    if args.tail <= 0 or min(args.mw, args.mj) < 0:
        parser.error('expected positive tail and nonnegative costs')
    print('trace\tseconds\tframes\tbytes\tbursts\ttail_s\tmodel_mWh\tclient_cpu_ms\tmessages\tp95_ms')
    for path in args.traces:
        row = json.loads(path.read_text())
        frames = sorted(row['frames'])
        bursts, busy = replay(frames, row['duration'], args.tail)
        cost = (busy * args.mw + bursts * args.mj) / 3600
        delays = sorted(row['latency_ms'])
        p95 = delays[math.ceil(len(delays) * 0.95) - 1] if delays else '-'
        print(path.stem, row['duration'], len(frames), sum(abs(n) for _, n in frames), bursts,
              f'{busy:.3f}', f'{cost:.4f}', row['cpu_ms'], len(delays), p95, sep='\t')


if __name__ == '__main__':
    main()
