#!/usr/bin/env python3
"""Replay guest packet times. Estimates tail and promotion only, above camped idle."""

import argparse
import json
import math
from pathlib import Path


# Huang et al., MobiSys 2012, Tables 2–3: idle paging averaged over a full DRX cycle.
LTE_IDLE_MW = 11.4 + (594.3 - 11.4) * 43.2 / 1280.2
LTE_TAIL = 11.576

# Same handset, associated with an AP. Average the periodic beacon listens over idle time.
WIFI_IDLE_MW = 11.4 + (77.2 - 11.4) * 7.6 / 308.2
LINK_RADIO = {'lte-becker': 'lte-huang', 'sa-edge': 'nr-ding', 'wifi': 'wifi-huang'}


def lte_tail_mj(seconds):
    """Integral since the last frame. DRX On replaces, not adds to, the tail base."""
    short_on = min(max(seconds - 0.100, 0), 0.001)
    cycles, remainder = divmod(max(seconds - 0.120, 0), 0.0401)
    long_on = cycles * 0.001 + min(remainder, 0.001)
    return ((1060 - LTE_IDLE_MW) * seconds + (1680.2 - 1060) * short_on
            + (1680.1 - 1060) * long_on)


def replay(frames, duration, tail, tail_mj, promotion_mj, prior=None):
    """Integrate each gap until the next frame or expiry. A prior frame only carries its tail."""
    busy = energy = 0.0
    bursts = 0
    last = prior
    if last is not None and last > 0:
        raise ValueError('prior frame must precede the window')
    for t, _ in frames:
        if not 0 <= t <= duration or (last is not None and t < last):
            raise ValueError('unsorted or out-of-window packet')
        if last is None or t >= last + tail:
            bursts += 1
        if last is not None:
            elapsed = min(t - last, tail)
            busy += elapsed
            energy += tail_mj(elapsed)
        last = t
    if last is not None:
        elapsed = min(duration - last, tail)
        busy += elapsed
        energy += tail_mj(elapsed)
    if prior is not None:
        # Don't charge any time before the start of the window.
        elapsed = min(-prior, tail)
        busy -= elapsed
        energy -= tail_mj(elapsed)
    return bursts, busy, (energy + bursts * promotion_mj) / 3600


def estimate(row, radio, tail, mw, mj):
    if radio == 'lte-huang':
        tail = LTE_TAIL
        tail_mj = lte_tail_mj
        mj = (1210.7 - LTE_IDLE_MW) * 0.2601
    else:
        if radio == 'nr-ding':
            # Ding et al., TMC 2024, Table 1: default release to IDLE, not INACTIVE.
            tail, mw, mj = 16, 292.5 - 112.5, (400.5 - 112.5) * 1.2
        elif radio == 'wifi-huang':
            tail, mw, mj = 0.2381, 119.3 - WIFI_IDLE_MW, (124.4 - WIFI_IDLE_MW) * 0.0791
        elif radio == 'wifi-ac-rog':
            # Aggarwal et al., INFOCOM 2021, Table II. No measured activation cost:
            # integrate only IDLE above ON [Associated], never borrow another phone's promotion.
            tail, mw, mj = 0.200, 588 - 108, 0

        def tail_mj(seconds):
            return seconds * mw

    return replay(sorted(row['frames']), row['duration'], tail, tail_mj, mj, row.get('prior_s'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('traces', nargs='+', type=Path)
    parser.add_argument('--radio', choices=[*LINK_RADIO.values(), 'wifi-ac-rog', 'synthetic'],
                        help='wifi-ac-rog reports tail only; other models include activation')
    parser.add_argument('--tail', type=float, help='synthetic tail seconds (default 2)')
    parser.add_argument('--mw', type=float, help='synthetic tail power above idle (default 400)')
    parser.add_argument('--mj', type=float, help='synthetic energy per activation (default 100)')
    args = parser.parse_args()
    custom = any(value is not None for value in (args.tail, args.mw, args.mj))
    if custom and args.radio not in (None, 'synthetic'):
        parser.error('custom costs require --radio synthetic')
    tail = 2 if args.tail is None else args.tail
    mw = 400 if args.mw is None else args.mw
    mj = 100 if args.mj is None else args.mj
    if tail <= 0 or not all(math.isfinite(x) and x >= 0 for x in (tail, mw, mj)):
        parser.error('expected positive tail and nonnegative finite costs')

    energy_column = 'tail_only_mWh' if args.radio == 'wifi-ac-rog' else 'model_mWh'
    print(f'trace\tradio\tseconds\tframes\tbytes\tbursts\ttail_s\t{energy_column}\tclient_cpu_ms\tmessages\tp95_ms')
    for path in args.traces:
        row = json.loads(path.read_text())
        frames = row['frames']
        default = LINK_RADIO.get(row.get('link'), 'synthetic')
        radio = args.radio or ('synthetic' if custom else default)
        bursts, busy, cost = estimate(row, radio, tail, mw, mj)
        delays = sorted(row['latency_ms'])
        p95 = delays[math.ceil(len(delays) * 0.95) - 1] if delays else '-'
        print(path.stem, radio, row['duration'], len(frames), sum(abs(n) for _, n in frames), bursts,
              f'{busy:.3f}', f'{cost:.4f}', row['cpu_ms'], len(delays), p95, sep='\t')


if __name__ == '__main__':
    main()
