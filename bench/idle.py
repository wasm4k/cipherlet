#!/usr/bin/env python3
"""Wait for low Linux host CPU activity, then run one pinned benchmark.

The JSONL log preserves every poll. This is a scheduling aid, not a substitute
for the benchmark's paired spread and confidence checks.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time


def snapshot():
    result = {}
    for line in Path('/proc/stat').read_text().splitlines():
        fields = line.split()
        if fields and fields[0].startswith('cpu'):
            values = list(map(int, fields[1:9]))
            result[fields[0]] = (sum(values), values[3] + values[4])
    return result


def activity(before, after):
    return {name: 1 - (idle - before[name][1]) / max(1, total - before[name][0])
            for name, (total, idle) in after.items() if name in before}


def siblings(cpu):
    path = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list')
    if not path.exists():
        return [cpu]
    result = []
    for part in path.read_text().strip().split(','):
        lo, _, hi = part.partition('-')
        result.extend(range(int(lo), int(hi or lo) + 1))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log', required=True)
    parser.add_argument('--window', type=float, default=2)
    parser.add_argument('--consecutive', type=int, default=3)
    parser.add_argument('--max-total', type=float, default=.25)
    parser.add_argument('--max-core', type=float, default=.20)
    parser.add_argument('--cpu', type=int)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command or args.window <= 0 or args.consecutive < 1:
        parser.error('Provide a command and positive polling settings')
    allowed = sorted(os.sched_getaffinity(0))
    if args.cpu is not None and args.cpu not in allowed:
        parser.error('CPU is outside the permitted affinity')
    candidates = [args.cpu] if args.cpu is not None else allowed
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    def record(event, **data):
        with log_path.open('a') as log:
            log.write(json.dumps({'time': time.time(), 'event': event, **data}) + '\n')
    record('policy', window=args.window, consecutive=args.consecutive,
           maxTotal=args.max_total, maxCore=args.max_core, command=command)
    quiet = {cpu: 0 for cpu in candidates}
    before = snapshot()
    while True:
        time.sleep(args.window)
        after = snapshot()
        busy = activity(before, after)
        before = after
        core_busy = {cpu: max(busy[f'cpu{s}'] for s in siblings(cpu)) for cpu in candidates}
        for cpu in candidates:
            quiet[cpu] = quiet[cpu] + 1 if busy['cpu'] <= args.max_total and core_busy[cpu] <= args.max_core else 0
        record('poll', busy=busy, quiet=quiet)
        ready = [cpu for cpu in candidates if quiet[cpu] >= args.consecutive]
        if ready:
            cpu = min(ready, key=lambda c: core_busy[c])
            break
        print(f"Waiting for idle host: total {busy['cpu']:.0%}, quietest core {min(core_busy.values()):.0%}", flush=True)
    print(f'Idle gate passed; running on CPU {cpu}', flush=True)
    record('start', cpu=cpu)
    child = subprocess.Popen(command, preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
    while child.poll() is None:
        time.sleep(args.window)
        after = snapshot()
        record('running', busy=activity(before, after), cpu=cpu)
        before = after
    record('exit', code=child.returncode)
    raise SystemExit(child.returncode)


if __name__ == '__main__':
    main()
