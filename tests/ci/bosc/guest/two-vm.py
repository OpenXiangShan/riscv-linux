#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Two independently booted KVM VMs sharing one physical CPU."""
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time


class QMP:
    def __init__(self, path, timeout=10):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self.stream = self.sock.makefile('rb')
        if 'QMP' not in json.loads(self.stream.readline()):
            raise ValueError('invalid QMP greeting')
        self.command('qmp_capabilities')

    def command(self, name):
        self.sock.sendall(json.dumps({'execute': name}).encode() + b'\n')
        while True:
            reply = json.loads(self.stream.readline())
            if 'error' in reply:
                raise ValueError(str(reply['error']))
            if 'return' in reply:
                return reply['return']

    def close(self):
        self.stream.close()
        self.sock.close()


def evidence(text, tids):
    pending = {}
    requests = {}
    for line in text.splitlines():
        context = re.search(r'-(\d+)\s+\[\d+\].*?\s(\d+\.\d+):', line)
        if not context:
            continue
        pid, stamp = int(context[1]), float(context[2])
        if 'queue notify:' in line and 'mode=deferred delay_ms=100 ' in line and pid in tids:
            pending[pid] = [stamp, line, None]
        switch = re.search(r'sched_switch:.*next_pid=(\d+)\b', line)
        if switch:
            for issuer, state in pending.items():
                if int(switch[1]) in tids and int(switch[1]) != issuer:
                    state[2] = line
        request = re.search(r'kvm-genirq: relay request: seq=(\d+)', line)
        if request:
            ready = [s for s in pending.values() if s[2] and stamp - s[0] >= 0.09]
            if ready:
                requests[(pid, request[1])] = [ready[0][1], ready[0][2], line]
        response = re.search(r'kvm-genirq: relay response: status=0 ret=0 seq=(\d+)', line)
        if response and (pid, response[1]) in requests:
            return requests[(pid, response[1])] + [line]
    raise ValueError('missing deferred queue -> competing vCPU -> relay request/response evidence')


def stop(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)


def main(nonce):
    directory = Path(tempfile.mkdtemp(prefix='linux-ci-2vm-', dir='/mnt'))
    saved = Path('/opt/evidence/two-vm')
    saved.mkdir(parents=True)
    trace = Path('/sys/kernel/tracing')
    subprocess.run(['mount', '-t', 'tracefs', 'tracefs', str(trace)], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    controls = ['sched/sched_switch', 'printk/console']
    for event in controls:
        if not (trace / 'events' / event / 'enable').exists():
            raise ValueError('required tracepoint unavailable: ' + event)
    processes, clients, streams = [], [], []
    deadline = time.monotonic() + 6200
    try:
        for index in range(2):
            qmp = directory / f'vm{index}.qmp'
            env = dict(os.environ, CI_INNER_QMP=str(qmp))
            stream = (saved / f'vm{index}.log').open('wb')
            streams.append(stream)
            proc = subprocess.Popen(['bash', '/opt/inner-run.sh', 'deferred', f'{nonce}-vm{index}'],
                                    env=env, stdout=stream, stderr=subprocess.STDOUT,
                                    start_new_session=True)
            processes.append(proc)
            while not qmp.exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('VM failed before QMP startup')
                time.sleep(.2)
            clients.append(QMP(qmp))
        tids = []
        for client in clients:
            cpus = client.command('query-cpus-fast')
            if len(cpus) != 1:
                raise ValueError('expected exactly one vCPU per VM')
            tid = cpus[0]['thread-id']
            os.sched_setaffinity(tid, {0})
            if os.sched_getaffinity(tid) != {0}:
                raise ValueError('vCPU affinity mismatch')
            tids.append(tid)
        if len(set(tids)) != 2:
            raise ValueError('duplicate vCPU thread IDs')
        (saved / 'qmp-vcpus.json').write_text(json.dumps({'tids': tids, 'cpu': 0}))
        print(f'TWO_VM_AFFINITY tids={tids} cpu=0', flush=True)
        (trace / 'tracing_on').write_text('0')
        (trace / 'buffer_size_kb').write_text('16384')
        (trace / 'trace').write_text('')
        (trace / 'events/sched/sched_switch/filter').write_text(' || '.join(
            f'{field} == {tid}' for field in ('prev_pid', 'next_pid') for tid in tids))
        for event in controls:
            (trace / 'events' / event / 'enable').write_text('1')
        (trace / 'tracing_on').write_text('1')
        for client in clients:
            client.command('cont')
        while any(p.poll() is None for p in processes):
            if time.monotonic() > deadline:
                raise TimeoutError('two-VM guest deadline')
            time.sleep(.5)
        if any(p.returncode != 0 for p in processes):
            raise ValueError('one or both VM tests failed')
        (trace / 'tracing_on').write_text('0')
        text = (trace / 'trace').read_text()
        (saved / 'sched-relay.trace').write_text(text)
        print('\n'.join(evidence(text, tids)), flush=True)
        print('TWO_VM_DEFERRED_SCHED_PASS', flush=True)
    finally:
        (trace / 'tracing_on').write_text('0')
        for event in controls:
            (trace / 'events' / event / 'enable').write_text('0')
        for client in clients:
            client.close()
        for proc in processes:
            stop(proc)
        for stream in streams:
            stream.close()
        for path in sorted(saved.glob('vm*.log')):
            print(path.read_text(errors='replace'), flush=True)
        (saved / 'sched-relay.trace').write_text((trace / 'trace').read_text())


if __name__ == '__main__':
    def cancelled(sig, frame):
        raise KeyboardInterrupt('cancelled')
    signal.signal(signal.SIGTERM, cancelled)
    main(sys.argv[1])
