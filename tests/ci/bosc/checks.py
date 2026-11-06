"""Fail-closed serial protocol checks. SPDX-License-Identifier: GPL-2.0-or-later"""
import re

ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
FATAL = re.compile(r'Kernel panic|Oops:|BUG:|Unable to handle kernel|general protection fault|'
                   r'sbi_trap_error:.*mcause=|'
                   r'init_coldboot:.*failed|'
                   r'KVM AIA: failed to set KVM AIA mode|'
                   r'KVM cannot disable extension|'
                   r'virtio_iommu.*page fault from EP|'
                   r'\[\s*[0-9.]+\]\s+WARNING:|watchdog:.*lockup|'
                   r'FATAL: No root device found|I/O error, dev|Buffer I/O error|EXT4-fs error|'
                   r'qemu-system-riscv64:.*(?:fatal|error)')
NATIVE_IOMMU_FATAL = re.compile(r'riscv,iommu [^\n]*: Fault [0-9]+|'
                                r'nvme nvme[0-9]+:[^\n]*(?:timeout|timed out|failed|resetting)')


def clean(text):
    return ANSI.sub('', text.replace('\r', ''))


def protocol_text(text):
    # printk can interrupt a tty write in the middle of a nonce. Keep raw
    # UART for diagnostics and fatal checks, then remove complete timestamped
    # kernel records when reconstructing the userspace protocol stream.
    return re.sub(r'\[\s*\d+\.\d+\] [^\n]*\n', '', clean(text))


class ProtocolError(ValueError):
    def __init__(self, message, tests):
        super().__init__(message)
        self.tests = tests


BINDER_TESTS = {
    'binderfs': ['global.binderfs_stress', 'global.binderfs_test_privileged',
                 'global.binderfs_test_unprivileged'],
    'binder-ipc': ['binder_ipc.concurrent_clients',
                   'binder_ipc.malformed_transactions_and_recovery',
                   'binder_ipc.object_handle_and_death_notification',
                   'binder_ipc.file_descriptor_transfer',
                   'binder_ipc.oneway_ordering',
                   'binder_ipc.synchronous_payload_boundaries',
                   'binder_ipc.context_manager_isolation',
                   'binder_ipc.version_and_invalid_ioctl'],
}


def binder_tap(output, name):
    """Require all named Binder tests; exit zero and partial TAP are insufficient."""
    expected = BINDER_TESTS[name]
    lines = output.splitlines()
    plans = [line for line in lines if re.match(r'^1\.\.', line)]
    passes = re.findall(r'^ok (\d+) (\S+)$', output, re.M)
    totals = (f'# Totals: pass:{len(expected)} fail:0 xfail:0 xpass:0 '
              'skip:0 error:0')
    marker = f'BINDER_CI_PASS {name} tests={len(expected)}'
    if (plans != [f'1..{len(expected)}'] or
            [number for number, _ in passes] != [str(i + 1) for i in range(len(expected))] or
            sorted(test for _, test in passes) != sorted(expected) or
            lines.count(totals) != 1 or lines.count(marker) != 1 or
            re.search(r'^\s*(?:not ok\b|Bail out!)|#\s*(?:SKIP|XFAIL|XPASS)\b',
                      output, re.M | re.I)):
        raise ValueError('incomplete or failing Binder TAP: ' + name)
    return [test for _, test in passes]


def results(text, nonce, case):
    text = clean(text)
    if FATAL.search(text):
        raise ValueError('fatal kernel/QEMU output: ' + FATAL.search(text)[0])
    if (case.get('nvme_roots') or case.get('nvme_buses')) and NATIVE_IOMMU_FATAL.search(text):
        raise ValueError('native IOMMU/NVMe error: ' + NATIVE_IOMMU_FATAL.search(text)[0])
    text = protocol_text(text)
    begin = f'CI_BEGIN {nonce} {case["id"]}'
    ends = re.findall(rf'(?m)^CI_END {nonce} {case["id"]} ([0-9]+)$', text)
    end = f'CI_END {nonce} {case["id"]} {ends[0]}' if len(ends) == 1 else ''
    lines = text.splitlines()
    if lines.count(begin) != 1 or not end or lines.count(end) != 1:
        raise ValueError('missing/duplicate suite completion')
    body = text[text.index('\n' + begin) + 1:text.index('\n' + end)]
    matches = re.findall(rf'(?m)^CI_RESULT {nonce} ([a-z0-9_-]+) ([0-9]+)$', body)
    if [m[0] for m in matches] != case['tests']:
        raise ValueError('missing, duplicate or out-of-order test results')
    rows = []
    cursor = 0
    for name, rc in matches:
        marker = f'CI_RESULT {nonce} {name} {rc}'
        finish = body.index(marker, cursor)
        output = body[cursor:finish]
        cursor = finish + len(marker)
        row = {'id': name, 'status': 'PASS' if rc == '0' else 'FAIL', 'rc': int(rc)}
        skips = re.findall(r'(?m)^.*TCONF:\s*(.*)$', output)
        allowed = case.get('allowed_skips', {}).get(name, [])
        if rc == '32' and skips and all(any(re.fullmatch(p, s) for p in allowed) for s in skips):
            row.update(status='SKIP', message='; '.join(skips))
        elif rc == '4' and name in case.get('capability_skips', {}):
            reason = case['capability_skips'][name]
            markers = re.findall(r'(?m)^CI_SKIP .+$', output)
            if markers == [f'CI_SKIP {nonce} {name} {reason}']:
                row.update(status='SKIP', message=reason)
            else:
                row['message'] = f'{name} missing/mismatched capability skip evidence'
        elif rc != '0':
            row['message'] = f'{name} returned {rc}'
        if rc == '0' and skips:
            row.update(status='PASS_WITH_SKIPS', message='; '.join(skips))
        tap_skips = [l for l in output.splitlines() if re.match(r'\s*(?:not )?ok\b', l) and '# SKIP' in l.upper()]
        tap_skips += re.findall(r'(?mi)^\s*1\.\.0\s+#\s*SKIP\b.*$', output)
        plain_skips = re.findall(r'(?m)^.*skipped \[reason:.*$', output)
        if (tap_skips or plain_skips) and rc == '0':
            row.update(status='PASS_WITH_SKIPS', skips=tap_skips + plain_skips)
        failures = [l for l in output.splitlines() if re.match(r'\s*not ok\b', l) and '# SKIP' not in l.upper()]
        if failures or re.search(r'\b(?:TFAIL|TBROK|TWARN):', output):
            row.update(status='FAIL', message=failures[0] if failures else 'LTP failure/broken/warning')
        if name.startswith('ltp-'):
            summary = re.search(r'Summary:\s+passed\s+(\d+)\s+failed\s+(\d+)\s+'
                                r'broken\s+(\d+)\s+skipped\s+(\d+)\s+warnings\s+(\d+)', output)
            if not summary or any(int(summary[i]) for i in (2, 3, 5)):
                row.update(status='FAIL', message='missing or failing LTP summary')
            elif rc == '0' and not int(summary[1]):
                row.update(status='FAIL', message='LTP reported zero executed passes')
            else:
                row['ltp_counts'] = dict(zip(('passed', 'failed', 'broken', 'skipped', 'warnings'),
                                            map(int, summary.groups())))
        if name.startswith('dmabuf-') and rc == '0':
            try:
                from guest.dmabuf_check import check
                row['subtests'] = check(name[len('dmabuf-'):], output)
                marker = f'DMABUF_CI_PASS {name[len("dmabuf-"):]} tests={len(row["subtests"])}'
                if output.splitlines().count(marker) != 1:
                    raise ValueError('missing/duplicate dma-buf suite marker')
            except ValueError as error:
                row.update(status='FAIL', message=str(error))
        if name in BINDER_TESTS and rc == '0':
            try:
                row['tap_tests'] = binder_tap(output, name)
            except ValueError as error:
                row.update(status='FAIL', message=str(error))
        if name.startswith('video-') and rc == '0':
            try:
                from guest.video_check import check
                row['video'] = check(name, output)
            except ValueError as error:
                row.update(status='FAIL', message=str(error))
        rows.append(row)
    if any(r['status'] == 'FAIL' for r in rows):
        raise ProtocolError('; '.join(r['message'] for r in rows if r['status'] == 'FAIL'), rows)
    if ends[0] != '0':
        raise ProtocolError('nonzero suite completion', rows)
    if 'virtio-iommu-s1' in case['tests']:
        pairs = re.findall(r'\bmap:.*?iova=(?:0x)?([0-9a-f]+).*?paddr=(?:0x)?([0-9a-f]+)', body)
        if not any(int(a, 16) != int(b, 16) for a, b in pairs):
            raise ValueError('missing nonidentity IOMMU MAP evidence')
        if not re.search(r'\bunmap:.*unmapped_size=[1-9][0-9]*', body):
            raise ValueError('missing IOMMU UNMAP evidence')
    if 'numa-topology' in case['tests']:
        nodes = case['numa_nodes']
        online = '0' if nodes == 1 else f'0-{nodes-1}'
        marker = f'NUMA_ONLINE={online} CPUs={"|".join(case["numa_cpu_lists"])}'
        if body.splitlines().count(marker) != 1:
            raise ValueError('missing NUMA topology evidence')
    if 'single-die-topology' in case['tests']:
        online = '0' if case['cpus'] == 1 else f'0-{case["cpus"]-1}'
        marker = f'SINGLE_DIE_DT numa=absent distance_map=absent CPUs={online}'
        if body.splitlines().count(marker) != 1:
            raise ValueError('missing single-die DT topology evidence')
    if 'pcie-nvme' in case['tests']:
        buses = case.get('nvme_buses', [])
        proofs = re.findall(
            r'^PCIE_NVME LINUXCI(\d+) bus=(pcie-d([0-3])-p([0-2])) '
            r'bdf=([0-9a-f]{4}:01:00\.0) numa=(-1|[0-3]) '
            r'route=(imsic|imsi-rx) bytes=(\d+) sha256=([0-9a-f]{64}) '
            r'read_sha256=([0-9a-f]{64}) irq_before=(\d+) irq_after=(\d+)$', body, re.M)
        if len(proofs) != len(buses):
            raise ValueError('missing PCIe NVMe evidence')
        seen = set()
        for serial, bus, die, port, bdf, node, route, size, digest, read_digest, before, after in proofs:
            index = int(serial)
            if (index >= len(buses) or index in seen or buses[index] != bus or
                    bdf != f'{int(die)*3+int(port):04x}:01:00.0' or
                    route != case['pcie_msi'] or size != '1048576' or
                    digest != read_digest or int(after) <= int(before)):
                raise ValueError('invalid PCIe NVMe DMA/MSI evidence')
            if case.get('numa_nodes', 0):
                if int(node) != int(die):
                    raise ValueError('wrong PCIe NUMA node')
            elif node not in ('-1', '0'):
                raise ValueError('unexpected single-die PCIe NUMA node')
            seen.add(index)
    return rows


def boot_handoff(text):
    text = clean(text)
    for pattern in [r'Domain0 Next Address\s*:\s*0x0*80400000',
                    r'Domain0 Next Arg1\s*:\s*0x0*80200000',
                    r'Switching root to overlay\(root=/dev/pmem0\)',
                    r'Successfully mounted /dev/pmem1 to /new_root/opt']:
        if not re.search(pattern, text):
            raise ValueError('missing boot handoff: ' + pattern)
