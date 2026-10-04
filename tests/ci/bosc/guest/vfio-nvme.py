#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Native RISC-V IOMMU PCI assignment, direct DMA, VS-file migration, release."""
import ctypes
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time

from native_iommu import atomic_json, check_host, check_lifecycle, require, snapshot

SIZE = 1048576
BDF = '0000:01:00.0'
DEVICE = Path('/sys/bus/pci/devices') / BDF


def nvme():
    matches = [p for p in Path('/sys/class/nvme').glob('nvme*')
               if (p / 'serial').read_text().strip() == 'LINUXCI0']
    require(len(matches) == 1, 'expected exactly one LINUXCI0 controller')
    ctrl = matches[0]
    require((ctrl / 'state').read_text().strip() == 'live', 'NVMe is not live')
    require((ctrl / 'device/driver').resolve().name == 'nvme', 'NVMe driver missing')
    require(list((ctrl / 'device/msi_irqs').glob('*')), 'NVMe MSI-X unavailable')
    return ctrl, Path('/dev') / (ctrl.name + 'n1')


def irqs(ctrl):
    total = 0
    for line in Path('/proc/interrupts').read_text().splitlines():
        parts = line.split()
        if parts and parts[-1].startswith(ctrl.name + 'q') and parts[-1] != ctrl.name + 'q0':
            for count in parts[1:]:
                if not count.isdigit():
                    break
                total += int(count)
    return total


def pages(buf):
    addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    require(addr % 4096 == 0, 'unaligned O_DIRECT buffer')
    with open('/proc/self/pagemap', 'rb', buffering=0) as stream:
        stream.seek(addr // 4096 * 8)
        entries = struct.unpack('<256Q', stream.read(256 * 8))
    require(all(pte >> 63 and pte & ((1 << 55) - 1) for pte in entries), 'DMA pages not resident')
    return [(pte & ((1 << 55) - 1)) << 12 for pte in entries]


def io_phase(ctrl, disk, offset, buf):
    before = irqs(ctrl)
    digest = hashlib.sha256(buf).hexdigest()
    fd = os.open(disk, os.O_RDWR | os.O_DIRECT)
    try:
        require(os.pwrite(fd, buf, offset) == SIZE, 'short direct NVMe write')
        os.fsync(fd)
        buf[:] = b'\x00' * SIZE
        require(os.preadv(fd, [buf], offset) == SIZE, 'short direct NVMe read')
    finally:
        os.close(fd)
    read_digest = hashlib.sha256(buf).hexdigest()
    after = irqs(ctrl)
    require(digest == read_digest and after > before, 'direct DMA data or IRQ mismatch')
    return {'bytes': SIZE, 'offset': offset, 'sha256': digest, 'read_sha256': read_digest,
            'irq_before': before, 'irq_after': after}


def wait_file(path, deadline, process=None):
    while not path.exists():
        if process is not None and process.poll() is not None:
            raise RuntimeError(f'inner launcher exited early: {process.returncode}; waiting for {path}')
        if time.monotonic() > deadline:
            raise TimeoutError('waiting for ' + str(path))
        time.sleep(.2)


def guest(nonce):
    saved = Path('/opt/evidence') / ('vfio-nvme-' + nonce)
    require(saved.is_dir(), 'host synchronization directory absent')
    ctrl, disk = nvme()
    deadline = time.monotonic() + 2100
    buffers = []
    try:
        for phase in range(2):
            wait_file(saved / f'go-{phase}', deadline)
            buf = mmap.mmap(-1, SIZE)
            buf[:] = os.urandom(SIZE)
            buffers.append(buf)  # Keep the sampled physical pages alive through both phases.
            virtual = ctypes.addressof(ctypes.c_char.from_buffer(buf))
            libc = ctypes.CDLL(None, use_errno=True)
            require(libc.mlock(ctypes.c_void_p(virtual), ctypes.c_size_t(SIZE)) == 0,
                    'cannot pin DMA buffer')
            gpas = pages(buf)
            outcome = io_phase(ctrl, disk, (4 + phase * 2) * SIZE, buf)
            require(pages(buf) == gpas, 'DMA buffer moved during I/O')
            outcome.update(nonce=nonce, phase=phase, serial='LINUXCI0', gpas=gpas)
            (saved / f'guest-interrupts-{phase}.txt').write_text(Path('/proc/interrupts').read_text())
            atomic_json(saved / f'guest-{phase}.json', outcome)
            print(f'VFIO_NVME_GUEST phase={phase} sha256={outcome["sha256"]} '
                  f'irq_before={outcome["irq_before"]} irq_after={outcome["irq_after"]}', flush=True)
        wait_file(saved / 'release', deadline)
    finally:
        for buf in buffers:
            buf.close()


def write(path, text):
    path.write_text(text + '\n')


def restore():
    if (DEVICE / 'driver').is_symlink():
        write(DEVICE / 'driver/unbind', BDF)
    write(DEVICE / 'driver_override', '')
    write(Path('/sys/bus/pci/drivers/nvme/bind'), BDF)
    require((DEVICE / 'driver').resolve().name == 'nvme', 'NVMe restore failed')


def host(nonce, machine):
    # QMP and bounded launcher cleanup are shared with the two-VM test.
    spec = importlib.util.spec_from_file_location('two_vm', '/opt/two-vm.py')
    two_vm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(two_vm)
    saved = Path('/opt/evidence') / ('vfio-nvme-' + nonce)
    saved.mkdir()
    ctrl, disk = nvme()
    require((ctrl / 'device').resolve() == DEVICE.resolve(), 'unexpected test PCI endpoint')
    iommu = (DEVICE / 'iommu').resolve().name
    expected = '4f80200000' if machine == 'bosc' else '311f0000'
    require(expected in iommu, 'wrong native IOMMU')
    unsafe = Path('/sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts').read_text().strip()
    require(unsafe == 'N', 'native MSI test requires interrupt remapping without unsafe override')
    require((DEVICE / 'iommu_group/type').read_text().strip() in ('DMA', 'DMA-FQ'), 'host domain mismatch')
    members = sorted(p.name for p in (DEVICE / 'iommu_group/devices').iterdir())
    require(set(members) <= {BDF, '0000:00:00.0'}, 'unexpected group peer; refuse assignment')
    data = {'nonce': nonce, 'machine': machine, 'bdf': BDF, 'serial': 'LINUXCI0',
            'unsafe_interrupts': unsafe, 'iommu': iommu, 'group_members': members,
            'pre': snapshot(machine), 'phases': [], 'restored': False}
    atomic_json(saved / 'lifecycle.json', data)
    check_host(data['pre'], machine)
    runtime = Path(tempfile.mkdtemp(prefix='linux-ci-vfio-', dir='/mnt'))
    process = client = None
    bound = False
    deadline = time.monotonic() + 2600
    try:
        # Set cleanup ownership before the first driver mutation.
        bound = True
        write(DEVICE / 'driver/unbind', BDF)
        write(DEVICE / 'driver_override', 'vfio-pci')
        write(Path('/sys/bus/pci/drivers/vfio-pci/bind'), BDF)
        require((DEVICE / 'driver').resolve().name == 'vfio-pci', 'vfio-pci bind failed')
        data['bound'] = snapshot(machine)
        atomic_json(saved / 'lifecycle.json', data)
        qmp = runtime / 'qmp'
        env = dict(os.environ, CI_INNER_QMP=str(qmp), CI_VFIO_PCI=BDF)
        # Inherit UART so failures remain visible before evidence extraction.
        process = subprocess.Popen(['bash', '/opt/inner-run.sh', 'vfio-nvme-s2', nonce],
                                   env=env, start_new_session=True)
        wait_file(qmp, deadline, process)
        # VFIO pins 2 GiB and installs S2 mappings before the main loop can
        # answer QMP. Under outer TCG that startup exceeds the 10s default.
        client = two_vm.QMP(qmp, timeout=300)
        cpus = client.command('query-cpus-fast')
        require(len(cpus) == 1, 'expected one guest vCPU')
        tid = cpus[0]['thread-id']
        data['vcpu_tid'] = tid
        for cpu in range(2):
            os.sched_setaffinity(tid, {cpu})
            affinity = sorted(os.sched_getaffinity(tid))
            require(affinity == [cpu], 'vCPU pinning failed')
            atomic_json(saved / f'go-{cpu}', {'cpu': cpu})
            if cpu == 0:
                client.command('cont')
            wait_file(saved / f'guest-{cpu}.json', deadline, process)
            outcome = json.loads((saved / f'guest-{cpu}.json').read_text())
            snap = snapshot(machine, outcome['gpas'])
            data['phases'].append({'cpu': cpu, 'affinity': affinity, 'guest': outcome, 'snapshot': snap})
            atomic_json(saved / 'lifecycle.json', data)
            print(f'VFIO_NVME_S2 cpu={cpu} iohgatp={snap["dc"]["iohgatp"]:#x} '
                  f'msi={snap["msi"]}', flush=True)
        atomic_json(saved / 'release', {'nonce': nonce})
        client.close()
        client = None
        require(process.wait(timeout=max(1, deadline - time.monotonic())) == 0, 'guest failed')
        data['released'] = snapshot(machine)
        restore()
        bound = False
        data['restored'] = True
        ctrl, disk = nvme()
        require((DEVICE / 'iommu_group/type').read_text().strip() in ('DMA', 'DMA-FQ'), 'host domain not restored')
        data['host_readback'] = []
        with mmap.mmap(-1, SIZE) as buf:
            fd = os.open(disk, os.O_RDONLY | os.O_DIRECT)
            try:
                for phase in data['phases']:
                    require(os.preadv(fd, [buf], phase['guest']['offset']) == SIZE, 'short host readback')
                    data['host_readback'].append(hashlib.sha256(buf).hexdigest())
            finally:
                os.close(fd)
            buf[:] = os.urandom(SIZE)
            data['post_io'] = io_phase(ctrl, disk, 8 * SIZE, buf)
        data['post'] = snapshot(machine)
        atomic_json(saved / 'lifecycle.json', data)
        check_lifecycle(data, machine, nonce)
        print('VFIO_NVME_S2_LIFECYCLE_PASS', flush=True)
    finally:
        if client is not None:
            client.close()
        if process is not None and process.poll() is None:
            two_vm.stop(process)
        if bound:
            restore()
            data['cleanup_restored'] = True
        atomic_json(saved / 'lifecycle.json', data)
        (saved / 'host-dmesg.txt').write_bytes(subprocess.check_output(['dmesg']))
        (saved / 'host-interrupts.txt').write_text(Path('/proc/interrupts').read_text())


if __name__ == '__main__':
    def cancelled(sig, frame):
        raise KeyboardInterrupt('cancelled')
    signal.signal(signal.SIGTERM, cancelled)
    if sys.argv[1] == 'host':
        host(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == 'guest':
        guest(sys.argv[2])
    else:
        raise ValueError('unknown role')
