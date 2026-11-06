"""Five-stage boot with embedded repository DTBs and complete UART capture.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import traceback
import uuid

from common import HERE, config_hash, read_json, run_logged, sha256, stop_group, write_json
from checks import FATAL, ProtocolError, clean, protocol_text, results, boot_handoff
from live_log import JobConsole, LogFollower


def nvme_buses(case):
    if "nvme_roots" in case and "nvme_buses" in case:
        raise ValueError("nvme_roots and nvme_buses are mutually exclusive")
    if "nvme_buses" in case:
        return case["nvme_buses"]
    if case.get("nvme_roots"):
        if case["machine"] == "bosc":
            return [f"pcie-d0-p{i}" for i in range(case["nvme_roots"])]
        return ["dw-pcie" + ("1" if i else "") for i in range(case["nvme_roots"])]
    return []


def workload(work, directory, case, rootfs, assets=None):
    if case.get('autotest'):
        from autotest import workload as autotest_workload
        return autotest_workload(work, directory, case, assets)
    nonce = uuid.uuid4().hex
    stage = directory / 'stage'
    shutil.copytree(HERE / 'guest', stage,
                    ignore=shutil.ignore_patterns('*.c', '*.pyc', '__pycache__'))
    shutil.copytree(work / 'bundle/tests', stage / 'tests')
    (stage / 'evidence').mkdir()
    shutil.copytree(work / 'bundle/modules/host', stage / 'modules/host')
    if case.get('inner'):
        shutil.copyfile(rootfs, stage / 'rootfs.ext4')
        (stage / 'rootfs.ext4').chmod(0o444)
        shutil.copytree(work / 'bundle/modules/guest', stage / 'modules/guest')
        for name in ['inner', 'guest', 'host', 'firmware']:
            shutil.copytree(work / 'bundle' / name, stage / name)
        inner_release = (work / 'bundle/guest/kernel.release').read_text().strip()
        host_release = (work / 'bundle/host/kernel.release').read_text().strip()
        (stage / 'inner-case.env').write_text(
            'INNER_KERNEL=' + shlex.quote(inner_release) + '\n'
            'HOST_KERNEL=' + shlex.quote(host_release) + '\n')
    release = (work / 'bundle/host/kernel.release').read_text().strip()
    env = {'CI_NONCE': nonce, 'CI_CASE': case['id'], 'CI_KERNEL': release,
           'CI_ONLINE': '0' if case['cpus'] == 1 else f'0-{case["cpus"]-1}',
           'CI_TIMEBASE': '00c65d40' if case['machine'] == 'bosc' else '000f4240',
           'CI_MEMORY_REG': case.get('memory_reg', '00000000800000000000000340000000'),
           'CI_MACHINE': case['machine'], 'CI_NVME_ROOTS': str(len(nvme_buses(case))),
           'CI_NUMA_NODES': str(case.get('numa_nodes', 0)),
           'CI_NUMA_CPU_LISTS': '|'.join(case.get('numa_cpu_lists', [])),
           'CI_PCIE_BUSES': ' '.join(case.get('nvme_buses', [])),
           'CI_PCIE_MSI': case.get('pcie_msi', ''),
           'CI_TESTS': ' '.join(case['tests']),
           'CI_SKIP_TESTS': ' '.join(case.get('allowed_skips', {})),
           'CI_CAPABILITY_SKIPS': ' '.join(case.get('capability_skips', {})),
           'CI_CHILD_TIMEOUT': str(case.get('child_timeout', 900 if case['tier'] == 'full' else 240))}
    if case['group'] == 'dmabuf':
        env.update(DMABUF_ROUNDS='1024', DMABUF_SEED='7', DMABUF_CPUS='0,1,2,3')
    (stage / 'case.env').write_text(''.join(f'{k}={shlex.quote(v)}\n' for k, v in env.items()))
    trigger = directory / 'trigger.info'
    trigger.write_text('[cmd]\nstart_addr: 0x90000000\n[cmd_end]\n[task]\n'
                       + 'exec bash /opt/suite.sh ' + nonce + '\n[task_end]\n')
    image = directory / 'workload.ext4'
    size = sum(p.stat().st_size for p in stage.rglob('*') if p.is_file())
    size_mb = max(32, (size * 2 + 1048575) // 1048576)
    if size_mb > 1900:
        raise ValueError('workload exceeds PMEM1 capacity')
    run_logged(['mke2fs', '-q', '-t', 'ext4', '-F', '-d', stage, image, f'{size_mb}M'], directory / 'workload-build.log')
    run_logged(['e2fsck', '-fn', image], directory / 'workload-e2fsck.log')
    write_json(directory / 'workload.json', {'nonce': nonce, 'files': {
        str(p.relative_to(stage)): sha256(p) for p in stage.rglob('*') if p.is_file()},
        'image_sha256': sha256(image), 'trigger_sha256': sha256(trigger)})
    return nonce


def command(work, directory, case, rootfs):
    bundle = work / 'bundle'
    bosc = case['machine'] == 'bosc'
    soc_mode = case.get('soc_mode', 'single')
    if bosc:
        core_mask = case.get('core_mask', '0x1' if case['cpus'] == 1 else '0xffff')
        machine = (f'kmh-bosc-soc,soc-mode={soc_mode},boot-source=ddr,'
                   f'core-mask={core_mask}')
        if soc_mode == 'multi':
            machine += ',die-mask=' + case['die_mask']
    else:
        machine = 'xiangshan-kunminghu'
    machine += ',generated-dtb=off,autotest-dtb=off'
    disks = []
    if case.get('devices'):
        machine += ',my-virtio-devices=' + case['devices'].replace(',', ',,')
        enabled = ['video'] if case.get('video_loopback') else case['devices'].split(',')
        for device in enabled:
            machine += ',my-virtio-' + device + '=on'
    if case.get('video_loopback'):
        machine += ',my-virtio-video-backend=linux-ci-video'
    if case.get('iommu_mode'):
        machine += ',my-virtio-iommu-mode=' + case['iommu_mode'] + ',my-virtio-iommu-devices=' + case.get('iommu_devices', 'blk')
    if case.get('disk'):
        disk = directory / 'blk.ext4'
        run_logged(['mke2fs', '-q', '-t', 'ext4', '-F', disk, '64M'], directory / 'blk-mkfs.log')
        machine += ',my-virtio-blk-image=' + str(disk)
    buses = nvme_buses(case)
    if buses:
        native_iommu = bool(case.get('nvme_roots'))
        iommu_sys = case.get('iommu_sys', native_iommu)
        if (bosc and soc_mode == 'multi' and not iommu_sys and
                int(case['die_mask'], 0).bit_count() > 1 and
                case.get('pcie_msi') != 'imsi-rx'):
            raise ValueError('multi-die PCIe bypass requires iMSI-RX: AXI strips IMSIC die-ID bits')
        machine += ',dw-pcie=on,iommu-sys=' + ('on' if iommu_sys else 'off')
        if bosc:
            bypass = case.get('iommu_bypass', not native_iommu)
            machine += ',iommu-bypass=' + ('on' if bypass else 'off')
        for i, bus in enumerate(buses):
            disk = directory / f'nvme{i}.raw'
            with disk.open('wb') as stream:
                stream.truncate(64 * 1024 * 1024)
            disks += ['-drive', f'file={disk},if=none,id=nvme{i},format=raw,cache=none',
                      '-device', f'nvme,drive=nvme{i},bus={bus},addr=0,serial=LINUXCI{i}']
    elif bosc:
        machine += ',dw-pcie=off,iommu-sys=off'
    if bosc and soc_mode == 'multi':
        memory = case.get('memory', '64G')
        qemu_smp = '64,maxcpus=68'
    else:
        memory = case.get('memory', '16G')
        qemu_smp = '16,maxcpus=17' if bosc else str(case['cpus'])
    accelerator = 'tcg' + (',thread=' + case['tcg_thread'] if case.get('tcg_thread') else '')
    args = [str(bundle / 'qemu-system-riscv64'), '-L', str(bundle / 'share/qemu'),
            '-M', machine, '-accel', accelerator, '-m', memory, '-smp',
            qemu_smp, '-no-reboot',
            '-bios', str(bundle / 'firmware' / case['dt'] / 'fw_jump.bin')]
    if case.get('video_loopback'):
        args += ['-object', 'bosc-video-loopback,id=linux-ci-video']
    if case.get('inner') == 'vfio-nvme-s2':
        events = directory / 'iommu-events'
        events.write_text('riscv_iommu_dma\nriscv_iommu_msi\nriscv_iommu_flt\nriscv_iommu_cmd\n')
        args += ['-trace', f'events={events},file={directory}/iommu.log']
    for path, addr in [(bundle / 'host/Image', 0x80400000), (rootfs, 0x3c0000000),
                       (directory / 'workload.ext4', 0x3e0000000), (directory / 'trigger.info', 0x90000000)]:
        args += ['-device', f'loader,file={path},addr={addr:#x},force-raw=on']
    return args + disks


def connect(path, process, deadline):
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.connect(str(path))
            sock.settimeout(0.2)
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            if process.poll() is not None:
                raise RuntimeError('QEMU exited before serial connected')
            time.sleep(0.05)
    raise TimeoutError('QEMU socket startup timeout')


def qmp_command(sock, stream, name, arguments=None):
    tag = uuid.uuid4().hex
    sock.sendall(json.dumps({'execute': name, 'arguments': arguments or {}, 'id': tag}).encode() + b'\n')
    while True:
        line = stream.readline()
        if not line:
            raise RuntimeError('QMP closed before command completed: ' + name)
        reply = json.loads(line)
        if reply.get('id') == tag:
            if 'error' in reply:
                raise RuntimeError(f'QMP {name}: {reply["error"]}')
            return reply['return']


def run_case(work, directory, case, rootfs, console, assets=None):
    nonce = workload(work, directory, case, rootfs, assets)
    args = command(work, directory, case, rootfs)
    replay = args + ['-display', 'none', '-monitor', 'none', '-serial', 'stdio']
    (directory / 'run.sh').write_text('#!/bin/sh\nexec ' + shlex.join(replay) + '\n')
    text = ''
    start = time.monotonic()
    probe = uuid.uuid4().hex
    save_evidence = (case.get('inner') or case.get('autotest') or
                     'virtio-iommu-s1' in case['tests'] or case['group'] in ('binder', 'dmabuf', 'video'))
    sent = False
    pending = ''
    with tempfile.TemporaryDirectory(prefix='linux-ci-qemu-') as temp:
        temp = Path(temp)
        args += ['-display', 'none', '-monitor', 'none', '-chardev',
                 f'socket,id=uart,path={temp}/uart,server=on,wait=on', '-serial', 'chardev:uart',
                 '-qmp', f'unix:{temp}/qmp,server=on,wait=off']
        with (directory / 'qemu.log').open('wb') as log:
            process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log,
                                       stderr=subprocess.STDOUT, start_new_session=True)
            write_json(directory / 'process.json', {'pid': process.pid, 'argv': args})
            follower = LogFollower(directory / 'uart0.log', case['id'], console)
            try:
                with connect(temp / 'uart', process, start + 30) as uart, (directory / 'uart0.log').open('wb') as raw:
                    while time.monotonic() - start < case['timeout']:
                        try:
                            data = uart.recv(65536)
                            if not data:
                                raise RuntimeError('QEMU serial closed before completion')
                            raw.write(data); raw.flush()
                            text += data.decode(errors='replace')
                            # Scan a boundary window for fatal output as UART arrives.
                            tail = clean(pending + data.decode(errors='replace'))
                            if FATAL.search(tail):
                                raise ValueError('fatal boot output: ' + FATAL.search(tail)[0])
                            pending = tail[-2048:]
                        except socket.timeout:
                            pass
                        follower.poll()
                        if process.poll() is not None:
                            raise RuntimeError(f'QEMU exited {process.returncode}')
                        tail = protocol_text(text[-8192:])
                        if (not sent and re.search(rf'(?m)^CI_END {nonce} {case["id"]} [0-9]+$', tail)
                                and re.search(r'\[root@.*\]#\s*$', tail)):
                            # The completed token is not in the input line; tty echo cannot pass.
                            line = "printf '\\nSHELL_%s_%s\\n' '" + probe[:16] + "' '" + probe[16:] + "'\n"
                            uart.sendall(line.encode())
                            sent = True
                        if sent and re.search(rf'(?m)^SHELL_{probe[:16]}_{probe[16:]}$', tail):
                            break
                    else:
                        raise TimeoutError('guest suite/shell deadline exceeded')
                # Ask QEMU to exit normally; retain a nonzero exit as failure.
                with connect(temp / 'qmp', process, time.monotonic() + 5) as qmp:
                    qmp.settimeout(120)
                    with qmp.makefile('rb') as stream:
                        if 'QMP' not in json.loads(stream.readline()):
                            raise ValueError('missing QMP greeting')
                        qmp_command(qmp, stream, 'qmp_capabilities')
                        if save_evidence:
                            # Loader-backed PMEM is RAM: guest writes do not update
                            # the input ext4 file. Save the synced RAM filesystem.
                            qmp_command(qmp, stream, 'stop')
                            dump = directory / 'workload-final.ext4'
                            qmp_command(qmp, stream, 'pmemsave', {
                                'val': 0x3e0000000,
                                'size': (directory / 'workload.ext4').stat().st_size,
                                'filename': str(dump)})
                        qmp_command(qmp, stream, 'quit')
                rc = process.wait(timeout=10)
                if rc != 0:
                    raise RuntimeError(f'QEMU shutdown exit {rc}')
                diagnostics = clean((directory / 'qemu.log').read_text(errors='replace'))
                if FATAL.search(diagnostics):
                    raise ValueError('fatal QEMU diagnostic: ' + FATAL.search(diagnostics)[0])
                if case.get('disk'):
                    run_logged(['e2fsck', '-fn', directory / 'blk.ext4'],
                               directory / 'blk-final-e2fsck.log', timeout=60)
                if save_evidence:
                    run_logged(['debugfs', '-R', f'rdump /evidence {directory}', directory / 'workload-final.ext4'],
                               directory / 'evidence-extract.log', timeout=60)
                    files = {str(p.relative_to(directory)): sha256(p)
                             for p in (directory / 'evidence').rglob('*') if p.is_file()}
                    if not files:
                        raise ValueError('missing guest evidence after PMEM extraction')
                    write_json(directory / 'guest-evidence.json', files)
                    if case['group'] == 'binder':
                        from checks import binder_tap
                        for name in ('binderfs', 'binder-ipc'):
                            binder_tap((directory / 'evidence' / (name + '.tap')).read_text(), name)
                    if case['group'] == 'dmabuf':
                        from guest.dmabuf_check import check
                        for suite in ('heaps', 'udmabuf', 'kernel', 'cpu'):
                            check(suite, (directory / 'evidence' / ('dmabuf-' + suite + '.log')).read_text())
                    if case['group'] == 'video':
                        from guest.video_check import check
                        video = {name: check(name, (directory / 'evidence' / (name + '.log')).read_text())
                                 for name in case['tests'] if name.startswith('video-')}
                        write_json(directory / 'video-check.json', video)
                boot_handoff(text)
                tests = results(text, nonce, case)
                if case.get('autotest'):
                    from autotest import check_evidence
                    write_json(directory / 'autotest-check.json',
                               check_evidence(directory, case, nonce))
                if case.get('inner') == 'vfio-nvme-s2':
                    from guest.native_iommu import check_run
                    write_json(directory / 'native-iommu-check.json',
                               check_run(directory, nonce, case['machine']))
                return {'status': 'PASS_WITH_SKIPS' if any(t['status'] != 'PASS' for t in tests) else 'PASS',
                        'tests': tests, 'nonce': nonce,
                        'seconds': round(time.monotonic() - start, 2)}
            finally:
                stop_group(process)
                follower.poll(final=True)
                write_json(directory / 'cleanup.json', {'exitcode': process.returncode,
                                                        'running': process.poll() is None})


def run(work, cases, rootfs, group=None, assets=None):
    console = JobConsole.from_environment()
    selection = read_json(work / 'selection.json')
    run_id = selection['run_id']
    for case in cases:
        if group and case['group'] != group:
            continue
        if config_hash() != selection['harness_sha256']:
            raise ValueError('CI harness changed during run; keep evidence and use a new run directory')
        directory = work / 'results' / case['id']
        directory.mkdir(parents=True)  # Never overwrite prior UART/result.
        console.line(case['id'], 'status', 'RUN', 'meta')
        result = {'case': case['id'], 'run_id': run_id}
        try:
            result.update(run_case(work, directory, case, rootfs, console, assets))
        except Exception as exc:
            result.update(status='FAIL', message=str(exc))
            if isinstance(exc, ProtocolError):
                result['tests'] = exc.tests
            (directory / 'exception.log').write_text(traceback.format_exc())
        finally:
            if 'status' not in result:
                result.update(status='FAIL', message='cancelled')
            write_json(directory / 'result.json', result)
        console.line(case['id'], 'status', result['status'] + ' ' + result.get('message', ''), 'meta')
