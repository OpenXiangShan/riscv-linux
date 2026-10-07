"""Locked release autotests; original triggers, current Linux/QEMU.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import re
import shlex
import shutil
import uuid
from pathlib import Path

from checks import FATAL, protocol_text
from common import HERE, read_json, run_logged, sha256, write_json


def workload(work, directory, case, assets):
    nonce = uuid.uuid4().hex
    package = case['autotest']['package']
    base = Path(assets[case['autotest']['workload']])
    trigger = Path(assets[case['autotest']['trigger']])
    stage = directory / 'stage'
    stage.mkdir()
    (stage / 'package').mkdir()
    # Extract only the package used by the unchanged release triggers.
    run_logged(['debugfs', '-R', f'rdump /package/{package} {stage / "package"}', base],
               directory / 'workload-extract.log', timeout=180)
    for name in ('task_runner.sh', 'task_runner_memread', 'run.sh'):
        run_logged(['debugfs', '-R', f'dump /{name} {stage / name}', base],
                   directory / f'extract-{name}.log', timeout=30)
        if not (stage / name).is_file() or not (stage / name).stat().st_size:
            raise ValueError('release workload missing ' + name)
        (stage / name).chmod(0o755)
    (stage / 'run.sh').rename(stage / 'release-run.sh')
    shutil.copy2(HERE / 'guest/autotest-run.sh', stage / 'run.sh')
    shutil.copy2(HERE / 'guest/test.sh', stage / 'test.sh')
    (stage / 'evidence').mkdir()
    shutil.copytree(work / 'bundle/modules/host', stage / 'modules/host')
    if case.get('inner'):
        shutil.copytree(work / 'bundle/inner', stage / 'inner')
        shutil.copytree(work / 'bundle/modules/guest', stage / 'modules/guest')
        (stage / 'guest').mkdir()
        shutil.copy2(work / 'bundle/guest/Image', stage / 'guest/Image')
        shutil.copy2(HERE / 'guest/autotest-qemu.sh', stage / 'autotest-qemu.sh')
        (stage / 'bin').mkdir()
        wrapper = stage / 'bin/qemu-system-riscv64'
        wrapper.write_text('#!/bin/bash\nexec bash /opt/autotest-qemu.sh "$@"\n')
        wrapper.chmod(0o755)
    env = {
        'CI_NONCE': nonce, 'CI_CASE': case['id'],
        'CI_KERNEL': (work / 'bundle/host/kernel.release').read_text().strip(),
        'CI_GUEST_KERNEL': (work / 'bundle/guest/kernel.release').read_text().strip()
        if case.get('inner') else '',
        'CI_ONLINE': '0-1', 'CI_TIMEBASE': '000f4240',
        'CI_AUTOTEST': case['autotest']['mode'],
        'CI_CHILD_TIMEOUT': str(case['child_timeout']),
    }
    (stage / 'case.env').write_text(
        ''.join(f'{key}={shlex.quote(value)}\n' for key, value in env.items()))
    shutil.copy2(trigger, directory / 'trigger.info')
    size = sum(path.stat().st_size for path in stage.rglob('*') if path.is_file())
    size_mb = max(64, (size * 12 // 10 + 1048575) // 1048576 + 64)
    if size_mb > 1900:
        raise ValueError('autotest workload exceeds PMEM1 capacity')
    image = directory / 'workload.ext4'
    run_logged(['mke2fs', '-q', '-t', 'ext4', '-F', '-d', stage, image, f'{size_mb}M'],
               directory / 'workload-build.log', timeout=300)
    run_logged(['e2fsck', '-fn', image], directory / 'workload-e2fsck.log')
    write_json(directory / 'workload.json', {
        'nonce': nonce, 'base_sha256': sha256(base),
        'trigger_sha256': sha256(trigger), 'image_sha256': sha256(image),
        'files': {str(path.relative_to(stage)): sha256(path)
                  for path in stage.rglob('*') if path.is_file()},
    })
    return nonce


def check_log(raw, mode, nonce, benchmark='spec2006', guest_cpus=2):
    if benchmark != 'spec2006':
        raise ValueError('unsupported autotest benchmark: ' + benchmark)
    if FATAL.search(raw):
        raise ValueError('autotest fatal output')
    text = protocol_text(raw)
    if re.search(r'TEST FAIL|\[ERROR\]| -> (?:FAIL|UNKNOWN)|exited with code [1-9]|'
                 r'Segmentation fault|command not found|No such file|Permission denied', text):
        raise ValueError('autotest runtime/benchmark failure')
    expected = [f'{cpu}:c{cpu}:GCC_EXPR'
                for cpu in range(guest_cpus if mode == 'guest' else 2)]
    if mode == 'guest':
        expected += ['0:cx:GUEST_GCC_EXPR']
        for marker in (f'AUTOTEST_GUEST_BEGIN {nonce}', f'AUTOTEST_GUEST_END {nonce} 0'):
            if text.splitlines().count(marker) != 1:
                raise ValueError('missing/duplicate guest completion: ' + marker)
    passed = re.findall(r'(?m)^\[INFO\]   (\S+) -> PASS \(exit=0\)$', text)
    if sorted(passed) != sorted(expected):
        raise ValueError('missing/duplicate autotest case results: ' + repr(passed))
    if text.splitlines().count('TEST DONE') != (2 if mode == 'guest' else 1):
        raise ValueError('missing/duplicate TEST DONE')
    # Match complete output lines, not echoed commands from the trigger.
    expected_measurements = guest_cpus if mode == 'guest' else 2
    for marker in ('======== BEGIN gcc_expr ========',
                   '======== END   gcc_expr ========',
                   '===== Finish running SPEC2006 ====='):
        if text.splitlines().count(marker) != expected_measurements:
            raise ValueError('missing/duplicate SPEC2006 marker: ' + marker)
    return {'mode': mode, 'benchmark': benchmark, 'passed': passed,
            'cpus': expected_measurements}


def check_evidence(directory, case, nonce):
    evidence = directory / 'evidence'
    guest_cpus = 2
    if case.get('inner'):
        argv = read_json(evidence / 'inner-command.json')
        if (argv[0] != '/opt/inner/qemu' or '--enable-kvm' not in argv or
                argv[argv.index('-M') + 1] != 'virt' or
                argv[argv.index('-kernel') + 1] != '/usr/share/Xiangshan/kernel-mainline/guest/Image'
                or argv[argv.index('-smp') + 1] != '2'
                or 'loader,file=/opt/guest_task.info,addr=0x90010000' not in argv):
            raise ValueError('autotest inner QEMU command differs from contract')
    answer = check_log((evidence / 'autotest.log').read_text(errors='replace'),
                       case['autotest']['mode'], nonce,
                       case['autotest']['benchmark'], guest_cpus)
    if case.get('inner'):
        answer['inner_argv'] = argv
    return answer
