"""Compile tests from this Linux tree in a private source staging directory.
SPDX-License-Identifier: GPL-2.0-or-later
"""
from pathlib import Path
import shutil
from common import SOURCE, HERE, run_logged, sha256, source_identity, write_json

MM = ['map_fixed_noreplace', 'madv_populate', 'mremap_test', 'prctl_thp_disable']
KVM = ['riscv/mmode_test', 'riscv/hmode_test', 'get-reg-list',
       'arch_timer', 'set_memory_region_test']


def build_tests(work, cases, cross, jobs):
    stage = work / 'selftest-source'
    stage.mkdir()
    before = source_identity(kernel_only=True)
    helpers = {p.name: sha256(p) for p in (HERE / 'guest').glob('*.c')}
    for name in ['tools', 'include', 'scripts', 'mm', 'arch/riscv/include']:
        (stage / name).mkdir(parents=True, exist_ok=True)
        run_logged(['rsync', '-a', str(SOURCE / name) + '/', str(stage / name) + '/'],
                   work / 'selftest-logs' / (name.replace('/', '-') + '-stage.log'), timeout=300)
    headers = work / 'headers'
    run_logged(['make', '-C', SOURCE, f'O={work / "linux-host"}', 'ARCH=riscv',
                f'CROSS_COMPILE={cross}', f'INSTALL_HDR_PATH={headers}', 'headers_install'],
               work / 'selftest-logs/headers.log', timeout=300)
    out = work / 'bundle/tests'
    out.mkdir(parents=True)
    common = ['ARCH=riscv', f'CROSS_COMPILE={cross}', f'CC={cross}gcc',
              f'KHDR_INCLUDES=-I{headers}/include', 'USERLDFLAGS=-static', 'USERCFLAGS=-march=rv64g -mabi=lp64d', f'-j{jobs}']
    groups = {c['group'] for c in cases}
    if any(c.get('inner') in ('genirq', 'deferred', 'vfio-genirq') for c in cases):
        groups.add('genirq')
    for group in ['mm', 'kvm', 'virtio_genirq']:
        if ('genirq' if group == 'virtio_genirq' else group) not in groups:
            continue
        dest = out / group
        dest.mkdir()
        targets = []
        if group == 'mm':
            targets = MM.copy()
            if any('mm-uffd' in c['tests'] for c in cases):
                targets += ['uffd-unit-tests', 'khugepaged']
        elif group == 'kvm':
            targets = KVM
        run_logged(['make', '-C', stage / 'tools/testing/selftests' / group,
                    *common, f'OUTPUT={dest}', *[dest / t for t in targets]],
                   work / 'selftest-logs' / (group + '.log'), timeout=900)
        for target in targets or ['virtio-genirq-test']:
            if not (dest / target).is_file():
                raise ValueError('selftest make succeeded without output: ' + target)
    if 'dmabuf' in groups:
        dest = out / 'dmabuf'
        dest.mkdir()
        for suite, targets in [('dmabuf-heaps', ['dmabuf-heap', 'dmabuf_cpu_test']),
                               ('drivers/dma-buf', ['udmabuf'])]:
            run_logged(['make', '-C', stage / 'tools/testing/selftests' / suite,
                        *common, f'OUTPUT={dest}', *[dest / t for t in targets]],
                       work / 'selftest-logs' / (suite.replace('/', '-') + '.log'), timeout=300)
            for target in targets:
                if not (dest / target).is_file():
                    raise ValueError('selftest make succeeded without output: ' + target)
    if 'binder' in groups:
        dest = out / 'binder'
        dest.mkdir()
        targets = ['binderfs_test', 'binder_ipc_test']
        run_logged(['make', '-C', stage / 'tools/testing/selftests/filesystems/binderfs',
                    *common, f'OUTPUT={dest}', *[dest / t for t in targets]],
                   work / 'selftest-logs/binder.log', timeout=300)
        for target in targets:
            if not (dest / target).is_file():
                raise ValueError('selftest make succeeded without output: ' + target)
    if 'video' in groups:
        dest = out / 'video'
        dest.mkdir()
        targets = ['video_abc_image_test', 'video_abc_metadata_test',
                   'video_v10_encoder_smoke', 'video_abc_loopback']
        run_logged(['make', '-C', stage / 'tools/testing/selftests/media_tests',
                    *common, f'OUTPUT={dest}',
                    'USERCFLAGS=-march=rv64g -mabi=lp64d -O2 -Wall -Wextra -Werror -Wno-unused-parameter',
                    *[dest / target for target in targets]],
                   work / 'selftest-logs/video.log', timeout=300)
        for target in targets:
            if not (dest / target).is_file():
                raise ValueError('selftest make succeeded without output: ' + target)
    if 'riscv' in groups:
        subgroups = ['hwprobe']
        if any('riscv-vector' in c['tests'] for c in cases):
            subgroups += ['vector', 'sigreturn', 'mm']
        for group in subgroups:
            dest = out / 'riscv' / group
            dest.mkdir(parents=True)
            run_logged(['make', '-C', stage / 'tools/testing/selftests/riscv' / group,
                        *common, f'USERCFLAGS=-I{headers}/include -march=rv64gcv_zicbom_zicboz_zicbop', f'OUTPUT={dest}'], work / 'selftest-logs' / ('riscv-' + group + '.log'), timeout=600)
    if 'riscv' in groups and 'mm' in subgroups:
        shutil.copy2(stage / 'tools/testing/selftests/riscv/mm/run_mmap.sh', out / 'riscv/mm/run_mmap.sh')
    for name in ['read-task', 'crypto-afalg', 'thp-check', 'iommu-registers']:
        run_logged([cross + 'gcc', '-static', '-march=rv64g', '-mabi=lp64d',
                    '-O2', '-Wall', '-Wextra',
                    HERE / 'guest' / (name + '.c'), '-o', out / name],
                   work / 'selftest-logs' / (name + '.log'), timeout=60)
    if source_identity(kernel_only=True) != before:
        raise ValueError('selftest source changed during build')
    if helpers != {p.name: sha256(p) for p in (HERE / 'guest').glob('*.c')}:
        raise ValueError('guest helper source changed during build')
    for path in out.rglob('*'):
        if path.is_file() and (path.suffix in ('.o', '.d') or path.name.startswith('.')):
            path.unlink()
    write_json(work / 'selftests.json', {'source': before,
        'helpers': helpers,
        'files': {str(p.relative_to(out)): sha256(p) for p in out.rglob('*') if p.is_file()}})
