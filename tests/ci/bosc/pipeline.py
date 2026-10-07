"""Stage orchestration and relocatable artifact contract.
SPDX-License-Identifier: GPL-2.0-or-later
"""
from pathlib import Path
import shutil
from common import HERE, config_hash, read_json, sha256, source_identity, write_json
from selection import select, selected
from build import doctor, kernel, modules, remotes, native_qemu, firmware
from assets import prepare
from selftests import build_tests
from report import report


def seal(work):
    bundle = work / 'bundle'
    data = {'source': source_identity(kernel_only=True),
            'qemu': read_json(work / 'qemu-build.json'),
            'opensbi': read_json(work / 'opensbi-source.json'),
            'kernel': read_json(work / 'kernel-host.json'),
            'selftests': read_json(work / 'selftests.json'),
            'files': {str(p.relative_to(bundle)): sha256(p) for p in bundle.rglob('*')
                      if p.is_file() and p != bundle / 'build.json'}}
    if (work / 'kernel-guest.json').exists():
        data['guest_kernel'] = read_json(work / 'kernel-guest.json')
    for key in ('kernel', 'guest_kernel', 'selftests'):
        if key in data and data[key]['source'] != data['source']:
            raise ValueError('source changed between build stages: ' + key)
    write_json(bundle / 'build.json', data)


def verify(work):
    bundle = work / 'bundle'
    data = read_json(bundle / 'build.json')
    if data['source'] != source_identity(kernel_only=True):
        raise ValueError('bundle differs from current Linux source')
    for key in ('kernel', 'guest_kernel', 'selftests'):
        if key in data and data[key]['source'] != data['source']:
            raise ValueError('inconsistent source provenance: ' + key)
    for name, digest in data.get('selftests', {}).get('helpers', {}).items():
        if sha256(HERE / 'guest' / name) != digest:
            raise ValueError('guest helper changed: ' + name)
    for name, digest in data['files'].items():
        if sha256(bundle / name) != digest:
            raise ValueError('bundle hash mismatch: ' + name)
    actual = {str(p.relative_to(bundle)) for p in bundle.rglob('*')
              if p.is_file() and p != bundle / 'build.json'}
    if actual != set(data['files']):
        raise ValueError('unsealed files in bundle')


def execute(args, work):
    if args.bundle_dir:
        if args.command != 'run':
            raise ValueError('--bundle-dir is only valid with run')
        shutil.copytree(args.bundle_dir, work / 'bundle')
    if args.command == 'all' or (args.command == 'run' and not (work / 'selection.json').exists()):
        select(work, args.base, args.full, args.case)
    cases = selected(work)
    run_cases = [c for c in cases if not args.group or c['group'] == args.group]
    if args.command in ('all', 'build') and cases:
        doctor(work, args.cross_compile)
        kernel(work, args.cross_compile, args.jobs)
        if any(c.get('inner') for c in cases):
            kernel(work, args.cross_compile, args.jobs, profile='guest')
        modules(work, args.cross_compile, ['host', 'guest'] if any(c.get('inner') for c in cases) else ['host'])
        remotes(work)
        native_qemu(work, cases, args.jobs, args.cache_dir, args.dependencies_dir)
        if any(c.get('inner') for c in cases):
            import os
            from cross_qemu import build
            build(work, os.environ.get('LINUX_CI_RISCV_SYSROOT'), args.jobs)
        firmware(work, cases, args.cross_compile, args.jobs)
        build_tests(work, cases, args.cross_compile, args.jobs)
        if any('ltp' in c['assets'] for c in cases):
            paths = prepare(work, [{'group': 'ltp', 'assets': ['ltp']}], assets_dir=args.assets_dir, cache_dir=args.cache_dir)
            from ltp import extract
            extract(Path(paths['ltp']), work / 'bundle/tests/ltp')
        seal(work)
    if args.command in ('all', 'run') and run_cases:
        verify(work)
        paths = prepare(work, run_cases, assets_dir=args.assets_dir, cache_dir=args.cache_dir)
        from runner import run
        run(work, run_cases, Path(paths['rootfs']), assets=paths)
    if args.command in ('all', 'report', 'run'):
        return report(work, args.group)
    return 0
