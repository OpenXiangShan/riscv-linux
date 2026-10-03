"""Build Linux first, then freeze fresh remote QEMU and OpenSBI checkouts.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import os
from pathlib import Path
import platform
import shutil
import subprocess

from common import SOURCE, HERE, git, read_json, run_logged, sha256, source_identity, write_json
from dependencies import prepare_dependencies

REMOTES = {'qemu': 'git@gitlab.bosoc.cc:openxiangshan/qemu.git',
           'opensbi': 'git@gitlab.bosoc.cc:openxiangshan/opensbi.git'}
CONFIGURE = ['--target-list=riscv64-softmmu', '--enable-tcg', '--disable-kvm',
             '--enable-my-virtio', '--disable-io-system', '--disable-docs',
             '--disable-werror', '--disable-gtk', '--disable-sdl', '--disable-vnc',
             '--disable-guest-agent', '--disable-tools', '--disable-download']


def doctor(work, cross):
    required = ['git', 'python3', 'cc', 'c++', 'make', 'ninja', 'pkg-config',
                'dtc', 'fdtget', 'mke2fs', 'e2fsck', 'debugfs', 'depmod', 'rsync', 'flex', 'bison',
                cross + 'gcc']
    tools = {t: shutil.which(t) for t in required}
    errors = [t for t, path in tools.items() if path is None]
    for package in ['glib-2.0', 'pixman-1', 'zlib', 'openssl']:
        if subprocess.call(['pkg-config', '--exists', package]):
            errors.append(package)
    report = {'tools': tools, 'missing': errors, 'host': platform.platform(),
              'free_bytes': shutil.disk_usage(work).free}
    write_json(work / 'doctor.json', report)
    if errors:
        raise RuntimeError('missing build requirements: ' + ', '.join(errors))


def kernel(work, cross, jobs=8, profile='host', rebuild=False):
    manifest = work / ('kernel-' + profile + '.json')
    identity = source_identity(kernel_only=True)
    if manifest.exists() and not rebuild:
        data = read_json(manifest)
        if data['source'] != identity or data['cross'] != cross:
            raise ValueError('kernel inputs changed; use a new work directory')
        for name, digest in data['files'].items():
            if sha256(work / 'bundle' / name) != digest:
                raise ValueError('stale kernel artifact: ' + name)
        return data
    out = work / ('linux-' + profile)
    if rebuild:
        if (work / 'bundle/build.json').exists() or (work / 'bundle' / profile).exists():
            raise ValueError('archive the prior bundle before rebuilding')
        if not out.is_dir():
            raise ValueError('no previous kernel output to rebuild')
    else:
        out.mkdir()
        (out / 'initramfs.cpio').symlink_to(SOURCE / 'initramfs.cpio')
    args = ['make', '-C', SOURCE, f'O={out}', 'ARCH=riscv', f'CROSS_COMPILE={cross}']
    print('BUILD Linux ' + profile, flush=True)
    run_logged([*args, 'defconfig', 'xiangshan.config' if profile == 'host' else 'guest.config'],
               work / f'linux-{profile}-config.log', timeout=300)
    run_logged([*args, f'-j{jobs}', 'Image', 'modules', 'dtbs'],
               work / f'linux-{profile}-build.log', timeout=7200)
    if source_identity(kernel_only=True) != identity:
        raise ValueError('Linux source changed during build')
    dest = work / 'bundle' / profile
    dest.mkdir(parents=True)
    for src, name in [(out / 'arch/riscv/boot/Image', 'Image'), (out / '.config', 'config'),
                      (out / 'include/config/kernel.release', 'kernel.release')]:
        shutil.copy2(src, dest / name)
    shutil.copytree(out / 'arch/riscv/boot/dts/bosc', dest / 'dtbs',
                    ignore=shutil.ignore_patterns('*.cmd', '*.tmp', '.*'))
    files = {str(p.relative_to(work / 'bundle')): sha256(p) for p in dest.rglob('*') if p.is_file()}
    data = {'source': identity, 'cross': cross, 'files': files,
            'release': (dest / 'kernel.release').read_text().strip(),
            'compiler': subprocess.check_output([cross + 'gcc', '--version'], text=True).splitlines()[0]}
    write_json(manifest, data)
    return data


def remotes(work):
    output = {}
    for name, url in REMOTES.items():
        target = work / 'sources' / name
        evidence = work / (name + '-source.json')
        if evidence.exists():
            data = read_json(evidence)
            if git('rev-parse', 'HEAD', source=target).decode().strip() != data['revision'] or git('diff', 'HEAD', source=target):
                raise ValueError('remote checkout changed: ' + name)
        else:
            print('CLONE ' + url + ' devel', flush=True)
            run_logged(['git', 'clone', '--depth=1', '--branch=devel', '--single-branch', url, target],
                       work / (name + '-clone.log'), timeout=1200)
            data = {'url': url, 'branch': 'devel',
                    'revision': git('rev-parse', 'HEAD', source=target).decode().strip()}
            write_json(evidence, data)
        output[name] = data
    return output


def modules(work, cross, profiles):
    """Install current modules, never use the release rootfs module tree."""
    for profile in profiles:
        target = work / 'bundle/modules' / profile
        if target.exists():
            raise ValueError('modules already packaged: ' + profile)
        target.mkdir(parents=True)
        run_logged(['make', '-C', SOURCE, f'O={work / ("linux-" + profile)}',
                    'ARCH=riscv', f'CROSS_COMPILE={cross}', f'INSTALL_MOD_PATH={target}',
                    'INSTALL_MOD_STRIP=1', 'modules_install'],
                   work / f'linux-{profile}-modules-install.log', timeout=600)
        for path in target.rglob('*'):
            if path.is_symlink():
                if path.name not in ('build', 'source'):
                    raise ValueError('unexpected module symlink: ' + str(path))
                path.unlink()
        release = (work / 'bundle' / profile / 'kernel.release').read_text().strip()
        run_logged(['depmod', '-b', target, release],
                   work / f'linux-{profile}-depmod.log', timeout=60)


def native_qemu(work, cases, jobs=8, cache=None, dependencies_dir=None):
    if (work / 'qemu-build.json').exists():
        data = read_json(work / 'qemu-build.json')
        if sha256(work / 'bundle/qemu-system-riscv64') != data['sha256']:
            raise ValueError('stale QEMU binary')
        return data
    source = work / 'sources/qemu'
    prepare_dependencies(work, cases, source=source, cache_dir=cache, assets_dir=dependencies_dir)
    out = work / 'qemu-build'
    out.mkdir()
    print('BUILD native QEMU', flush=True)
    run_logged([source / 'configure', *CONFIGURE], work / 'qemu-configure.log', cwd=out, timeout=600)
    run_logged(['ninja', '-C', out, '-j', str(jobs), 'qemu-system-riscv64'],
               work / 'qemu-build.log', timeout=3600)
    dest = work / 'bundle/qemu-system-riscv64'
    shutil.copy2(out / dest.name, dest)
    (work / 'bundle/share/qemu').mkdir(parents=True)
    run_logged(['ldd', dest], work / 'bundle/qemu.ldd.log')
    data = {'source': read_json(work / 'qemu-source.json'), 'configure': CONFIGURE, 'sha256': sha256(dest)}
    write_json(work / 'qemu-build.json', data)
    return data


def firmware(work, cases, cross, jobs):
    source = work / 'sources/opensbi'
    trees = {c['dt'] for c in cases}
    inner_mmode = any(c.get('inner') == 'mmode' for c in cases)
    for dt in sorted(trees):
        target = work / 'bundle/firmware' / dt
        if target.exists():
            raise ValueError('firmware already built: ' + dt)
        out = work / 'opensbi-build' / dt
        out.mkdir(parents=True)
        dtb = work / 'bundle/host/dtbs' / (dt + '.dtb')
        options = []
        run_logged(['make', '-C', source, f'O={out}', 'PLATFORM=generic',
                    f'CROSS_COMPILE={cross}', 'FW_TEXT_START=0x80000000',
                    'FW_JUMP_FDT_OFFSET=0x200000', 'FW_JUMP_OFFSET=0x400000',
                    f'FW_FDT_PATH={dtb}', *options, f'-j{jobs}'], work / 'firmware-logs' / (dt + '.log'), timeout=600)
        target.mkdir(parents=True)
        binary = out / 'platform/generic/firmware/fw_jump.bin'
        offset = binary.read_bytes().find(dtb.read_bytes())
        if offset < 0:
            raise ValueError('fw_jump does not contain exact Linux DTB: ' + dt)
        shutil.copy2(binary, target / 'fw_jump.bin')
        shutil.copy2(dtb, target / 'linux.dtb')
        write_json(target / 'provenance.json', {'dtb_sha256': sha256(dtb),
                   'fw_jump_sha256': sha256(binary), 'embedded_offset': offset,
                   'options': options,
                   'opensbi': read_json(work / 'opensbi-source.json')})
    if inner_mmode:
        target = work / 'bundle/firmware/inner-mmode'
        out = work / 'opensbi-build/inner-mmode'
        target.mkdir(parents=True)
        out.mkdir(parents=True)
        # The inner QEMU supplies its generated DTB in a1. Do not embed a
        # Linux-repository DTB or force the legacy 0x80200000 address.
        run_logged(['make', '-C', source, f'O={out}', 'PLATFORM=generic',
                    f'CROSS_COMPILE={cross}', 'FW_TEXT_START=0x80000000',
                    'FW_JUMP_OFFSET=0x400000', 'FW_JUMP_FDT_OFFSET=',
                    'FW_PAYLOAD=n',
                    'CONFIG_PLATFORM_XIANGSHAN_KMH_V2=n', f'-j{jobs}'],
                   work / 'firmware-logs/inner-mmode.log', timeout=600)
        binary = out / 'platform/generic/firmware/fw_jump.bin'
        shutil.copy2(binary, target / 'fw_jump.bin')
        write_json(target / 'provenance.json', {
            'generated_dtb': True,
            'embedded_dtb': False,
            'fw_jump_sha256': sha256(binary),
            'options': ['CONFIG_PLATFORM_XIANGSHAN_KMH_V2=n',
                        'FW_JUMP_FDT_OFFSET=', 'FW_PAYLOAD=n'],
            'opensbi': read_json(work / 'opensbi-source.json')})
