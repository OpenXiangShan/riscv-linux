"""Same-revision inner QEMU, with explicit sysroot provenance.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import configparser
import os
from pathlib import Path
import re
import shutil
import subprocess
from common import run_logged, sha256, read_json, write_json, git


def build(work, sysroot, jobs):
    if not sysroot:
        raise ValueError('LINUX_CI_RISCV_SYSROOT is required for selected inner-KVM cases')
    sysroot = Path(sysroot).resolve()
    inputs = {str(p.relative_to(sysroot)): sha256(p) for p in sorted(sysroot.rglob('*')) if p.is_file()}
    source = work / 'sources/qemu'
    wrap = configparser.ConfigParser()
    wrap.read(source / 'subprojects/dtc.wrap')
    dtc = source / 'subprojects/dtc'
    if not dtc.exists():
        run_logged(['git', 'clone', '--no-checkout', wrap['wrap-git']['url'], dtc], work / 'cross-dtc-clone.log', timeout=300)
        run_logged(['git', '-C', dtc, 'checkout', '--detach', wrap['wrap-git']['revision']], work / 'cross-dtc-checkout.log', timeout=60)
    if git('rev-parse', 'HEAD', source=dtc).decode().strip() != wrap['wrap-git']['revision']:
        raise ValueError('libfdt source differs from QEMU wrap')
    out = work / 'qemu-cross-build'
    out.mkdir()
    wrappers = work / 'cross-wrappers'
    wrappers.mkdir()
    wrapper = wrappers / 'riscv64-linux-gnu-pkg-config'
    wrapper.write_text('#!/bin/sh\nexec pkg-config "$@"\n')
    wrapper.chmod(0o755)
    env = os.environ.copy()
    env.update(PATH=str(wrappers) + ':' + env['PATH'], PKG_CONFIG_PATH='',
               PKG_CONFIG_SYSROOT_DIR=str(sysroot),
               PKG_CONFIG_LIBDIR=':'.join(str(sysroot / p) for p in ('usr/lib64/pkgconfig', 'usr/lib/pkgconfig', 'usr/share/pkgconfig')))
    options = ['--cross-prefix=riscv64-linux-gnu-', '--target-list=riscv64-softmmu',
               '--enable-kvm', '--enable-kvm-m-mode', '--enable-kvm-nested', '--enable-my-virtio',
               '--enable-fdt=internal', '--disable-io-system', '--disable-docs', '--disable-werror',
               '--disable-tools', '--disable-guest-agent', '--disable-sdl', '--disable-gtk',
               '--disable-curses', '--disable-vnc', '--disable-slirp', '--disable-download',
               '--extra-cflags=--sysroot=' + str(sysroot), '--extra-ldflags=--sysroot=' + str(sysroot)]
    run_logged([source / 'configure', *options], work / 'cross-configure.log', cwd=out, env=env, timeout=600)
    run_logged(['ninja', '-C', out, '-j', str(jobs), 'qemu-system-riscv64'], work / 'cross-build.log', env=env, timeout=3600)
    dest = work / 'bundle/inner'
    dest.mkdir()
    binary = dest / 'qemu-system-riscv64'
    shutil.copy2(out / binary.name, binary)
    # Preserve each SONAME filename. Resolve dependencies recursively; never use
    # x86 host ldd to guess the target loader's dependency closure.
    search = [sysroot / 'usr/lib64', sysroot / 'lib64', sysroot / 'usr/lib', sysroot / 'lib']
    libs = dest / 'lib'
    libs.mkdir()
    pending = [binary]
    loader = 'ld-linux-riscv64-lp64d.so.1'
    paths = {}
    while pending:
        path = pending.pop()
        dynamic = subprocess.check_output(['riscv64-linux-gnu-readelf', '-d', path], text=True)
        for soname in re.findall(r'\(NEEDED\).*?\[(.*?)\]', dynamic) + ([loader] if path == binary else []):
            if soname in paths:
                continue
            origin = next((p / soname for p in search if (p / soname).is_file()), None)
            if origin is None:
                raise ValueError('target runtime missing from sysroot: ' + soname)
            shutil.copy2(origin, libs / soname)
            paths[soname] = {'source': str(origin), 'sha256': sha256(origin)}
            pending.append(libs / soname)
    (dest / 'qemu').write_text('#!/bin/sh\nbase=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nexec "$base/lib/' + loader + '" --library-path "$base/lib" "$base/qemu-system-riscv64" "$@"\n')
    (dest / 'qemu').chmod(0o755)
    write_json(dest / 'provenance.json', {'qemu': read_json(work / 'qemu-source.json'),
               'options': options, 'sysroot': str(sysroot), 'sysroot_files': inputs, 'runtime': paths,
               'dtc_revision': wrap['wrap-git']['revision'], 'sha256': sha256(binary)})
