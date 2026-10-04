#!/usr/bin/env python3
"""One local/GitLab entrypoint. SPDX-License-Identifier: GPL-2.0-or-later"""
import argparse
import os
from pathlib import Path
import signal
import sys
import tempfile
from common import catalog, read_json, write_json


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('command', choices=['doctor', 'select', 'kernel', 'build', 'run', 'report', 'all'])
    p.add_argument('--work-dir', type=Path)
    p.add_argument('--jobs', type=int, default=int(os.environ.get('LINUX_CI_JOBS', '8')))
    p.add_argument('--cross-compile', default=os.environ.get('CROSS_COMPILE', 'riscv64-linux-gnu-'))
    p.add_argument('--cache-dir', type=Path, default=os.environ.get('LINUX_CI_CACHE_DIR'))
    p.add_argument('--assets-dir', type=Path)
    p.add_argument('--dependencies-dir', type=Path)
    p.add_argument('--case', action='append')
    p.add_argument('--group', choices=sorted({c['group'] for c in catalog()}))
    p.add_argument('--bundle-dir', type=Path, help='Verified bundle from an earlier build; run command only')
    p.add_argument('--base')
    p.add_argument('--full', action='store_true')
    p.add_argument('--rebuild-kernel', action='store_true',
                   help='Re-run make in existing Linux output after archiving prior bundle; kernel command only')
    args = p.parse_args()
    if args.jobs < 1:
        p.error('--jobs must be positive')
    if args.rebuild_kernel and args.command != 'kernel':
        p.error('--rebuild-kernel is only valid with kernel')
    if args.group and args.command not in ('run', 'report'):
        p.error('--group is only valid with run or report')
    work = args.work_dir.resolve() if args.work_dir else Path(tempfile.mkdtemp(prefix='linux-ci-'))
    work.mkdir(parents=True, exist_ok=True)
    print('WORK ' + str(work), flush=True)
    from build import doctor, kernel
    if args.command == 'doctor':
        doctor(work, args.cross_compile)
    elif args.command == 'kernel':
        doctor(work, args.cross_compile)
        kernel(work, args.cross_compile, args.jobs, rebuild=args.rebuild_kernel)
    elif args.command == 'select':
        from selection import select
        print(select(work, args.base, args.full, args.case))
    else:
        from pipeline import execute
        return execute(args, work)
    return 0


if __name__ == '__main__':
    def cancelled(sig, frame):
        raise KeyboardInterrupt('signal ' + str(sig))
    signal.signal(signal.SIGTERM, cancelled)
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt) as error:
        print(f'FAIL: {error}', file=sys.stderr, flush=True)
        raise
