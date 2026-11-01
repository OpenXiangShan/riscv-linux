#!/usr/bin/env python3
"""Strict evidence checks shared by the guest package and Linux CI host."""
import argparse
from collections import Counter
from pathlib import Path
import re

BACKENDS = ('system', 'cma', 'udmabuf')
SCENARIOS = ('alias_visibility', 'producer_consumer', 'four_cpu_relay',
             'parallel_regions', 'same_cacheline_words', 'atomic_contention',
             'fd_lifetime', 'mapping_tlb')
CPU_TESTS = [f'{backend}.{scenario}' for backend in BACKENDS for scenario in SCENARIOS]
CPU_TESTS += ['udmabuf.list_segments']


def tap(text, count):
    plans = re.findall(r'^1\.\..*$', text, re.M)
    passes = re.findall(r'^ok (\d+) (.+)$', text, re.M)
    if (plans != [f'1..{count}'] or
            [int(n) for n, _ in passes] != list(range(1, count + 1)) or
            re.search(r'^not ok\b|^Bail out!|#\s*(?:SKIP|XFAIL|XPASS)\b|\[skip,',
                      text, re.M | re.I)):
        raise ValueError('incomplete or failing dma-buf TAP')
    total = f'# Totals: pass:{count} fail:0 xfail:0 xpass:0 skip:0 error:0'
    if text.splitlines().count(total) != 1:
        raise ValueError('missing zero-failure dma-buf TAP totals')
    return [name for _, name in passes]


def check(name, text):
    if name == 'heaps':
        heaps = re.findall(r'^# Testing heap: (\S+)$', text, re.M)
        if (not {'system', 'default_cma_region'} <= set(heaps) or
                len(set(heaps)) != len(heaps)):
            raise ValueError('missing/duplicate required dma-buf heaps')
        names = tap(text, 11 * len(heaps))
        pieces = re.split(r'^# Testing heap: \S+\n', text, flags=re.M)[1:]
        for heap, output in zip(heaps, pieces):
            rows = re.findall(r'^ok \d+ (.+)$', output, re.M)
            if len(rows) != 11 or not rows[0].startswith('Import buffer 0'):
                raise ValueError('missing successful vgem import: ' + heap)
        return names
    if name == 'udmabuf':
        names = tap(text, 7)
        if not all(f'[PASS,test-{i}]' in row for i, row in enumerate(names, 1)):
            raise ValueError('udmabuf test identity mismatch')
        return names
    if name == 'cpu':
        names = tap(text, 25)
        if names != CPU_TESTS:
            raise ValueError('dma-buf CPU test identity mismatch')
        config = re.findall(r'^# DMABUF_CPU_CONFIG cpus=(\d+,\d+,\d+,\d+) '
                            r'rounds=(\d+) seed=(\d+) page_size=(\d+)$', text, re.M)
        if len(config) != 1:
            raise ValueError('missing CPU test configuration')
        cpus = list(map(int, config[0][0].split(',')))
        rounds = int(config[0][1])
        if len(set(cpus)) != 4 or rounds < 1:
            raise ValueError('invalid CPU affinity or rounds')
        work = re.findall(r'^DMABUF_CPU_WORK backend=(\w+) scenario=(\w+) '
                          r'worker=(\d+) cpu=(\d+) rounds=(\d+)$', text, re.M)
        expected = [(b, s, str(i), str(cpus[i]), str(rounds))
                    for b in BACKENDS for s in SCENARIOS if s != 'fd_lifetime'
                    for i in range(4)]
        if Counter(work) != Counter(expected):
            raise ValueError('missing/duplicate CPU worker evidence')
        fd = re.findall(r'^DMABUF_CPU_FD backend=(\w+) cpus=(\d+,\d+) '
                        r'transferred=1 mapping_retained=1$', text, re.M)
        if Counter(fd) != Counter((b, f'{cpus[0]},{cpus[1]}') for b in BACKENDS):
            raise ValueError('missing FD lifecycle evidence')
        marker = (f'DMABUF_CPU_LIST segments=4 memfds=2 rounds={rounds} '
                  f'cpus={",".join(map(str, cpus))}')
        if text.splitlines().count(marker) != 1:
            raise ValueError('missing udmabuf segment evidence')
        return names
    if name == 'kernel':
        groups = re.findall(r'dma-buf: Running (\w+)$', text, re.M)
        if groups != ['sanitycheck', 'dma_fence', 'dma_fence_chain', 'dma_fence_unwrap', 'dma_resv']:
            raise ValueError('missing kernel dma-buf selftest groups')
        cases = re.findall(r'dma-buf: Running (\w+/\w+)$', text, re.M)
        expected = {
            'dma_fence': ('sanitycheck test_signaling test_add_callback test_late_add_callback '
                          'test_rm_callback test_late_rm_callback test_status test_error '
                          'test_wait test_wait_timeout test_stub race_signal_callback').split(),
            'dma_fence_chain': ('sanitycheck find_seqno find_signaled find_out_of_order find_gap '
                                'find_race signal_forward signal_backward wait_forward '
                                'wait_backward wait_random').split(),
            'dma_fence_unwrap': ('sanitycheck unwrap_array unwrap_chain unwrap_chain_array '
                                 'unwrap_merge unwrap_merge_duplicate unwrap_merge_seqno '
                                 'unwrap_merge_order unwrap_merge_complex '
                                 'unwrap_merge_complex_seqno').split(),
            'dma_resv': ('sanitycheck test_signaling test_for_each test_for_each_unlocked '
                         'test_get_fences').split(),
        }
        want = [f'{group}/{case}' for group, names in expected.items()
                for _ in range(4 if group == 'dma_resv' else 1) for case in names]
        if Counter(cases) != Counter(want):
            raise ValueError('incomplete kernel dma-buf subtests')
        if re.search(r'failed|WARNING:|BUG:|Oops:|panic', text, re.I):
            raise ValueError('kernel dma-buf failure')
        if text.splitlines().count('DMABUF_KERNEL_MODULE_PASS groups=5 subtests=53') != 1:
            raise ValueError('kernel module did not complete normally')
        return groups
    raise ValueError('unknown dma-buf suite: ' + name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', choices=('heaps', 'udmabuf', 'kernel', 'cpu'))
    parser.add_argument('log', type=Path)
    args = parser.parse_args()
    names = check(args.name, args.log.read_text())
    print(f'DMABUF_CI_PASS {args.name} tests={len(names)}')
