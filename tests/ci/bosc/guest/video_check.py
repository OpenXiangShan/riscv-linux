#!/usr/bin/env python3
"""Check current-tree v10 selftest evidence in the guest and host.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import argparse
import math
from pathlib import Path
import re

SCENARIOS = [('VP8', 320, 240), ('VP8', 640, 480), ('YUYV', 320, 240),
             ('YUYV', 640, 480), ('VP8', 320, 240)]
FAULTS = {
    'pending-RX-cancel': 'bounded_ms=2000',
    'RX-unbind-pending': 'rebind=pass bounded_ms=2000',
    'decode-failure': 'RX_error=visible rebind=pass',
    'TX-reset': 'RX_error=visible rebind=pass',
    'encoder-backpressure': 'pending_input=cancelled bounded_ms=2000',
    'encoder-exit': 'Binder_dead_reply=pass bounded_ms=2000',
    'sender-exit': 'Binder_dead_reply=pass bounded_ms=2000',
    'capture-restart': 'same_DMA_BUFs=pass pixel_session=pass',
    'capture-unbind': 'no_late_DMA=pass rebind=pass',
    'sender-SIGKILL': 'active_TX=closed RX_error=visible',
}
SUITE = 'ABC_LINUX_SUITE_PASS codec=NV12-VP8-NV12,YUYV resolutions=2 frames=320'


def require(condition, message):
    if not condition:
        raise ValueError('incomplete video evidence: ' + message)


def abc(text):
    lines = text.splitlines()
    markers = {
        'ABC_EARLY_A_PASS B_queued=0 input_DQBUF=done': 3,
        'ABC_TX_PASS binder_fd_identity=pass ownership=pass': 5,
        'ABC_ENCODER_PASS binder_fd_identity=pass independent_A_B=pass': 3,
        'ABC_PASSTHROUGH_PASS binder_fd_identity=pass independent_A_B=pass': 2,
        'ABC_RESTART_PASS after=encoder-cancel,RX-unbind,TX-reset,decode-failure': 1,
        SUITE: 1,
    }
    for marker, count in markers.items():
        require(lines.count(marker) == count, marker)
    for name, fields in FAULTS.items():
        require(lines.count(f'ABC_FAULT_PASS case={name} {fields}') == 1, name)
    backpressure = re.findall(
        r'^ABC_FAULT_PASS case=RX-no-buffer TX_backpressure=pass '
        r'accepted_before_block=(\d+) images=(\d+)$', text, re.M)
    require(len(backpressure) == 1 and 4 <= int(backpressure[0][0]) <= 8 and
            int(backpressure[0][1]) == int(backpressure[0][0]) + 1, 'RX backpressure')
    require(sum(line.startswith('ABC_FAULT_PASS ') for line in lines) == len(FAULTS) + 1,
            'unexpected or duplicate fault result')
    frames, scenarios, finished = [], [], False
    for line in lines:
        if line.startswith('ABC_RX '):
            match = re.fullmatch(r'ABC_RX session=(\d+) frame=(\d+) C=([0-2]) '
                                 r'bytesused=(\d+) pixel=pass', line)
            require(match is not None and not finished, 'RX pixel record')
            frames.append(tuple(map(int, match.groups())))
        elif line.startswith('ABC_LINUX_CASE_PASS '):
            match = re.fullmatch(
                r'ABC_LINUX_CASE_PASS format=(VP8|YUYV) width=(\d+) height=(\d+) '
                r'frames=64 pools=3\+3\+3 processes=3 binder_hops=2 pixel_id=pass '
                r'PSNR_Y=(\S+) PSNR_U=(\S+) PSNR_V=(\S+) submitted=64 received=64', line)
            require(match is not None and not finished and len(scenarios) < len(SCENARIOS),
                    'scenario result')
            fmt, width, height, *psnr = match.groups()
            shape = (fmt, int(width), int(height))
            pixels = int(width) * int(height)
            size = pixels * 2 if fmt == 'YUYV' else pixels * 3 // 2
            require(shape == SCENARIOS[len(scenarios)] and len(frames) == 64 and
                    {frame[1] for frame in frames} == set(range(64)) and
                    len({frame[0] for frame in frames}) == 1 and
                    {frame[2] for frame in frames} == {0, 1, 2} and
                    all(frame[3] == size for frame in frames) and
                    all(not math.isnan(float(value)) and float(value) >= 35 for value in psnr),
                    'missing/duplicate pixels, format, pool rotation or plane quality')
            scenarios.append(shape)
            frames = []
        elif line.startswith('ABC_LINUX_SUITE_PASS'):
            require(line == SUITE and len(scenarios) == 5 and not frames,
                    'suite completed before all scenarios')
            finished = True
    require(len(scenarios) == 5 and not frames and finished, '320 actual RX pixels')
    return {'pixel_frames': 320, 'scenarios': 5, 'early_a': 3, 'binder_hops': 2,
            'faults': list(FAULTS) + ['RX-no-buffer']}


def check(name, text, completed=True):
    require(not re.search(r'ABC_FAIL|V10_ENCODER_SMOKE_FAIL|AddressSanitizer|runtime error:|'
                          r'^\s*(?:not ok\b|Bail out!)|#\s*SKIP\b', text, re.M),
            'selftest failure or skip')
    lines = text.splitlines()
    if completed:
        require(lines.count('VIDEO_CI_PASS ' + name) == 1, 'missing/duplicate CI completion')
    if name == 'video-image':
        require(lines.count('ABC_IMAGE_UNIT_PASS sizes=2 frames=128 planes=3 negative_checks=pass') == 1,
                'image negative tests')
        return {'frames': 128, 'sizes': 2, 'negative_checks': 'pass'}
    if name == 'video-metadata':
        require(lines.count('ABC_METADATA_UNIT_PASS formats=3 resolutions=2 bounds=pass') == 1,
                'metadata bounds')
        return {'formats': 3, 'resolutions': 2, 'bounds': 'pass'}
    if name == 'video-encoder':
        cases = re.findall(r'^V10_LINUX_ENCODER_SMOKE_PASS width=(\d+) height=(\d+) '
                           r'frames=64 pools=3\+3 bytes=(\d+) early_a=pass$', text, re.M)
        require([(int(w), int(h)) for w, h, _ in cases] == [(320, 240), (640, 480)] and
                all(int(size) > 0 for _, _, size in cases) and
                lines.count('V10_ENCODER_SMOKE_SUITE_PASS note=not-ABC-image-acceptance') == 1,
                'encoder sizes, packets or early A')
        return {'frames': 128, 'sizes': 2, 'early_a': 'pass'}
    if name == 'video-abc':
        return abc(text)
    raise ValueError('unknown video test: ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', choices=('video-image', 'video-metadata', 'video-encoder', 'video-abc'))
    parser.add_argument('log', type=Path)
    args = parser.parse_args()
    check(args.name, args.log.read_text(), completed=False)
    print('VIDEO_CI_PASS ' + args.name)


if __name__ == '__main__':
    main()
