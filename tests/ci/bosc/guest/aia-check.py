#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
import re
import sys
from pathlib import Path


def check(text):
    events = []
    for line in text.splitlines():
        match = re.search(r'\bmap:.*iova=0x([0-9a-f]+).*paddr=0x([0-9a-f]+).*size=4096\b', line)
        if match and int(match[1], 16) == 0x3b000000:
            hpa = int(match[2], 16)
            if 0x3b000000 < hpa < 0x3b080000 and hpa % 0x8000 in range(0x1000, 0x6000, 0x1000):
                events.append(('map', line))
        if events and re.search(r'\bunmap:.*iova=0x0*3b000000\b.*unmapped_size=4096\b', line):
            events.append(('unmap', line))
    if not events or events[0][0] != 'map' or events[-1][0] != 'unmap':
        raise ValueError('missing guest IMSIC GPA to physical VS-file MAP/UNMAP lifecycle')
    return events


if __name__ == '__main__':
    for _, line in check(Path(sys.argv[1]).read_text()):
        print(line)
    print('AIA_DMA_LIFECYCLE_PASS')
