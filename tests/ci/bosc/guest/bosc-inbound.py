#!/usr/bin/env python3
"""Check the booted BOSC DMA windows and Linux-programmed DWC inbound iATU.
SPDX-License-Identifier: GPL-2.0-or-later
"""
import os
from pathlib import Path
import struct


def check():
    expected = (0x02000000, 0, 0x80000000, 0, 0x80000000, 0, 0x80000000)
    for port, dbi in enumerate((0x4f00000000, 0x4f00800000, 0x4f01000000)):
        node = Path(f'/sys/bus/platform/devices/{dbi:x}.pci/of_node')
        cells = struct.unpack('>7I', (node / 'dma-ranges').read_bytes())
        if cells != expected:
            raise ValueError(f'RC{port}: unexpected booted dma-ranges: {cells!r}')
        config = Path(f'/sys/bus/pci/devices/{port:04x}:00:00.0/config')
        fd = os.open(config, os.O_RDWR)
        try:
            def read(offset):
                return struct.unpack('<I', os.pread(fd, 4, offset))[0]

            def write(offset, value):
                if os.pwrite(fd, struct.pack('<I', value), offset) != 4:
                    raise OSError('short PCI config write')

            # These DWC roots use viewport registers. Preserve the selector;
            # no window configuration or enable bit is changed by this probe.
            selector = read(0x900)
            try:
                write(0x900, 0x80000000)  # inbound window 0
                control1, control2 = read(0x904), read(0x908)
                base = read(0x90c) | read(0x910) << 32
                limit = read(0x914)
                target = read(0x918) | read(0x91c) << 32
            finally:
                write(0x900, selector)
        finally:
            os.close(fd)
        if (control1 & 0x1f) != 0 or not (control2 & 0x80000000):
            raise ValueError(f'RC{port}: inbound MEM window is not enabled')
        if (base, limit, target) != (0x80000000, 0xffffffff, 0x80000000):
            raise ValueError(f'RC{port}: unexpected inbound mapping: '
                             f'{base:#x}..{limit:#x} -> {target:#x}')
        print(f'BOSC_INBOUND rc={port} base={base:#x} limit={limit:#x} '
              f'target={target:#x} enabled=1', flush=True)


if __name__ == '__main__':
    check()
