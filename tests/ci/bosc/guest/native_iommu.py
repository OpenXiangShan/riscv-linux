# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only RISC-V IOMMU DC/MSI/S2 evidence and host-side acceptance.

The register and PTE formats follow drivers/iommu/riscv/iommu-bits.h.
Only the case's root-0 endpoint (DID 0x100) is inspected. No debug hooks or
page-table writes are used; missing evidence is an error.
"""
import json
import os
from pathlib import Path
import re
import struct
import subprocess

PPN = (1 << 44) - 1
PLATFORMS = {'kmh': (0x311f0000, 0x3b000000),
             'bosc': (0x4f80200000, 0x1d000000)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def atomic_json(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, indent=2) + '\n')
    temp.replace(path)


def ppn_address(value):
    return ((value >> 10) & PPN) << 12


class Memory:
    def __init__(self):
        self.fd = os.open('/dev/mem', os.O_RDONLY | os.O_SYNC)

    def close(self):
        os.close(self.fd)

    def ram(self, address, length):
        require(0x80000000 <= address < address + length <= 0x3c0000000,
                f'table outside host RAM: {address:#x}/{length}')
        data = os.pread(self.fd, length, address)
        require(len(data) == length, 'short physical memory read')
        return data

    def u64(self, address):
        return struct.unpack('<Q', self.ram(address, 8))[0]


def translate(read64, iohgatp, gpa):
    mode = iohgatp >> 60
    require(mode in (8, 9, 10), 'S2 is not Sv39x4/Sv48x4/Sv57x4')
    levels = mode - 5
    base = (iohgatp & PPN) << 12
    require(base != 0 and base % 16384 == 0, 'unaligned S2 root')
    for level in reversed(range(levels)):
        bits = 11 if level == levels - 1 else 9
        idx = (gpa >> (12 + 9 * level)) & ((1 << bits) - 1)
        pte = read64(base + idx * 8)
        require(pte & 1 and not (pte & 4 and not pte & 2), 'invalid S2 PTE')
        base = ppn_address(pte)
        if pte & 10:
            require(pte & 6 == 6, 'S2 DMA page lacks read/write permission')
            mask = (1 << (12 + 9 * level)) - 1
            require(base & mask == 0, 'misaligned S2 superpage')
            return base | (gpa & mask)
    raise ValueError('S2 walk has no leaf')


def snapshot(machine, gpas=()):
    mmio, _ = PLATFORMS[machine]
    mem = Memory()
    try:
        regs = json.loads(subprocess.check_output(['/opt/tests/iommu-registers', machine], text=True))
        caps, ddtp = regs['caps'], regs['ddtp']
        require(caps & (1 << 22), 'IOMMU lacks flat MSI table support')
        require(2 <= ddtp & 15 <= 4 and not ddtp & 16, 'invalid/busy DDTP')
        base = ppn_address(ddtp)
        for level in reversed(range(1, (ddtp & 15) - 1)):
            pte = mem.u64(base + ((0x100 >> (6 + 9 * (level - 1))) & 511) * 8)
            require(pte & 1, 'DID 0x100 DDT entry invalid')
            base = ppn_address(pte)
        dc_address = base + (0x100 & 63) * 64
        fields = ('tc', 'iohgatp', 'ta', 'fsc', 'msiptp', 'mask', 'pattern', 'reserved')
        dc = dict(zip(fields, struct.unpack('<8Q', mem.ram(dc_address, 64))))
        entries = []
        if dc['tc'] & 1 and dc['msiptp'] >> 60 == 1:
            count = 1 << bin(dc['mask']).count('1')
            require(count <= 4096, 'unexpectedly large MSI table')
            raw = mem.ram((dc['msiptp'] & PPN) << 12, count * 16)
            for index in range(count):
                pte, info = struct.unpack_from('<QQ', raw, index * 16)
                if pte & 1:
                    require(pte & 7 == 7 and not pte >> 63 and info == 0,
                            'unexpected non-basic MSI PTE')
                    entries.append({'index': index, 'pte': pte, 'hpa': ppn_address(pte)})
        dma = [{'gpa': gpa, 'hpa': translate(mem.u64, dc['iohgatp'], gpa)} for gpa in gpas]
        result = {'machine': machine, 'did': 0x100, 'mmio': mmio, 'caps': caps,
                  'ddtp': ddtp, 'dc_address': dc_address, 'dc': dc, 'msi': entries, 'dma': dma}
        if machine == 'bosc':
            config = os.open('/sys/bus/pci/devices/0000:00:00.0/config', os.O_RDONLY)
            try:
                def reg(offset):
                    return struct.unpack('<I', os.pread(config, 4, offset))[0]
                result['dwc_msi'] = {'target': reg(0x820) | reg(0x824) << 32,
                                     'enable': reg(0x828), 'mask': reg(0x82c)}
            finally:
                os.close(config)
        return result
    finally:
        mem.close()


def check_lifecycle(data, machine, nonce):
    require(data['nonce'] == nonce and data['machine'] == machine, 'stale VFIO evidence')
    require(data['bdf'] == '0000:01:00.0' and data['serial'] == 'LINUXCI0', 'wrong endpoint')
    require(data['restored'] is True and data['unsafe_interrupts'] == 'N',
            'driver not restored or unsafe interrupts enabled')
    _, imsic = PLATFORMS[machine]
    targets = []
    contexts = []
    for cpu, phase in enumerate(data['phases']):
        require(cpu < 2 and phase['cpu'] == cpu and phase['affinity'] == [cpu], 'migration missing')
        guest, snap = phase['guest'], phase['snapshot']
        dc = snap['dc']
        require(snap['machine'] == machine and snap['did'] == 0x100, 'wrong IOMMU snapshot')
        require(dc['tc'] & 1 and not dc['tc'] & 32 and dc['fsc'] == 0, 'S1 active or invalid DC')
        require(dc['iohgatp'] >> 60 in (8, 9, 10) and (dc['iohgatp'] >> 44) & 65535,
                'missing S2 mode/GSCID')
        require(dc['msiptp'] >> 60 == 1 and dc['pattern'] << 12 == 0x3b000000,
                'MSI table does not describe guest IMSIC')
        require(len(snap['msi']) == 1 and snap['msi'][0]['index'] == 0, 'unexpected guest MSI slots')
        target = snap['msi'][0]['hpa']
        require(imsic + cpu * 0x8000 + 0x1000 <= target <= imsic + cpu * 0x8000 + 0x5000,
                'MSI target is not the pinned CPU VS-file')
        require(target % 4096 == 0, 'unaligned VS-file')
        require(guest['nonce'] == nonce and guest['phase'] == cpu and
                guest['serial'] == 'LINUXCI0' and guest['bytes'] == 1048576 and
                guest['sha256'] == guest['read_sha256'] and
                guest['irq_after'] > guest['irq_before'], 'guest DMA/IRQ test failed')
        require(len(snap['dma']) == 256 and
                {p['gpa'] for p in snap['dma']} == set(guest['gpas']) and
                all(0x80000000 <= p['gpa'] < 0x100000000 and
                    0x80000000 <= p['hpa'] < 0x3c0000000 and p['gpa'] != p['hpa'] for p in snap['dma']),
                'missing nonidentity guest DMA page mappings')
        require(data['host_readback'][cpu] == guest['sha256'], 'host readback mismatch')
        contexts.append(dc['iohgatp'])
        targets.append(target)
    require(len(targets) == 2 and targets[0] != targets[1], 'both migration phases required')
    require(contexts[0] == contexts[1], 'migration unexpectedly replaced S2 domain')
    post_io = data['post_io']
    require(post_io['bytes'] == 1048576 and post_io['sha256'] == post_io['read_sha256']
            and post_io['irq_after'] > post_io['irq_before'], 'host post-release I/O failed')
    released = data['released']['dc']
    require(not released['tc'] & 1 or released['iohgatp'] == 0, 'S2 still attached after QEMU exit')
    post = data['post']['dc']
    require(post['tc'] & 1 and post['iohgatp'] == 0 and post['fsc'] >> 60 in (8, 9, 10),
            'host DMA S1 domain not restored')
    if machine == 'bosc':
        # BOSC DTS removes msi-parent. Host MSI is intercepted by the DWC
        # receiver, whose dynamically allocated target is programmed at 0x820.
        receiver = data['post']['dwc_msi']
        require(receiver['target'] == data['pre']['dwc_msi']['target'] and
                0x80000000 <= receiver['target'] < 0x100000000 and
                receiver['enable'] & ~receiver['mask'], 'DWC MSI receiver not restored')
        require(data['post']['msi'] and all(p['hpa'] == receiver['target']
                    for p in data['post']['msi']) and
                post['mask'] == data['pre']['dc']['mask'] and
                post['pattern'] == data['pre']['dc']['pattern'],
                'stale guest MSI mapping after BOSC DWC restoration')
    else:
        require(data['post']['msi'] and all((p['hpa'] - imsic) % 0x8000 == 0 and
                    imsic <= p['hpa'] < imsic + 16 * 0x8000 for p in data['post']['msi']),
                'stale guest MSI mapping after restoration')
    return targets


def check_trace(text, data, targets):
    require('riscv_iommu_flt' not in text, 'native IOMMU reported a transaction fault')
    msi = [(int(a, 16), int(b, 16)) for a, b in re.findall(
        r'riscv_iommu_msi .*?: translate 0001:00\.0 MSI 0x([0-9a-f]+) -> 0x([0-9a-f]+)', text)]
    dma = [(direction, int(a, 16), int(b, 16)) for direction, a, b in re.findall(
        r'riscv_iommu_dma .*?: translate 0001:00\.0 #0 (RO|WR|RW) 0x([0-9a-f]+) -> 0x([0-9a-f]+)', text)]
    cursor, counts = 0, []
    for phase, target in zip(data['phases'], targets):
        require((0x3b000000, target) in msi[cursor:], 'missing/incorrect MSI remap transaction')
        cursor = msi.index((0x3b000000, target), cursor) + 1
        pages = {(p['gpa'], p['hpa']) for p in phase['snapshot']['dma']}
        hits = {d: len(pages & {(a, b) for direction, a, b in dma if direction == d})
                for d in ('RO', 'WR')}
        require(len(pages) == 256 and all(n == 256 for n in hits.values()),
                'read/write DMA does not cover all 256 sampled S2 pages')
        counts.append(hits)
    imsic = PLATFORMS[data['machine']][1]
    if data['machine'] == 'kmh':
        require(any(a == b and imsic <= b < imsic + 16 * 0x8000 and (b - imsic) % 0x8000 == 0
                    for a, b in msi[cursor:]), 'no host S-file MSI after VM release')
    return {'dma_matches': counts, 'msi_transactions': len(msi),
            'vs_files': [hex(target) for target in targets], 'iommu_faults': 0}


def check_run(directory, nonce, machine):
    path = directory / 'evidence' / ('vfio-nvme-' + nonce)
    data = json.loads((path / 'lifecycle.json').read_text())
    targets = check_lifecycle(data, machine, nonce)
    result = check_trace((directory / 'iommu.log').read_text(), data, targets)
    return dict(result, status='PASS', nonce=nonce, machine=machine,
                iohgatp=hex(data['phases'][0]['snapshot']['dc']['iohgatp']),
                gscid=(data['phases'][0]['snapshot']['dc']['iohgatp'] >> 44) & 65535)
