# SPDX-License-Identifier: GPL-2.0-or-later
import io
import importlib.util
import copy
import os
from pathlib import Path
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from checks import results, boot_handoff
from common import run_logged, write_json
from selection import impact, changed_paths, select
from pipeline import execute, verify
from report import report
from ltp import pcrypt_compat
from guest.native_iommu import check_lifecycle, check_trace, translate


class NativeIommuCommand(unittest.TestCase):
    def compile_dt(self, source, tmp):
        from common import SOURCE, HERE
        tmp = Path(getattr(tmp, 'name', tmp))
        dtb = Path(tmp) / 'board.dtb'
        pre = subprocess.check_output(['cpp', '-nostdinc', '-undef', '-D__DTS__',
            '-x', 'assembler-with-cpp', '-I', str(SOURCE / 'scripts/dtc/include-prefixes'),
            '-I', str(HERE.parents[2] / 'arch/riscv/boot/dts/bosc'), str(source)])
        subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', str(dtb)],
                       input=pre, capture_output=True, check=True)
        return dtb

    def dt_prop(self, dtb, node, name, value_type='s'):
        return subprocess.run(['fdtget', '-t', value_type, str(dtb), node, name],
                              capture_output=True, text=True)

    def dt_has(self, dtb, node, name):
        output = subprocess.check_output(['fdtget', '-p', str(dtb), node], text=True)
        return name in output.splitlines()

    def test_bosc_compiled_dt_routes(self):
        from common import SOURCE, HERE, read_json
        dts = SOURCE / 'arch/riscv/boot/dts/bosc'
        for route, suffix in [('imsi-rx', ''), ('imsic', '-imsic')]:
            with self.subTest(route=route), tempfile.TemporaryDirectory() as tmp:
                dtb = Path(tmp) / 'board.dtb'
                source = subprocess.check_output(['cpp', '-nostdinc', '-undef', '-D__DTS__',
                    '-x', 'assembler-with-cpp', '-I', str(SOURCE / 'scripts/dtc/include-prefixes'),
                    str(dts / ('kmh-bosc-soc-1die16c-pcie-iommu' + suffix + '.dts'))])
                subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', str(dtb)],
                               input=source, capture_output=True, check=True)
                def prop(node, name):
                    return subprocess.run(['fdtget', '-t', 'x', str(dtb), node, name],
                                          capture_output=True, text=True)
                targets = []
                for port in range(3):
                    node = f'/soc/pci@{0x4f00000000 + port * 0x800000:x}'
                    iommu = f'/soc/iommu@{0x4f80200000 + port * 0x10000:x}'
                    mapping = [int(x, 16) for x in prop(node, 'iommu-map').stdout.split()]
                    self.assertEqual(mapping, [0, int(prop(iommu, 'phandle').stdout, 16), 0, 65536])
                    targets.append(mapping[1])
                    self.assertEqual(prop(node, 'snps,imsi-rx-forward').returncode == 0,
                                     route == 'imsi-rx')
                    self.assertEqual(prop(node, 'msi-parent').returncode == 0, route == 'imsic')
                self.assertEqual(len(set(targets)), 3)
        cases = {c['id']: c for c in read_json(HERE / 'cases.json')['cases']}
        self.assertTrue(cases['bosc-vfio-nvme-s2']['dt'].endswith('-imsic'))
        self.assertFalse(cases['bosc-nvme-3']['dt'].endswith('-imsic'))

    def test_bosc_bypass_disabled_before_nvme_probe(self):
        from common import HERE, read_json
        from runner import command, nvme_buses

        cases = read_json(HERE / 'cases.json')['cases']
        for case in cases:
            with self.subTest(case=case['id']), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                directory = work / 'result'
                directory.mkdir()
                with patch('runner.run_logged'):
                    args = command(work, directory, case, work / 'rootfs.ext4')
                options = args[args.index('-M') + 1].split(',')
                native = bool(case.get('nvme_roots'))
                self.assertEqual('iommu-sys=on' in options, native)
                self.assertEqual('iommu-bypass=off' in options,
                                 native and case['machine'] == 'bosc')
                buses = nvme_buses(case)
                if buses:
                    devices = [args[i + 1] for i, arg in enumerate(args) if arg == '-device']
                    for root, bus in enumerate(buses):
                        self.assertIn(f'nvme,drive=nvme{root},bus={bus},addr=0,serial=LINUXCI{root}',
                                      devices)
                if case['machine'] == 'bosc':
                    self.assertIn('soc-mode=' + case.get('soc_mode', 'single'), options)

    def test_bosc_new_profile_contracts(self):
        from common import SOURCE
        dts = SOURCE / 'arch/riscv/boot/dts/bosc'
        autotest = self.compile_dt(dts / 'kmh-bosc-soc-1die16c-autotest.dts', self.tmp)
        self.assertNotIn('pci@', subprocess.check_output(['fdtget', '-l', str(autotest), '/soc'], text=True))
        for node in ('/pmem@3c0000000', '/pmem@3e0000000',
                     '/reserved-memory/my_reserved_buffer@90000000',
                     '/reserved-memory/region@3c0000000',
                     '/reserved-memory/region@3e0000000'):
            self.assertEqual(self.dt_prop(autotest, node, 'status').stdout.strip(), 'okay')

        imsic = self.compile_dt(dts / 'kmh-bosc-soc-1die1c-pcie.dts', self.tmp)
        root = '/soc/pci@4f00000000'
        interrupts = self.dt_prop(imsic, root, 'interrupts', 'x').stdout.split()
        self.assertEqual([int(value, 16) for value in interrupts], [76, 4, 75, 4])
        self.assertTrue(self.dt_has(imsic, root, 'msi-parent'))
        self.assertFalse(self.dt_has(imsic, root, 'snps,imsi-rx-forward'))

        imsi_rx = self.compile_dt(dts / 'kmh-bosc-soc-1die1c-pcie-imsi-rx.dts', self.tmp)
        self.assertFalse(self.dt_has(imsi_rx, root, 'msi-parent'))
        self.assertTrue(self.dt_has(imsi_rx, root, 'snps,imsi-rx-forward'))

        multi = self.compile_dt(dts / 'kmh-bosc-soc-2die32c.dts', self.tmp)
        self.assertEqual(self.dt_prop(multi, '/memory@880000000', 'numa-node-id', 'i').stdout.strip(), '1')
        for die in range(2):
            for port in range(3):
                address = ((die + 1) << 44) | 0x4f00000000 | port * 0x800000
                self.assertEqual(self.dt_prop(multi, f'/soc/pci@{address:x}', 'status').stdout.strip(),
                                 'disabled')

        dual = self.compile_dt(dts / 'kmh-bosc-soc-2die2c-pcie-die1-die2-imsi-rx.dts', self.tmp)
        for root in ('/soc/pci@104f00000000', '/soc/pci@204f00000000'):
            self.assertTrue(self.dt_has(dual, root, 'snps,imsi-rx-forward'))
            self.assertFalse(self.dt_has(dual, root, 'msi-parent'))

    def test_bosc_autotest_memory_matches_dt(self):
        from common import SOURCE, catalog
        from runner import command

        case = next(c for c in catalog() if c['id'] == 'bosc-autotest-16')
        dtb = self.compile_dt(SOURCE / 'arch/riscv/boot/dts/bosc' /
                              (case['dt'] + '.dts'), self.tmp)
        cells = [int(value, 16) for value in self.dt_prop(
            dtb, '/memory@80000000', 'reg', 'x').stdout.split()]
        self.assertEqual(''.join(f'{value:08x}' for value in cells),
                         case['memory_reg'])
        ranges = [((cells[i] << 32) | cells[i + 1],
                   (cells[i + 2] << 32) | cells[i + 3])
                  for i in range(0, len(cells), 4)]
        self.assertEqual(ranges, [(0x80000000, 0x340000000),
                                  (0x460000000, 0x420000000)])
        work = Path(self.tmp.name)
        args = command(work, work, case, work / 'rootfs.ext4')
        self.assertIn('soc-mode=single', args[args.index('-M') + 1])
        self.assertEqual(args[args.index('-m') + 1], '32G')
        self.assertEqual(args[args.index('-smp') + 1], '16,maxcpus=17')
        ram_end = 0x80000000 + int(args[args.index('-m') + 1][:-1]) * 1024**3
        self.assertEqual(max(start + size for start, size in ranges), ram_end)
        for start, size in ranges:
            self.assertTrue(start + size <= 0x3c0000000 or start >= 0x460000000)

    def test_bosc_numa_follows_soc_description(self):
        from common import SOURCE, catalog
        dts = SOURCE / 'arch/riscv/boot/dts/bosc'
        single = set()
        multi = set()
        for source in sorted(dts.glob('kmh-bosc-soc-*.dts')):
            parent = source
            while True:
                includes = [line.split('"')[1] for line in parent.read_text().splitlines()
                            if line.startswith('#include "kmh-bosc-soc-')]
                self.assertEqual(len(includes), 1, source.name)
                parent = dts / includes[0]
                if parent.suffix == '.dtsi':
                    break
            if parent.name == 'kmh-bosc-soc-singledie.dtsi':
                single.add(source.stem)
            else:
                self.assertEqual(parent.name, 'kmh-bosc-soc-multidie.dtsi')
                multi.add(source.stem)
            with self.subTest(board=source.stem):
                dtb = self.compile_dt(source, self.tmp)
                tree = subprocess.check_output(
                    ['dtc', '-q', '-I', 'dtb', '-O', 'dts', str(dtb)], text=True)
                if source.stem in single:
                    self.assertNotIn('numa-node-id', tree)
                    self.assertNotIn('numa-distance-map-v1', tree)
                    self.assertNotIn('distance-map {', tree)
                else:
                    self.assertIn('numa-distance-map-v1', tree)
                    self.assertEqual(self.dt_prop(dtb, '/cpus/cpu@0',
                                                 'numa-node-id', 'i').stdout.strip(), '0')
                    self.assertEqual(self.dt_prop(dtb, '/memory@80000000',
                                                 'numa-node-id', 'i').stdout.strip(), '0')
        self.assertIn('kmh-bosc-soc-1die1c-pcie-die1', multi)
        if (dts / 'kmh-bosc-soc-1die16c-litmus.dts').exists():
            self.assertIn('kmh-bosc-soc-1die16c-litmus', multi)
        for case in catalog():
            if case['dt'] in single and case['group'] != 'native-iommu':
                self.assertIn('single-die-topology', case['tests'])
                self.assertNotIn('numa-topology', case['tests'])
                self.assertNotIn('numa_nodes', case)

    def test_bosc_hardware_irq_and_pldm_contracts(self):
        from common import SOURCE
        dts = SOURCE / 'arch/riscv/boot/dts/bosc'
        for source in sorted(dts.glob('kmh-bosc-soc-*.dts')):
            with self.subTest(board=source.stem):
                dtb = self.compile_dt(source, self.tmp)
                def values(node, name):
                    result = self.dt_prop(dtb, node, name, 'x')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    return [int(v, 16) for v in result.stdout.split()]
                nodes = subprocess.check_output(
                    ['fdtget', '-l', str(dtb), '/soc'], text=True).splitlines()
                for node in nodes:
                    path = '/soc/' + node
                    if node.startswith('pci@'):
                        reg = values(path, 'reg')
                        address = (reg[0] << 32) | reg[1]
                        port = ((address & ((1 << 44)-1)) - 0x4f00000000) // 0x800000
                        self.assertIn(port, (0, 1, 2))
                        self.assertEqual(self.dt_prop(dtb, path, 'compatible').stdout.strip(),
                                         'bosc,kmh-bosc-soc-pcie')
                        self.assertEqual(values(path, 'interrupts'), [76+6*port, 4, 75+6*port, 4])
                        mapping = values(path, 'interrupt-map')
                        parent = values(path, 'interrupt-parent')[0]
                        self.assertEqual(len(mapping) % 7, 0)
                        self.assertGreater(len(mapping), 0)
                        for i in range(0, len(mapping), 7):
                            self.assertEqual(mapping[i+4:i+7], [parent, 76+6*port, 4])
                        if self.dt_has(dtb, path, 'snps,imsi-rx-forward'):
                            self.assertFalse(self.dt_has(dtb, path, 'msi-parent'))
                            self.assertFalse(self.dt_has(dtb, path, 'msi-map'))
                        else:
                            self.assertTrue(self.dt_has(dtb, path, 'msi-parent'))
                    elif node.startswith('serial@'):
                        self.assertEqual(values(path, 'interrupts'), [32, 4])
                    elif node.startswith('dma-controller@'):
                        self.assertEqual(values(path, 'interrupts'), [40, 4])
                    elif node.startswith('iommu@'):
                        self.assertEqual(values(path, 'interrupts'), [70, 4])
                reserved = subprocess.check_output(
                    ['fdtget', '-l', str(dtb), '/reserved-memory'], text=True).splitlines()
                for node in ('einj@87000000', 'erst@87003000', 'error-log@87004000'):
                    self.assertNotIn(node, reserved)
                if source.stem.endswith('-pldm'):
                    self.assertEqual(values('/cpus', 'timebase-frequency'), [100000000])
                    for node in nodes:
                        if node.startswith('serial@') and self.dt_prop(
                                dtb, '/soc/'+node, 'status').stdout.strip() == 'okay':
                            self.assertEqual(values('/soc/'+node, 'clock-frequency'), [200000000])
                            self.assertEqual(values('/soc/'+node, 'current-speed'), [12500000])
                            self.assertEqual(values('/soc/'+node, 'reg-shift'), [2])

    def test_bosc_autotest_defaults_disabled(self):
        from common import SOURCE
        dts = SOURCE / 'arch/riscv/boot/dts/bosc'
        paths = ('/pmem@3c0000000', '/pmem@3e0000000',
                 '/reserved-memory/my_reserved_buffer@90000000',
                 '/reserved-memory/region@3c0000000',
                 '/reserved-memory/region@3e0000000')
        for mode in ('single', 'multi'):
            with self.subTest(mode=mode):
                src = Path(self.tmp.name) / 'base.dts'
                src.write_text(f'/dts-v1/;\n#include "kmh-bosc-soc-{mode}die.dtsi"\n')
                dtb = self.compile_dt(src, self.tmp)
                for node in paths:
                    self.assertEqual(self.dt_prop(dtb, node, 'status').stdout.strip(), 'disabled')
                for node in paths[-2:]:
                    self.assertTrue(self.dt_has(dtb, node, 'no-map'))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_bosc_multi_and_pcie_layout(self):
        from common import HERE, read_json
        from runner import command

        cases = {c['id']: c for c in read_json(HERE / 'cases.json')['cases']}
        for case_id in ('bosc-boot-2die32', 'bosc-pcie-2die-2', 'bosc-pcie-die1-imsic'):
            case = cases[case_id]
            with self.subTest(case=case_id), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                directory = work / 'result'
                directory.mkdir()
                with patch('runner.run_logged'):
                    args = command(work, directory, case, work / 'rootfs.ext4')
                options = args[args.index('-M') + 1].split(',')
                self.assertIn('soc-mode=multi', options)
                self.assertIn('die-mask=' + case['die_mask'], options)
                self.assertIn('core-mask=' + case['core_mask'], options)
                self.assertEqual(args[args.index('-m') + 1], '64G')
                self.assertEqual(args[args.index('-smp') + 1], '64,maxcpus=68')

    def test_multi_die_bypass_rejects_direct_imsic(self):
        from common import catalog
        from runner import command
        case = next(c.copy() for c in catalog() if c['id'] == 'bosc-pcie-2die-2')
        case['pcie_msi'] = 'imsic'
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'multi-die PCIe bypass requires iMSI-RX'):
                command(Path(tmp), Path(tmp), case, Path(tmp) / 'rootfs.ext4')


class NativeVfioEvidence(unittest.TestCase):
    def fixture(self):
        iohgatp = (8 << 60) | (7 << 44) | 0x90000
        phases = []
        trace = []
        for cpu in range(2):
            pages = [{'gpa': 0x90000000 + cpu * 0x100000 + i * 4096,
                      'hpa': 0x200000000 + cpu * 0x100000 + i * 4096} for i in range(256)]
            hpa = 0x3b001000 + cpu * 0x8000
            phases.append({'cpu': cpu, 'affinity': [cpu], 'guest': {
                'nonce': 'test', 'phase': cpu, 'serial': 'LINUXCI0', 'bytes': 1048576,
                'sha256': 'a', 'read_sha256': 'a', 'irq_before': 1, 'irq_after': 3,
                'gpas': [p['gpa'] for p in pages]}, 'snapshot': {
                'machine': 'kmh', 'did': 256,
                'dc': {'tc': 1, 'iohgatp': iohgatp, 'fsc': 0, 'msiptp': 1 << 60,
                       'pattern': 0x3b000}, 'msi': [{'index': 0, 'hpa': hpa}], 'dma': pages}})
            trace.append(f'riscv_iommu_msi iommu0: translate 0001:00.0 MSI 0x3b000000 -> {hpa:#x}')
            for d in ('RO', 'WR'):
                for page in pages:
                    trace.append(f'riscv_iommu_dma iommu0: translate 0001:00.0 #0 {d} '
                                 f'{page["gpa"]:#x} -> {page["hpa"]:#x}')
        trace.append('riscv_iommu_dma iommu0: translate 0001:00.0 #0 WR 0x3b000000 -> 0x3b000000')
        host = {'machine': 'kmh', 'did': 256,
                'dc': {'tc': 1, 'iohgatp': 0, 'fsc': 8 << 60, 'msiptp': 0x10181e},
                'msi': [], 'host_msi': [{'iova': 0x3b000000, 'hpa': 0x3b000000}]}
        return {'nonce': 'test', 'machine': 'kmh', 'bdf': '0000:01:00.0', 'serial': 'LINUXCI0',
                'restored': True, 'unsafe_interrupts': 'N', 'phases': phases,
                'post_io': {'bytes': 1048576, 'sha256': 'a', 'read_sha256': 'a',
                            'irq_before': 1, 'irq_after': 3},
                'host_readback': ['a', 'a'], 'released': {'dc': {'tc': 0, 'iohgatp': 0}},
                'pre': copy.deepcopy(host), 'post': host}, '\n'.join(trace)

    def test_native_s2_requires_remap_migration_and_release(self):
        data, trace = self.fixture()
        targets = check_lifecycle(data, 'kmh', 'test')
        self.assertEqual(check_trace(trace, data, targets)['iommu_faults'], 0)
        mutations = [
            lambda d: d.update(restored=False),
            lambda d: d.update(unsafe_interrupts='Y'),
            lambda d: d.update(nonce='stale'),
            lambda d: d['phases'][0]['snapshot']['dc'].update(iohgatp=0),
            lambda d: d['phases'][0]['snapshot']['dc'].update(fsc=8 << 60),
            lambda d: d['phases'][0]['snapshot']['msi'][0].update(hpa=0x3b000000),
            lambda d: d['phases'][1]['snapshot']['msi'][0].update(hpa=0x3b001000),
            lambda d: d['phases'][1].update(affinity=[0]),
            lambda d: d['phases'][0]['snapshot']['dma'][0].update(hpa=0x90000000),
            lambda d: d['phases'][0]['guest'].update(irq_after=1),
            lambda d: d['phases'][0]['guest'].update(read_sha256='bad'),
            lambda d: d.update(host_readback=['bad', 'a']),
            lambda d: d['post_io'].update(irq_after=1),
            lambda d: d['released']['dc'].update(tc=1, iohgatp=8 << 60),
            lambda d: d['pre']['dc'].update(msiptp=(1 << 60) | 0x10181e),
            lambda d: d['post']['dc'].update(msiptp=(1 << 60) | 0x10181e),
            lambda d: d['released']['dc'].update(tc=1, msiptp=1 << 60),
            lambda d: d['post']['host_msi'][0].update(hpa=0x3b001000),
            lambda d: d['post'].update(host_msi=[]),
            lambda d: d['pre']['dc'].update(iohgatp=8 << 60),
            lambda d: d['post']['dc'].update(fsc=0),
            lambda d: d['phases'][0]['snapshot']['dc'].update(msiptp=0),
            lambda d: d['phases'].pop(),
        ]
        for mutate in mutations:
            broken = copy.deepcopy(data)
            mutate(broken)
            with self.subTest(mutation=mutate), self.assertRaises(ValueError):
                check_lifecycle(broken, 'kmh', 'test')
        for broken in (trace.replace('MSI', 'OTHER'), trace.replace(' WR ', ' RO '),
                       trace + '\nriscv_iommu_flt fault',
                       trace.replace('0001:00.0', '0002:00.0'),
                       trace.replace('0x90000000 ->', '0x80000000 ->'),
                       '\n'.join(trace.splitlines()[:-1]),
                       # A host MSI before assignment cannot prove restoration.
                       '\n'.join([trace.splitlines()[-1]] + trace.splitlines()[:-1]),
                       trace.replace('#0 WR 0x3b000000', 'MSI 0x3b000000')):
            with self.subTest(trace=broken), self.assertRaises(ValueError):
                check_trace(broken, data, targets)

    def test_s2_walk_and_invalid_pte(self):
        root, l1, l0 = 0x90000000, 0x90004000, 0x90005000
        table = {root + 2 * 8: (l1 >> 2) | 1,
                 l1: (l0 >> 2) | 1, l0 + 8: (0x200001000 >> 2) | 0xc7}
        self.assertEqual(translate(table.__getitem__, (8 << 60) | (root >> 12), 0x80001234),
                         0x200001234)
        table[l0 + 8] = 0
        with self.assertRaises(ValueError):
            translate(table.__getitem__, (8 << 60) | (root >> 12), 0x80001234)
        self.assertIn('native-iommu', impact(['arch/riscv/kvm/aia_imsic.c']))

    def test_host_s1_walk(self):
        # S1 roots need only 4-KiB alignment; IMSIC pages must be writable.
        root, l1, l0 = 0x90001000, 0x90002000, 0x90003000
        address = 0x3b018000
        table = {root: (l1 >> 2) | 1,
                 l1 + ((address >> 21) & 511) * 8: (l0 >> 2) | 1,
                 l0 + ((address >> 12) & 511) * 8: (address >> 2) | 0xc7}
        atp = (8 << 60) | (root >> 12)
        self.assertEqual(translate(table.__getitem__, atp, address, stage2=False), address)
        table[l0 + ((address >> 12) & 511) * 8] &= ~4
        with self.assertRaisesRegex(ValueError, 'permission'):
            translate(table.__getitem__, atp, address, stage2=False)

    def test_bosc_imsic_restoration(self):
        data, trace = self.fixture()
        data['machine'] = 'bosc'
        host_dc = {'mask': 0x30000007f, 'pattern': 0x1d000}
        for name in ('pre', 'post'):
            data[name]['machine'] = 'bosc'
            data[name]['dc'].update(host_dc)
            data[name]['host_msi'] = [{'iova': 0x1d000000, 'hpa': 0x1d000000}]
        for cpu, phase in enumerate(data['phases']):
            phase['snapshot']['machine'] = 'bosc'
            phase['snapshot']['msi'][0]['hpa'] = 0x1d001000 + cpu * 0x8000
        trace = trace.replace('-> 0x3b001000', '-> 0x1d001000').replace(
                '-> 0x3b009000', '-> 0x1d009000').replace(
                'WR 0x3b000000 -> 0x3b000000', 'WR 0x1d000000 -> 0x1d000000')
        targets = check_lifecycle(data, 'bosc', 'test')
        self.assertEqual(check_trace(trace, data, targets)['iommu_faults'], 0)
        for target in (0x1d001000, 0x82401000):
            bad = copy.deepcopy(data)
            bad['post']['host_msi'][0]['hpa'] = target
            with self.assertRaises(ValueError):
                check_lifecycle(bad, 'bosc', 'test')
        data['post']['host_msi'] = []
        with self.assertRaises(ValueError):
            check_lifecycle(data, 'bosc', 'test')


class Protocol(unittest.TestCase):
    case = {'id': 'unit', 'tests': ['boot', 'mm']}
    nonce = 'abcdef'

    def log(self):
        return '\nCI_BEGIN abcdef unit\nCI_RESULT abcdef boot 0\nCI_RESULT abcdef mm 0\nCI_END abcdef unit 0\n'

    def test_valid(self):
        self.assertEqual(len(results(self.log(), self.nonce, self.case)), 2)

    def test_native_nvme_rejects_faults_even_if_io_completes(self):
        case = dict(self.case, nvme_roots=1)
        results(self.log() + 'Kernel command line: nvme.admin_timeout=3', self.nonce, case)
        for message in ('riscv,iommu 4f80200000.iommu: Fault 15 devid: 0x100',
                        'nvme nvme1: I/O tag 0 QID 0 timeout, disable controller',
                        'nvme nvme2: Identify Controller failed (-4)'):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, 'native IOMMU/NVMe'):
                results(self.log() + message, self.nonce, case)

    def test_profile_scripts_require_evidence(self):
        case = dict(self.case, tests=['boot', 'numa-topology'], numa_nodes=2,
                    numa_cpu_lists=['0', '1'])
        log = ('\nCI_BEGIN abcdef unit\nCI_RESULT abcdef boot 0\n'
               'NUMA_ONLINE=0-1 CPUs=0|1\nCI_RESULT abcdef numa-topology 0\n'
               'CI_END abcdef unit 0\n')
        self.assertEqual(len(results(log, self.nonce, case)), 2)
        with self.assertRaisesRegex(ValueError, 'NUMA topology evidence'):
            results(log.replace('NUMA_ONLINE=0-1 CPUs=0|1\n', ''), self.nonce, case)

        case = dict(self.case, cpus=1, tests=['boot', 'single-die-topology'])
        marker = 'SINGLE_DIE_DT numa=absent distance_map=absent CPUs=0'
        log = ('\nCI_BEGIN abcdef unit\nCI_RESULT abcdef boot 0\n'
               f'{marker}\nCI_RESULT abcdef single-die-topology 0\n'
               'CI_END abcdef unit 0\n')
        self.assertEqual(len(results(log, self.nonce, case)), 2)
        for bad in (log.replace(marker, ''), log.replace('numa=absent', 'numa=present'),
                    log.replace('CPUs=0', 'CPUs=0-15'),
                    log.replace(marker, marker + '\n' + marker)):
            with self.assertRaisesRegex(ValueError, 'single-die DT topology evidence'):
                results(bad, self.nonce, case)

        case = dict(self.case, tests=['boot', 'pcie-nvme'], pcie_msi='imsic',
                    nvme_buses=['pcie-d0-p0'])
        log = ('\nCI_BEGIN abcdef unit\nCI_RESULT abcdef boot 0\n'
               'PCIE_NVME LINUXCI0 bus=pcie-d0-p0 bdf=0000:01:00.0 numa=0 route=imsic '
               f'bytes=1048576 sha256={"a"*64} read_sha256={"a"*64} irq_before=10 irq_after=11\n'
               ' CPU0\nCI_RESULT abcdef pcie-nvme 0\nCI_END abcdef unit 0\n')
        self.assertEqual(len(results(log, self.nonce, case)), 2)
        self.assertEqual(len(results(log.replace('numa=0', 'numa=-1'), self.nonce, case)), 2)
        with self.assertRaisesRegex(ValueError, 'PCIe NVMe evidence'):
            results(log.replace('PCIE_NVME LINUXCI0', 'NVME LINUXCI0'), self.nonce, case)
        for old, new in (('LINUXCI0', 'LINUXCI1'), ('bdf=0000:', 'bdf=0003:'),
                         ('route=imsic', 'route=imsi-rx'), ('bytes=1048576', 'bytes=4096'),
                         ('read_sha256=' + 'a'*64, 'read_sha256=' + 'b'*64),
                         ('irq_after=11', 'irq_after=10')):
            with self.subTest(field=old), self.assertRaises(ValueError):
                results(log.replace(old, new), self.nonce, case)
        with self.assertRaisesRegex(ValueError, 'native IOMMU/NVMe error'):
            results(log + 'nvme nvme0: I/O tag 0 QID 0 timeout\n', self.nonce, case)

    def test_dual_die_pcie_requires_independent_endpoint_evidence(self):
        case = dict(self.case, tests=['boot', 'pcie-nvme'], pcie_msi='imsi-rx',
                    numa_nodes=2, nvme_buses=['pcie-d0-p0', 'pcie-d1-p0'])
        proofs = []
        for index in (0, 1):
            proofs.append(
                f'PCIE_NVME LINUXCI{index} bus=pcie-d{index}-p0 '
                f'bdf={index*3:04x}:01:00.0 numa={index} route=imsi-rx '
                f'bytes=1048576 sha256={"a"*64} read_sha256={"a"*64} '
                'irq_before=10 irq_after=11')
        def log(rows):
            return ('\nCI_BEGIN abcdef unit\nCI_RESULT abcdef boot 0\n' +
                    '\n'.join(rows) + '\nCI_RESULT abcdef pcie-nvme 0\n'
                    'CI_END abcdef unit 0\n')
        results(log(proofs), self.nonce, case)
        results(log(list(reversed(proofs))), self.nonce, case)
        for broken in ([proofs[0], proofs[0]], proofs[:1],
                       [proofs[0], proofs[1].replace('numa=1', 'numa=0')],
                       [proofs[0], proofs[1].replace('pcie-d1-p0', 'pcie-d0-p0')],
                       [proofs[0], proofs[1].replace('bdf=0003:', 'bdf=0000:')]):
            with self.subTest(proofs=broken), self.assertRaises(ValueError):
                results(log(broken), self.nonce, case)

    def test_printk_interleaves_nonce(self):
        text = self.log().replace('CI_RESULT abcdef mm 0',
            'CI_RESULT abc[    3.605999] EXT4-fs (vda): mounted\ndef mm 0')
        self.assertEqual(len(results(text, self.nonce, self.case)), 2)
        with self.assertRaises(ValueError):
            results(text.replace('EXT4-fs (vda): mounted', 'Kernel panic'), self.nonce, self.case)
        with self.assertRaises(ValueError):
            results(text.replace('EXT4-fs (vda): mounted', 'WARNING: lockdep'), self.nonce, self.case)

    def test_echo_only(self):
        with self.assertRaises(ValueError):
            results("echo 'CI_BEGIN abcdef unit'\necho 'CI_END abcdef unit 0'\n", self.nonce, self.case)

    def test_child_nonzero(self):
        with self.assertRaises(ValueError):
            results(self.log().replace('mm 0', 'mm 1'), self.nonce, self.case)

    def test_missing_child(self):
        with self.assertRaises(ValueError):
            results(self.log().replace('CI_RESULT abcdef mm 0\n', ''), self.nonce, self.case)

    def test_stale_nonce(self):
        with self.assertRaises(ValueError):
            results(self.log(), 'stale', self.case)

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            results(self.log() * 2, self.nonce, self.case)

    def test_tap_failure(self):
        with self.assertRaises(ValueError):
            results(self.log().replace('CI_RESULT abcdef mm 0', 'not ok 1 bad\nCI_RESULT abcdef mm 0'), self.nonce, self.case)

    def test_fatal_after_success(self):
        with self.assertRaises(ValueError):
            results(self.log() + 'Kernel panic', self.nonce, self.case)

    def test_unfulfilled_kvm_cpu_option(self):
        with self.assertRaisesRegex(ValueError, 'KVM cannot disable extension'):
            results(self.log() + 'qemu-system-riscv64: warning: KVM cannot disable extension sstc\n',
                    self.nonce, self.case)

    def test_skip_is_not_pass(self):
        with self.assertRaises(ValueError):
            results(self.log().replace('mm 0', 'mm 4'), self.nonce, self.case)

    def test_skip_cannot_hide_failure(self):
        with self.assertRaises(ValueError):
            results(self.log().replace('CI_RESULT abcdef mm 0',
                    'ok 1 # SKIP unavailable\nCI_RESULT abcdef mm 1'), self.nonce, self.case)

    def test_partial_is_visible(self):
        rows = results(self.log().replace('CI_RESULT abcdef mm 0',
                       'ok 1 # SKIP unavailable\nCI_RESULT abcdef mm 0'), self.nonce, self.case)
        self.assertEqual(rows[1]['status'], 'PASS_WITH_SKIPS')

    def test_precise_ltp_skip(self):
        case = {'id': 'unit', 'tests': ['ltp-af_alg02'],
                'allowed_skips': {'ltp-af_alg02': ['removed salsa20']}}
        log = ('\nCI_BEGIN abcdef unit\nTCONF: removed salsa20\nSummary:\n'
               'passed 0\nfailed 0\nbroken 0\nskipped 1\nwarnings 0\n'
               'CI_RESULT abcdef ltp-af_alg02 32\nCI_END abcdef unit 0\n')
        self.assertEqual(results(log, self.nonce, case)[0]['status'], 'SKIP')
        with self.assertRaises(ValueError):
            results(log.replace('removed salsa20', 'missing aes'), self.nonce, case)
        with self.assertRaises(ValueError):
            results(log.replace('failed 0', 'failed 1'), self.nonce, case)

    def test_capability_skip_requires_exact_evidence(self):
        reason = 'M-mode IMSIC CSR emulation unavailable'
        case = {'id': 'unit', 'tests': ['inner-mmode'],
                'capability_skips': {'inner-mmode': reason}}
        marker = f'CI_SKIP abcdef inner-mmode {reason}\n'
        log = ('\nCI_BEGIN abcdef unit\n' + marker +
               'CI_RESULT abcdef inner-mmode 4\nCI_END abcdef unit 0\n')
        self.assertEqual(results(log, self.nonce, case)[0]['status'], 'SKIP')
        for invalid in (log.replace(marker, ''), log.replace(marker, marker * 2),
                        log.replace('CI_SKIP abcdef', 'CI_SKIP stale'),
                        log.replace(reason, 'missing /dev/kvm'),
                        log.replace('inner-mmode 4', 'inner-mmode 1'),
                        log.replace('inner-mmode 4', 'inner-mmode 124'),
                        log + 'sbi_trap_error: hart0: mcause=2\n',
                        log.replace(marker, marker + 'not ok 1 broken\n')):
            with self.subTest(log=invalid), self.assertRaises(ValueError):
                results(invalid, self.nonce, case)

    def test_tap_plan_skip_is_visible(self):
        log = self.log().replace('CI_RESULT abcdef mm 0',
                                '1..0 # SKIP ISA unavailable\nCI_RESULT abcdef mm 0')
        self.assertEqual(results(log, self.nonce, self.case)[1]['status'], 'PASS_WITH_SKIPS')



class VideoProtocol(unittest.TestCase):
    def abc_log(self):
        from guest.video_check import FAULTS, SCENARIOS, SUITE
        lines = []
        for index, (fmt, width, height) in enumerate(SCENARIOS):
            if index == 4:
                lines += [f'ABC_FAULT_PASS case={name} {fields}'
                          for name, fields in FAULTS.items()]
                lines.append('ABC_FAULT_PASS case=RX-no-buffer TX_backpressure=pass '
                             'accepted_before_block=6 images=7')
            if fmt == 'VP8':
                lines += ['ABC_EARLY_A_PASS B_queued=0 input_DQBUF=done',
                          'ABC_ENCODER_PASS binder_fd_identity=pass independent_A_B=pass']
            else:
                lines.append('ABC_PASSTHROUGH_PASS binder_fd_identity=pass independent_A_B=pass')
            lines.append('ABC_TX_PASS binder_fd_identity=pass ownership=pass')
            size = width * height * 2 if fmt == 'YUYV' else width * height * 3 // 2
            lines += [f'ABC_RX session={index + 1} frame={frame} C={frame % 3} '
                      f'bytesused={size} pixel=pass' for frame in range(64)]
            lines.append(f'ABC_LINUX_CASE_PASS format={fmt} width={width} height={height} '
                         'frames=64 pools=3+3+3 processes=3 binder_hops=2 pixel_id=pass '
                         'PSNR_Y=40 PSNR_U=40 PSNR_V=40 submitted=64 received=64')
        lines += ['ABC_RESTART_PASS after=encoder-cancel,RX-unbind,TX-reset,decode-failure',
                  SUITE, 'VIDEO_CI_PASS video-abc']
        return '\n'.join(lines) + '\n'

    def test_complete_video_protocol(self):
        output = {
            'video-image': 'ABC_IMAGE_UNIT_PASS sizes=2 frames=128 planes=3 negative_checks=pass\n',
            'video-metadata': 'ABC_METADATA_UNIT_PASS formats=3 resolutions=2 bounds=pass\n',
            'video-encoder': ''.join(
                f'V10_LINUX_ENCODER_SMOKE_PASS width={w} height={h} frames=64 pools=3+3 '
                'bytes=12345 early_a=pass\n' for w, h in ((320, 240), (640, 480))) +
                'V10_ENCODER_SMOKE_SUITE_PASS note=not-ABC-image-acceptance\n',
        }
        output = {name: text + f'VIDEO_CI_PASS {name}\n' for name, text in output.items()}
        output['video-abc'] = self.abc_log()
        case = {'id': 'video', 'tests': ['boot', *output]}
        log = '\nCI_BEGIN n video\nCI_RESULT n boot 0\n'
        for name, text in output.items():
            log += text + f'CI_RESULT n {name} 0\n'
        log += 'CI_END n video 0\n'
        rows = results(log, 'n', case)
        self.assertTrue(all(row['status'] == 'PASS' for row in rows))
        self.assertEqual(rows[-1]['video']['pixel_frames'], 320)
        for name in output:
            with self.subTest(name=name), self.assertRaises(ValueError):
                results(log.replace(f'VIDEO_CI_PASS {name}\n', ''), 'n', case)
        for rc in (1, 4, 124, 137):
            with self.subTest(rc=rc), self.assertRaises(ValueError):
                results(log.replace('CI_RESULT n video-abc 0', f'CI_RESULT n video-abc {rc}'),
                        'n', case)

    def test_rejects_incomplete_video_pixels_and_ownership(self):
        from guest.video_check import check, SUITE
        good = self.abc_log()
        frame = 'ABC_RX session=1 frame=0 C=0 bytesused=115200 pixel=pass\n'
        faults = 'ABC_FAULT_PASS case=TX-reset RX_error=visible rebind=pass\n'
        bad_logs = {
            'only-summary': SUITE + '\nVIDEO_CI_PASS video-abc\n',
            'missing-frame': good.replace(frame, ''),
            'duplicate-frame': good.replace(frame, frame * 2),
            'wrong-frame': good.replace(frame, frame.replace('frame=0 ', 'frame=1 ')),
            'mixed-session': good.replace(frame, frame.replace('session=1', 'session=9')),
            'wrong-size': good.replace(frame, frame.replace('115200', '153600')),
            'pool-range': good.replace(frame, frame.replace('C=0', 'C=3')),
            'wrong-order': good.replace('format=VP8 width=320 height=240',
                                       'format=VP8 width=640 height=480', 1),
            'poor-plane': good.replace('PSNR_U=40', 'PSNR_U=34.9'),
            'nan-plane': good.replace('PSNR_U=40', 'PSNR_U=nan'),
            'missing-Binder': good.replace('ABC_TX_PASS binder_fd_identity=pass ownership=pass\n', '', 1),
            'missing-early-A': good.replace('ABC_EARLY_A_PASS B_queued=0 input_DQBUF=done\n', '', 1),
            'missing-fault': good.replace(faults, ''),
            'duplicate-fault': good.replace(faults, faults * 2),
            'unbounded-queue': good.replace('accepted_before_block=6', 'accepted_before_block=12'),
            'missing-drain': good.replace('images=7', 'images=6'),
            'socket-only': 'ABC_LINUX_SUITE_PASS scope=socket-fault-only\nVIDEO_CI_PASS video-abc\n',
            'late-frame': good + frame,
            'duplicate-suite': good + SUITE + '\n',
            'failure-after-pass': good + 'ABC_FAIL operation=late-DMA\n',
        }
        for reason, text in bad_logs.items():
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                check('video-abc', text)

    def test_video_command_and_repository_dtb(self):
        from common import SOURCE, catalog
        from runner import command
        case = next(case for case in catalog() if case['id'] == 'kmh-video-abc-2')
        with tempfile.TemporaryDirectory() as tmp:
            args = command(Path(tmp), Path(tmp), case, Path(tmp) / 'rootfs')
            machine = args[args.index('-M') + 1]
            self.assertIn('generated-dtb=off,autotest-dtb=off', machine)
            self.assertIn('my-virtio-devices=video,,video-tx,,video-enc,,video-rx', machine)
            self.assertIn('my-virtio-video=on,my-virtio-video-backend=linux-ci-video', machine)
            self.assertNotIn('my-virtio-video-tx=on', machine)
            self.assertNotIn('my-virtio-video-rx=on', machine)
            self.assertEqual(args[args.index('-object') + 1], 'bosc-video-loopback,id=linux-ci-video')
            helper = NativeIommuCommand()
            dtb = helper.compile_dt(SOURCE / 'arch/riscv/boot/dts/bosc' / (case['dt'] + '.dts'), tmp)
            for i, role in enumerate(('source', 'tx', 'encoder', 'loopback-rx')):
                self.assertEqual(helper.dt_prop(dtb, f'/soc/virtio{i}@{0x310a0000 + i * 4096:x}',
                                                'bosc,video-endpoint').stdout.strip(), role)
            for address, size in (('3c0000000', '20000000'), ('3e0000000', '80000000')):
                expected = f'3 {address[1:]} 0 {size}'
                for node in (f'/pmem@{address}', f'/reserved-memory/region@{address}'):
                    self.assertEqual(helper.dt_prop(dtb, node, 'reg', 'x').stdout.strip(), expected)
            self.assertEqual(helper.dt_prop(dtb, '/memory@80000000', 'reg', 'x').stdout.strip(),
                             '0 80000000 3 40000000')
            self.assertNotIn('abc.socket=', helper.dt_prop(dtb, '/chosen', 'bootargs').stdout)

    def test_video_impact_selection(self):
        from common import catalog
        for path in ('drivers/media/virtio/virtio_video_transport.c',
                     'include/uapi/linux/virtio_video.h',
                     'tools/testing/selftests/media_tests/video_abc_loopback.c',
                     'arch/riscv/boot/dts/bosc/kmh-v2-2core-video-abc.dts'):
            with self.subTest(path=path):
                self.assertEqual(impact([path]), {'boot', 'video'})
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true'}, clear=True), \
             patch('selection.changed_paths', return_value=['drivers/media/virtio/virtio_video_v4l2.c']):
            data = select(Path(tmp), base='base')
        self.assertEqual(set(data['selected']), {'kmh-boot-1', 'kmh-boot-16',
                                               'bosc-boot-1', 'bosc-boot-16', 'kmh-video-abc-2'})
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'LINUX_CI_ONLY': 'video'}, clear=True):
            data = select(Path(tmp))
        self.assertEqual(data['selected'], ['kmh-video-abc-2'])
        self.assertEqual(next(case for case in catalog() if case['id'] == 'kmh-video-abc-2')['tier'], 'mr')


class BinderProtocol(unittest.TestCase):
    def tap(self, name):
        from checks import BINDER_TESTS
        tests = BINDER_TESTS[name]
        return ('TAP version 13\n' + f'1..{len(tests)}\n' +
                ''.join(f'ok {i + 1} {test}\n' for i, test in enumerate(tests)) +
                f'# Totals: pass:{len(tests)} fail:0 xfail:0 xpass:0 skip:0 error:0\n' +
                f'BINDER_CI_PASS {name} tests={len(tests)}\n')

    def log(self, taps=None, rc=0):
        taps = taps or {}
        body = '\nCI_BEGIN abcdef unit\nCI_RESULT abcdef boot 0\n'
        for name in ('binderfs', 'binder-ipc'):
            body += taps.get(name, self.tap(name))
            body += f'CI_RESULT abcdef {name} {rc}\n'
        return body + f'CI_END abcdef unit {int(rc != 0)}\n'

    def test_complete_suites(self):
        case = {'id': 'unit', 'tests': ['boot', 'binderfs', 'binder-ipc']}
        rows = results(self.log(), 'abcdef', case)
        self.assertEqual([row['status'] for row in rows], ['PASS'] * 3)
        self.assertEqual([len(row['tap_tests']) for row in rows[1:]], [3, 8])

    def test_binder_requires_complete_named_tap(self):
        from checks import BINDER_TESTS
        case = {'id': 'unit', 'tests': ['boot', 'binderfs', 'binder-ipc']}
        for name, names in BINDER_TESTS.items():
            good = self.tap(name)
            first = f'ok 1 {names[0]}\n'
            marker = f'BINDER_CI_PASS {name} tests={len(names)}\n'
            invalid = {
                'empty': '',
                'skip': good.replace(first, first.rstrip() + ' # SKIP missing\n'),
                'failure': good.replace(first, 'not ' + first),
                'missing': good.replace(first, ''),
                'duplicate': good.replace(first, first * 2),
                'wrong-name': good.replace(names[0], 'unrelated.test'),
                'wrong-number': good.replace(first, first.replace('ok 1 ', 'ok 2 ')),
                'no-plan': good.replace(f'1..{len(names)}\n', ''),
                'wrong-plan': good.replace(f'1..{len(names)}\n', '1..0 # SKIP unavailable\n'),
                'duplicate-plan': good + f'1..{len(names)}\n',
                'missing-marker': good.replace(marker, ''),
                'duplicate-marker': good + marker,
                'bad-summary': good.replace('skip:0', 'skip:1'),
                'no-summary': '\n'.join(line for line in good.splitlines()
                                        if not line.startswith('# Totals:')) + '\n',
                'bailout': good + 'Bail out! child unavailable\n',
            }
            for reason, tap in invalid.items():
                with self.subTest(suite=name, reason=reason), self.assertRaises(ValueError):
                    results(self.log({name: tap}), 'abcdef', case)

    def test_nonzero_exit_is_failure_even_with_complete_tap(self):
        case = {'id': 'unit', 'tests': ['boot', 'binderfs', 'binder-ipc']}
        for rc in (1, 4, 124, 137):
            with self.subTest(rc=rc), self.assertRaises(ValueError):
                results(self.log(rc=rc), 'abcdef', case)

    def test_binder_impact_and_group_selection(self):
        for path in ('drivers/android/binder.c', 'drivers/android/binder_alloc.c',
                     'include/uapi/linux/android/binder.h',
                     'tools/testing/selftests/filesystems/binderfs/binder_ipc_test.c'):
            with self.subTest(path=path):
                self.assertEqual(impact([path]), {'boot', 'binder'})
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true'}, clear=True), \
             patch('selection.changed_paths', return_value=['drivers/android/binder.c']):
            data = select(Path(tmp), base='base')
        self.assertEqual(set(data['selected']), {'kmh-boot-1', 'kmh-boot-16',
                                               'bosc-boot-1', 'bosc-boot-16', 'kmh-binder-2'})
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'LINUX_CI_ONLY': 'binder'}, clear=True):
            data = select(Path(tmp))
        self.assertEqual(data['selected'], ['kmh-binder-2'])


class LtpCompatibility(unittest.TestCase):
    def test_exact_algorithm_adaptation(self):
        old = b'pcrypt(authenc(hmac(sha256-generic),cbc(aes-generic)))\0'
        new = b'pcrypt(authenc(hmac(sha256-lib),cbc(aes-generic)))\0'
        binary = b'ELF-prefix\0' + old + b'\x01assertion-code\xff'
        self.assertEqual(pcrypt_compat(binary),
                         b'ELF-prefix\0' + new.ljust(len(old), b'\0') + b'\x01assertion-code\xff')
        for invalid in (b'unknown binary', old * 2, old[:-1]):
            with self.assertRaises(ValueError):
                pcrypt_compat(invalid)


class InnerDispatch(unittest.TestCase):
    def dispatch(self, mode, nonce):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / 'cat').write_text('#!/bin/sh\nprintf "%s\\n" "$CI_TEST_CMDLINE"\n')
            (directory / 'bash').write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            for name in ('cat', 'bash'):
                (directory / name).chmod(0o755)
            script = Path(__file__).parent / 'guest/run.sh'
            return subprocess.run(['/bin/bash', str(script)], text=True, capture_output=True,
                env=dict(os.environ, PATH=str(directory) + ':' + os.environ['PATH'],
                         CI_TEST_CMDLINE=f'ci_inner_mode={mode} ci_inner_nonce={nonce}'))

    def test_generated_guest_dispatch(self):
        for suffix in ('', '-l2', '-vm0', '-vm1'):
            nonce = 'a' * 32 + suffix
            result = self.dispatch('direct', nonce)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ['/opt/inner-test.sh', 'direct', nonce])

    def test_reject_invalid_inner_command(self):
        for mode, nonce in [('unknown', 'a' * 32), ('direct', 'stale'), ('direct', 'a' * 32 + ';id')]:
            self.assertNotEqual(self.dispatch(mode, nonce).returncode, 0)


class TraceEvidence(unittest.TestCase):
    @staticmethod
    def module(name):
        spec = importlib.util.spec_from_file_location(name, Path(__file__).parent / 'guest' / (name + '.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_aia_lifecycle(self):
        check = self.module('aia-check').check
        text = ('map: iova=0x3b000000 paddr=0x3b001000 size=4096\n'
                'unmap: iova=0x3b000000 unmapped_size=4096\n')
        self.assertEqual(len(check(text)), 2)
        for invalid in (text.splitlines()[0], text.replace('3b001000', '3b000000'),
                        text.replace('3b001000', '3b008000'),
                        '\n'.join(reversed(text.splitlines()))):
            with self.assertRaises(ValueError): check(invalid)

    def test_deferred_scheduling(self):
        check = self.module('two-vm').evidence
        text = ('CPU-10 [000] d... 1.000: console: kvm-genirq: queue notify: backend=relay mode=deferred delay_ms=100 base=0x310a0000\n'
                'CPU-10 [000] d... 1.010: sched_switch: prev_pid=10 next_pid=11\n'
                'worker-20 [000] d... 1.101: console: kvm-genirq: relay request: seq=1\n'
                'worker-20 [000] d... 1.102: console: kvm-genirq: relay response: status=0 ret=0 seq=1\n')
        self.assertEqual(len(check(text, [10, 11])), 4)
        for invalid in (text.replace('next_pid=11', 'next_pid=12'),
                        text.replace('1.101', '1.020'),
                        text.replace('status=0', 'status=1'),
                        text.replace('ret=0 seq=1', 'ret=0 seq=2')):
            with self.assertRaises(ValueError): check(invalid, [10, 11])


class Selection(unittest.TestCase):
    def test_empty_only_keeps_mr_impact_selection(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'LINUX_CI_ONLY': ''}, clear=True), \
             patch('selection.changed_paths', return_value=['mm/memory.c']):
            data = select(Path(tmp), base='base')
        self.assertEqual(data['reason'], 'whole change range')
        self.assertIn('kmh-boot-1', data['selected'])
        self.assertIn('kmh-mm-short', data['selected'])
        self.assertNotIn('kmh-crypto', data['selected'])

    def test_only_group_overrides_full_and_impact(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'CI_DEFAULT_BRANCH': 'devel',
                                     'CI_COMMIT_BRANCH': 'feature', 'LINUX_CI_ONLY': 'boot'}, clear=True), \
             patch('selection.changed_paths') as changed:
            data = select(Path(tmp), base='base')
        self.assertEqual(data['selected'], ['kmh-boot-1', 'kmh-boot-16',
                                             'bosc-boot-1', 'bosc-boot-16'])
        self.assertEqual(data['reason'], 'LINUX_CI_ONLY group boot')
        changed.assert_not_called()

        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'CI_DEFAULT_BRANCH': 'devel',
                                     'CI_COMMIT_BRANCH': 'devel', 'LINUX_CI_ONLY': 'boot'}, clear=True):
            data = select(Path(tmp))
        self.assertEqual(len(data['selected']), 8)
        self.assertTrue(all(case.startswith(('kmh-boot-', 'bosc-boot-'))
                            for case in data['selected']))

    def test_only_case_can_select_full_tier(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'LINUX_CI_ONLY': 'kmh-kvm-linux-nested'}, clear=True):
            data = select(Path(tmp))
        self.assertEqual(data['selected'], ['kmh-kvm-linux-nested'])

    def test_only_rejects_unknown_and_case_conflict(self):
        for only in ('unknown', 'boot '):
            with self.subTest(only=only), tempfile.TemporaryDirectory() as tmp, \
                 patch.dict(os.environ, {'CI': 'true', 'LINUX_CI_ONLY': only}, clear=True):
                with self.assertRaisesRegex(ValueError, 'unknown LINUX_CI_ONLY'):
                    select(Path(tmp))
                self.assertFalse((Path(tmp) / 'selection.json').exists())
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(os.environ, {'CI': 'true', 'LINUX_CI_ONLY': 'boot'}, clear=True):
            with self.assertRaisesRegex(ValueError, 'cannot be combined'):
                select(Path(tmp), requested=['kmh-boot-1'])

    def test_union(self):
        self.assertEqual(impact(['mm/memory.c', 'drivers/nvme/host/pci.c']),
                         {'boot', 'mm', 'native-iommu', 'pcie'})

    def test_unknown(self):
        self.assertIsNone(impact(['unknown.c']))
        self.assertIsNone(impact(['arch/riscv/configs/xiangshan.config']))

    def test_docs(self):
        self.assertEqual(impact(['Documentation/example.rst']), set())
        self.assertIsNone(impact(['Documentation/run.sh']))

    def test_complete_range_and_rename(self):
        calls = []
        def git(*args):
            calls.append(args)
            if args[0] == 'merge-base': return b'base\n'
            return b'mm/old.c\0drivers/iommu/new.c\0'
        with patch('selection.git', git), patch.dict(os.environ, {'CI': 'true'}):
            self.assertEqual(changed_paths('base', 'head'), ['drivers/iommu/new.c', 'mm/old.c'])
        self.assertIn(('diff', '--name-only', '--no-renames', '-z', 'base', 'head'), calls)


class Artifacts(unittest.TestCase):
    def test_mixed_source_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'bundle/build.json', {
                'source': {'revision': 'new'}, 'kernel': {'source': {'revision': 'old'}}, 'files': {}})
            with patch('pipeline.source_identity', return_value={'revision': 'new'}):
                with self.assertRaisesRegex(ValueError, 'inconsistent source'):
                    verify(work)

    def test_unsealed_extra(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'bundle/build.json', {'source': {'revision': 'new'}, 'files': {}})
            (work / 'bundle/extra').write_text('unverified')
            with patch('pipeline.source_identity', return_value={'revision': 'new'}):
                with self.assertRaisesRegex(ValueError, 'unsealed'):
                    verify(work)

    def test_stale_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'bundle/build.json', {'source': {'revision': 'old'}, 'files': {}})
            with patch('pipeline.source_identity', return_value={'revision': 'new'}):
                with self.assertRaises(ValueError): verify(work)

    def test_missing_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'selection.json', {'run_id': 'new', 'selected': ['unit']})
            with patch('report.catalog', return_value=[{'id': 'unit'}]):
                self.assertEqual(report(work), 1)
            self.assertIn('failure', (work / 'reports/junit.xml').read_text())

    def test_stale_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'selection.json', {'run_id': 'new', 'selected': ['unit']})
            write_json(work / 'results/unit/result.json', {'run_id': 'old', 'case': 'unit', 'status': 'PASS'})
            with patch('report.catalog', return_value=[{'id': 'unit'}]):
                self.assertEqual(report(work), 1)

    def test_group_report_only_checks_its_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'selection.json', {'run_id': 'new', 'selected': ['boot', 'mm']})
            write_json(work / 'results/mm/result.json', {
                'run_id': 'new', 'case': 'mm', 'status': 'PASS',
                'tests': [{'id': 'check', 'status': 'PASS'}]})
            cases = [{'id': 'boot', 'group': 'boot', 'tests': ['check']},
                     {'id': 'mm', 'group': 'mm', 'tests': ['check']}]
            with patch('report.catalog', return_value=cases):
                self.assertEqual(report(work, 'mm'), 0)
                self.assertEqual(report(work, 'boot'), 1)
                self.assertEqual(report(work), 1)
            self.assertNotIn('boot', (work / 'reports/mm/junit.xml').read_text())
            self.assertIn('missing selected result', (work / 'reports/boot/junit.xml').read_text())

    def test_unselected_group_does_not_require_bundle_or_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'selection.json', {'run_id': 'new', 'selected': ['boot']})
            args = SimpleNamespace(command='run', bundle_dir=None, group='mm',
                                   base=None, full=False, case=None)
            cases = [{'id': 'boot', 'group': 'boot', 'tests': ['check']},
                     {'id': 'mm', 'group': 'mm', 'tests': ['check']}]
            with patch('pipeline.selected', return_value=cases[:1]), \
                 patch('report.catalog', return_value=cases), \
                 patch('pipeline.verify') as verify_bundle, \
                 patch('pipeline.prepare') as prepare_assets:
                self.assertEqual(execute(args, work), 0)
            verify_bundle.assert_not_called()
            prepare_assets.assert_not_called()
            self.assertIn('NOT_SELECTED', (work / 'reports/mm/junit.xml').read_text())

    def test_group_job_fails_for_missing_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            write_json(work / 'selection.json', {'run_id': 'new', 'selected': ['boot', 'mm']})
            args = SimpleNamespace(command='run', bundle_dir=None, group='mm',
                                   base=None, full=False, case=None,
                                   assets_dir=None, cache_dir=None)
            cases = [{'id': 'boot', 'group': 'boot', 'tests': ['check']},
                     {'id': 'mm', 'group': 'mm', 'tests': ['check']}]
            with patch('pipeline.selected', return_value=cases), \
                 patch('report.catalog', return_value=cases), \
                 patch('pipeline.verify'), \
                 patch('pipeline.prepare', return_value={'rootfs': '/tmp/rootfs'}) as prepare_assets, \
                 patch('runner.run') as run_cases:
                self.assertEqual(execute(args, work), 1)
            self.assertEqual(prepare_assets.call_args.args[1], cases[1:])
            self.assertEqual(run_cases.call_args.args[1], cases[1:])

    def test_timeout_kills_child_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            with self.assertRaises(subprocess.TimeoutExpired):
                run_logged(['sh', '-c', 'sleep 120 & echo $! > "$1"; wait', 'sh', str(path / 'pid')],
                           path / 'timeout.log', timeout=0.3)
            pid = int((path / 'pid').read_text())
            stat = Path(f'/proc/{pid}/stat')
            if stat.exists():
                self.assertEqual(stat.read_text().split()[2], 'Z')


class DmabufProtocol(unittest.TestCase):
    def test_impact_and_acceleration(self):
        from common import catalog
        from runner import command
        for path in ('drivers/dma-buf/dma-buf.c', 'include/uapi/linux/udmabuf.h',
                     'tools/testing/selftests/dmabuf-heaps/dmabuf_cpu_test.c'):
            self.assertEqual(impact([path]), {'boot', 'dmabuf'})
        case = next(c for c in catalog() if c['id'] == 'kmh-dmabuf-4')
        args = command(Path('/tmp/unit'), Path('/tmp/unit'), case, Path('/tmp/root.ext4'))
        self.assertEqual(args[args.index('-accel') + 1], 'tcg,thread=multi')
        self.assertEqual(args[args.index('-smp') + 1], '4')

    def test_cpu_evidence_requires_all_workers(self):
        from guest.dmabuf_check import BACKENDS, SCENARIOS, CPU_TESTS, check
        text = 'TAP version 13\n1..25\n'
        text += '# DMABUF_CPU_CONFIG cpus=0,1,2,3 rounds=1024 seed=7 page_size=4096\n'
        for backend in BACKENDS:
            for scenario in SCENARIOS:
                if scenario == 'fd_lifetime':
                    text += f'DMABUF_CPU_FD backend={backend} cpus=0,1 transferred=1 mapping_retained=1\n'
                else:
                    for cpu in range(4):
                        text += (f'DMABUF_CPU_WORK backend={backend} scenario={scenario} '
                                 f'worker={cpu} cpu={cpu} rounds=1024\n')
        text += 'DMABUF_CPU_LIST segments=4 memfds=2 rounds=1024 cpus=0,1,2,3\n'
        text += ''.join(f'ok {i+1} {name}\n' for i, name in enumerate(CPU_TESTS))
        text += '# Totals: pass:25 fail:0 xfail:0 xpass:0 skip:0 error:0\n'
        self.assertEqual(check('cpu', text), CPU_TESTS)
        invalid = [text.replace('1..25', '1..24'),
                   text.replace('ok 1 system.alias_visibility', 'ok 1 other'),
                   text.replace('worker=3 cpu=3', 'worker=3 cpu=2'),
                   text.replace('worker=3 cpu=3 rounds=1024\n', ''),
                   text.replace('ok 1 system.alias_visibility', 'ok 1 system.alias_visibility # SKIP missing'),
                   text.replace('skip:0', 'skip:1'),
                   text.replace('transferred=1', 'transferred=0'),
                   text.replace('segments=4', 'segments=3')]
        for bad in invalid:
            with self.assertRaises(ValueError):
                check('cpu', bad)

    def test_udmabuf_and_kernel_missing_results_fail(self):
        from guest.dmabuf_check import check
        text = ('TAP version 13\n1..7\n' + ''.join(
            f'ok {i} drivers/dma-buf/udmabuf: [PASS,test-{i}]\n' for i in range(1, 8)) +
            '# Totals: pass:7 fail:0 xfail:0 xpass:0 skip:0 error:0\n')
        self.assertEqual(len(check('udmabuf', text)), 7)
        for bad in ('', text.replace('ok 3', 'not ok 3'), text.replace('1..7', '1..0 # SKIP')):
            with self.assertRaises(ValueError):
                check('udmabuf', bad)
        with self.assertRaises(ValueError):
            check('kernel', 'DMABUF_KERNEL_MODULE_PASS groups=5 subtests=53\n')

    def test_kernel_evidence_survives_serial_normalization(self):
        from common import SOURCE
        from checks import protocol_text
        from guest.dmabuf_check import check
        import re

        source = SOURCE / 'drivers/dma-buf'
        groups = ['sanitycheck', 'dma_fence', 'dma_fence_chain', 'dma_fence_unwrap', 'dma_resv']
        text = ''
        for group in groups:
            text += f'dma-buf: Running {group}\n'
            if group == 'sanitycheck':
                continue
            path = source / ('st-' + group.replace('_', '-') + '.c')
            names = re.findall(r'SUBTEST\((\w+)\)', path.read_text())
            for _ in range(4 if group == 'dma_resv' else 1):
                text += ''.join(f'dma-buf: Running {group}/{name}\n' for name in names)
        marker = 'DMABUF_KERNEL_MODULE_PASS groups=5 subtests=53\n'
        text += marker
        self.assertEqual(check('kernel', protocol_text(text)), groups)
        for bad in (text.replace('dma-buf: Running dma_resv/test_get_fences\n', '', 1),
                    text.replace(marker, ''), text + marker,
                    text + 'dma-buf/dma_resv: failed with error -22\n'):
            with self.assertRaises(ValueError):
                check('kernel', bad)
        # Timestamped dmesg copies are intentionally stripped by the UART
        # parser; collect the saved userspace copy with dmesg --notime.
        timestamped = ''.join('[ 1.000000] ' + line + '\n' for line in text.splitlines())
        with self.assertRaises(ValueError):
            check('kernel', protocol_text(timestamped))

    def test_nonzero_and_missing_suite_evidence_fail(self):
        case = {'id': 'unit', 'tests': ['dmabuf-cpu']}
        for rc in (0, 1, 4, 124, 137):
            text = (f'\nCI_BEGIN n unit\nCI_RESULT n dmabuf-cpu {rc}\n'
                    f'CI_END n unit {int(rc != 0)}\n')
            with self.assertRaises(ValueError):
                results(text, 'n', case)


if __name__ == '__main__':
    unittest.main()
