#!/usr/bin/env python3
"""Validate the source-controlled CI input contract. GPL-2.0-or-later."""
import ast
import re
import subprocess
from common import HERE, SOURCE, catalog, read_json


def lint():
    cases = catalog()
    boots = {'kmh-boot-1', 'kmh-boot-16', 'bosc-boot-1', 'bosc-boot-16'}
    assert boots <= {c['id'] for c in cases if c['tier'] == 'mr'}
    for case in cases:
        assert re.fullmatch('[a-z0-9-]+', case['id']), case['id']
        assert case['machine'] in ('kmh', 'bosc')
        assert case['tier'] in ('mr', 'full')
        assert case['tests'][:2] == ['boot', 'thp-default']
        assert len(set(case['tests'])) == len(case['tests'])
        assert all(re.fullmatch('[a-z0-9_-]+', t) for t in case['tests'])
        assert 0 < case['timeout'] <= 7200
        if 'tcg_thread' in case:
            assert case['tcg_thread'] in ('single', 'multi')
        if 'memory_reg' in case:
            assert re.fullmatch(r'(?:[0-9a-f]{32})+', case['memory_reg']), case['id']
        assert (SOURCE / 'arch/riscv/boot/dts/bosc' / (case['dt'] + '.dts')).is_file()
        assert set(case.get('allowed_skips', {})) <= set(case['tests'])
        assert set(case.get('capability_skips', {})) <= set(case['tests'])
        assert all(reason and '\n' not in reason for reason in case.get('capability_skips', {}).values())
        if case['machine'] == 'bosc':
            assert case.get('soc_mode', 'single') in ('single', 'multi')
            nodes = case.get('numa_nodes', 0)
            assert nodes in (0, 1, 2, 4)
            if 'numa-topology' in case['tests']:
                assert case.get('soc_mode') == 'multi' and nodes > 0
                assert len(case.get('numa_cpu_lists', [])) == nodes
            if 'single-die-topology' in case['tests']:
                assert case.get('soc_mode', 'single') == 'single' and nodes == 0
                assert 'numa_cpu_lists' not in case
            if case.get('soc_mode') == 'multi':
                assert re.fullmatch(r'0x[1-9a-f]+', case.get('die_mask', ''))
                assert case.get('core_mask')
            assert not (case.get('nvme_roots') and case.get('nvme_buses'))
            for bus in case.get('nvme_buses', []):
                assert re.fullmatch(r'pcie-d[0-3]-p[0-2]', bus)
            assert len(set(case.get('nvme_buses', []))) == len(case.get('nvme_buses', []))
            assert ('pcie-nvme' in case['tests']) == bool(case.get('nvme_buses'))
            if 'pcie-nvme' in case['tests']:
                assert case.get('pcie_msi') in ('imsic', 'imsi-rx')
                assert case.get('iommu_sys') is False and case.get('iommu_bypass') is True
                if case.get('soc_mode') == 'multi' and int(case['die_mask'], 0).bit_count() > 1:
                    assert case['pcie_msi'] == 'imsi-rx', 'multi-die AXI strips the IMSIC die ID'
        if case.get('video_loopback'):
            assert case['machine'] == 'kmh' and case['cpus'] == 2
            assert case['group'] == 'video' and case['dt'] == 'kmh-v2-2core-video-abc'
            assert case['devices'] == 'video,video-tx,video-enc,video-rx'
            assert case['tests'][2:] == ['video-image', 'video-metadata', 'video-encoder', 'video-abc']
        if case.get('inner'):
            assert case['tier'] == 'full'
    for name in ('images.lock.json', 'dependencies.lock.json'):
        for spec in read_json(HERE / name)['assets'].values():
            assert re.fullmatch('[0-9a-f]{64}', spec['sha256'])
            assert spec['size'] > 0
    for path in HERE.rglob('*.py'):
        ast.parse(path.read_text(), filename=str(path))
    scripts = sorted((HERE / 'guest').glob('*.sh'))
    for path in scripts:
        assert path.read_text().startswith('#!/'), f'empty or invalid guest script: {path}'
        subprocess.run(['bash', '-n', str(path)], check=True)
    assert 'generated-dtb=off' in (HERE / 'runner.py').read_text()
    assert not re.search(r'generated-dtb=(?:on|true)', (HERE / 'runner.py').read_text())
    assert 'autotest-dtb=off' in (HERE / 'runner.py').read_text()
    assert not re.search(r'autotest-dtb=(?:on|true)', (HERE / 'runner.py').read_text())
    inner = (HERE / 'guest/inner-run.sh').read_text()
    assert 'generated-dtb=on' in inner
    assert not re.search(r'(^|\s)-dtb\s', inner)
    assert 'kmh-v2-guest' not in inner
    print(f'CI contract valid: {len(cases)} execution units')


if __name__ == '__main__':
    lint()
