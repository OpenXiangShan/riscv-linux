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
        assert (SOURCE / 'arch/riscv/boot/dts/bosc' / (case['dt'] + '.dts')).is_file()
        assert set(case.get('allowed_skips', {})) <= set(case['tests'])
        assert set(case.get('capability_skips', {})) <= set(case['tests'])
        assert all(reason and '\n' not in reason for reason in case.get('capability_skips', {}).values())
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
