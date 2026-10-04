"""Missing selected results are failures. SPDX-License-Identifier: GPL-2.0-or-later"""
import xml.etree.ElementTree as ET
from common import catalog, read_json, write_json


def report(work, group=None):
    selection = read_json(work / 'selection.json')
    rows = []
    for case in catalog():
        if group and case['group'] != group:
            continue
        row = {'case': case['id'], 'status': 'NOT_SELECTED'}
        if case['id'] in selection['selected']:
            path = work / 'results' / case['id'] / 'result.json'
            row = read_json(path) if path.exists() else {'case': case['id'], 'status': 'FAIL', 'message': 'missing selected result'}
            if path.exists() and row.get('run_id') != selection['run_id']:
                row.update(status='FAIL', message='missing/stale result run ID')
            if row.get('status') not in ('PASS', 'PASS_WITH_SKIPS', 'FAIL'):
                row.update(status='FAIL', message='invalid selected result status')
            if row['status'] in ('PASS', 'PASS_WITH_SKIPS') and (
                    [t.get('id') for t in row.get('tests', [])] != case.get('tests', []) or
                    any(t.get('status') not in ('PASS', 'PASS_WITH_SKIPS', 'SKIP') for t in row.get('tests', []))):
                row.update(status='FAIL', message='missing/invalid selected child result')
        rows.append(row)
    dest = work / 'reports' / group if group else work / 'reports'
    write_json(dest / 'results.json', rows)
    summary = ['| Case | Status | Detail |', '| --- | --- | --- |']
    suite = ET.Element('testsuite', name='riscv-linux-bosc' + (f'-{group}' if group else ''), tests=str(len(rows)),
                       failures=str(sum(r['status'] == 'FAIL' for r in rows)))
    for row in rows:
        summary.append('| {case} | {status} | {message} |'.format(message=row.get('message', '').replace('|', '/'), **{k: row[k] for k in ('case', 'status')}))
        test = ET.SubElement(suite, 'testcase', name=row['case'], time=str(row.get('seconds', 0)))
        if row['status'] == 'FAIL':
            ET.SubElement(test, 'failure', message=row.get('message', 'failed'))
        elif row['status'] == 'NOT_SELECTED':
            ET.SubElement(test, 'skipped', message='NOT_SELECTED')
        for child in row.get('tests', []):
            summary.append('| {case}/{id} | {status} | {message} |'.format(
                case=row['case'], message=child.get('message', '').replace('|', '/'),
                **{k: child[k] for k in ('id', 'status')}))
            item = ET.SubElement(suite, 'testcase', classname=row['case'], name=child['id'])
            if child['status'] == 'FAIL':
                ET.SubElement(item, 'failure', message=child.get('message', 'failed'))
            elif child['status'] == 'SKIP':
                ET.SubElement(item, 'skipped', message=child.get('message', 'unsupported'))
            elif child['status'] == 'PASS_WITH_SKIPS':
                ET.SubElement(item, 'system-out').text = child.get('message', '') + '\n' + '\n'.join(child.get('skips', []))
    suite.set('tests', str(len(suite)))
    suite.set('failures', str(sum(t.find('failure') is not None for t in suite)))
    suite.set('skipped', str(sum(t.find('skipped') is not None for t in suite)))
    (dest / 'summary.md').write_text('\n'.join(summary) + '\n')
    ET.ElementTree(suite).write(dest / 'junit.xml', encoding='utf-8', xml_declaration=True)
    print('\n'.join(summary), flush=True)
    return int(any(r['status'] == 'FAIL' for r in rows))
