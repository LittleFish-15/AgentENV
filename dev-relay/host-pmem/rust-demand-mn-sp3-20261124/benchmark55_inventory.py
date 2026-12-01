"""Read-only inventory for the committed 55-template local snapshot store."""

import hashlib
import json
import os
import pwd
import subprocess
from pathlib import Path


WORK = Path('/home/jwk/root/benchmark55')
STORE = WORK / 'snapshot-store'
CATALOG = STORE / 'repository/catalog/records'
MANIFEST = WORK / 'manifest.json'


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def du_bytes(path):
    result = subprocess.run(['du', '-sb', '--', str(path)], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True)
    return int(result.stdout.split()[0])


def main():
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0, 'inventory must run from the root relay worker')
    need(WORK.is_dir() and STORE.is_dir(), 'benchmark55 snapshot store is missing')
    need(MANIFEST.is_file(), 'benchmark55 manifest is missing')
    manifest = json.loads(MANIFEST.read_text())
    cases = manifest.get('cases')
    need(isinstance(cases, list) and len(cases) == 55, 'manifest does not contain 55 cases')
    records = sorted(CATALOG.glob('*.json')) if CATALOG.is_dir() else []
    need(len(records) >= 55, 'catalog record count is below 55')
    rows = []
    for case in cases:
        build_id = case.get('build_id') or case.get('buildId')
        need(isinstance(build_id, str) and build_id, 'manifest case has no build id')
        record = CATALOG / (build_id + '.json')
        need(record.is_file(), 'catalog record missing for ' + build_id)
        rows.append({
            'instanceId': case.get('instance_id') or case.get('instanceId'),
            'buildId': build_id,
            'recordBytes': record.stat().st_size,
            'recordSha256': sha256(record),
        })
    top = []
    for path in sorted(STORE.rglob('*')):
        if path.is_file():
            top.append({'path': str(path.relative_to(STORE)), 'bytes': path.stat().st_size})
    result = {
        'status': 'BENCH55_READONLY_INVENTORY_READY',
        'node': os.uname().nodename,
        'manifestSha256': sha256(MANIFEST),
        'manifestBytes': MANIFEST.stat().st_size,
        'caseCount': len(cases),
        'catalogRecordCount': len(records),
        'storeDuBytes': du_bytes(STORE),
        'storeFileCount': len(top),
        'records': rows,
        'largestFiles': sorted(top, key=lambda item: item['bytes'], reverse=True)[:32],
        'forbiddenLowerExt4Matches': [str(path) for path in STORE.rglob('lowers.ext4')],
    }
    need(not result['forbiddenLowerExt4Matches'], 'compatibility lowers.ext4 path found in snapshot store')
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
