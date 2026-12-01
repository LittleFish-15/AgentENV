"""Read-only inventory for the committed 55-template local snapshot store."""

import hashlib
import json
import os
import pwd
import subprocess
from pathlib import Path


WORK = Path('/home/jwk/root/benchmark55')
STORE = WORK / 'snapshot-store'
STATE = WORK / 'build-state.json'
CATALOG = STORE / 'repository/catalog/records'


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def du_bytes(path):
    result = subprocess.run(['du', '-sb', '--', str(path)], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True)
    return int(result.stdout.split()[0])


def main():
    user = pwd.getpwuid(os.getuid())
    need(user.pw_uid == 0, 'inventory must run from the root relay worker')
    need(WORK.is_dir() and STORE.is_dir(), 'benchmark55 snapshot store is missing')
    need(STATE.is_file(), 'benchmark55 build state is missing')
    state = json.loads(STATE.read_text())
    cases = state.get('cases')
    need(isinstance(cases, dict) and len(cases) == 55, 'build state does not contain 55 cases')
    records = sorted(CATALOG.glob('*.json')) if CATALOG.is_dir() else []
    need(len(records) >= 55, 'catalog record count is below 55')
    rows = []
    for name, case in sorted(cases.items()):
        build_id = case.get('build_id') or case.get('buildId')
        need(isinstance(build_id, str) and build_id, 'build state case has no build id')
        record = CATALOG / (build_id + '.json')
        need(record.is_file(), 'catalog record missing for ' + build_id)
        rows.append({'instanceId': name, 'buildId': build_id,
                     'recordBytes': record.stat().st_size,
                     'recordSha256': sha256(record)})
    files = []
    for path in sorted(STORE.rglob('*')):
        if path.is_file():
            files.append({'path': str(path.relative_to(STORE)), 'bytes': path.stat().st_size})
    result = {
        'status': 'BENCH55_READONLY_INVENTORY_READY',
        'node': os.uname().nodename,
        'buildStateSha256': sha256(STATE),
        'buildStateBytes': STATE.stat().st_size,
        'caseCount': len(cases),
        'catalogRecordCount': len(records),
        'storeDuBytes': du_bytes(STORE),
        'storeFileCount': len(files),
        'records': rows,
        'largestFiles': sorted(files, key=lambda item: item['bytes'], reverse=True)[:32],
        'forbiddenLowerExt4Matches': [str(path) for path in STORE.rglob('lowers.ext4')],
    }
    need(not result['forbiddenLowerExt4Matches'], 'compatibility lowers.ext4 path found in snapshot store')
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
