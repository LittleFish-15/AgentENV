"""Read-only verification of all 55 committed 2u4g templates."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != args.boot_id:
        raise RuntimeError('identity differs')
    work = Path('/home/jwk/root/benchmark55')
    state = json.loads((work / 'build-state.json').read_bytes())['cases']
    if len(state) != 55:
        raise RuntimeError('case count differs')
    key = Path('/home/jwk/root/shared-lower-87440b/server-r4/api-key').read_text().strip()
    connection = http.client.HTTPConnection('127.0.0.1', 8000, timeout=30)
    connection.request('GET', '/v2/templates', headers={'X-API-Key': key})
    response = connection.getresponse()
    catalog = json.loads(response.read(4000000))
    by_id = {row['buildID']: row for row in catalog}
    repository = work / 'snapshot-store/repository'
    for name, entry in state.items():
        identifier = entry['build_id']
        row = by_id[identifier]
        raw = (repository / 'catalog/records' / (identifier + '.json')).read_bytes()
        record = json.loads(raw)
        valid = entry['state'] == 'READY' and row['buildStatus'] == 'ready' and row['cpuCount'] == 2 and row['memoryMB'] == 4096
        valid = valid and record['committed'] and record['id'] == identifier and record['resources']['memory_mib'] == 4096
        valid = valid and (repository / 'snapshots' / identifier / 'commit').read_bytes() == b'committed'
        if not valid:
            raise RuntimeError('template verification failed: ' + name)
        print(json.dumps({'case': name, 'buildId': identifier, 'resources': record['resources'],
                          'catalogSha256': hashlib.sha256(raw).hexdigest()}), flush=True)
    print('BENCH55_COMMITTED_2U4G_VERIFIED', flush=True)


if __name__ == '__main__':
    main()
