"""Submit up to 55 asynchronous builds and reconcile retained build IDs."""
import argparse
import http.client
import json
import os
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.uname().nodename.split('.')[0] != 'agent1' or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != args.boot_id:
        raise RuntimeError('identity differs')
    work = Path('/home/jwk/root/benchmark55')
    path = work / 'build-state.json'
    state = json.loads(path.read_bytes())
    rows = json.loads((work / 'manifest.json').read_bytes())['cases']
    key = Path('/home/jwk/root/shared-lower-87440b/server-r4/api-key').read_text().strip()

    def save():
        temporary = path.with_suffix('.tmp')
        temporary.write_text(json.dumps(state, indent=2))
        os.replace(temporary, path)

    def call(method, endpoint, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', 8000, timeout=60)
        try:
            connection.request(method, endpoint, json.dumps(body) if body is not None else None,
                               {'X-API-Key': key, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(4000000)
            if response.status >= 300:
                raise RuntimeError('API HTTP ' + str(response.status) + ' on ' + endpoint)
            return json.loads(raw) if raw else None
        finally:
            connection.close()

    catalog = call('GET', '/v2/templates')
    for row in rows:
        case = row['case']
        name = case['instance_id']
        entry = state['cases'].setdefault(name, {'state': 'NEW'})
        alias = case['template_name'] + ('-retry1' if name == 'aftership__clickhouse-sql-parser-128' else '')
        if entry['state'] == 'CREATE_INTENT':
            matches = [item for item in catalog if alias in item.get('names', [])]
            if len(matches) != 1:
                raise RuntimeError('uncertain create requires reconciliation: ' + name)
            item = matches[0]
            entry.update(template_id=item['templateID'], build_id=item['buildID'], state='CREATED')
            save()
        if entry['state'] == 'NEW':
            entry['state'] = 'CREATE_INTENT'
            save()
            item = call('POST', '/v3/templates', {'name': alias, 'cpuCount': 2, 'memoryMB': 4096, 'tags': []})
            entry.update(template_id=item['templateID'], build_id=item['buildID'], state='CREATED')
            save()
        if entry['state'] == 'CREATED':
            entry['state'] = 'BUILD_INTENT'
            save()
            call('POST', '/v2/templates/' + entry['template_id'] + '/builds/' + entry['build_id'],
                 {'fromImage': row['pinnedImage'], 'steps': []})
            entry['state'] = 'BUILDING'
            save()
        print(json.dumps({'case': name, 'state': entry['state'], 'buildId': entry.get('build_id')}), flush=True)
    deadline = time.monotonic() + 9000
    while time.monotonic() < deadline:
        for name, entry in state['cases'].items():
            if entry['state'] in ('READY', 'ERROR'):
                continue
            result = call('GET', '/templates/' + entry['template_id'] + '/builds/' + entry['build_id'] + '/status')
            entry['last_status'] = result
            if result.get('status') in ('ready', 'error'):
                entry['state'] = result['status'].upper()
            save()
        counts = {label: sum(item['state'] == label for item in state['cases'].values()) for label in ('READY', 'ERROR', 'BUILDING', 'BUILD_INTENT')}
        print(json.dumps({'parallelLimit': 55, 'counts': counts}), flush=True)
        if counts['READY'] + counts['ERROR'] == 55:
            print('BENCH55_PARALLEL_FINISHED', flush=True)
            return
        time.sleep(15)
    print('BENCH55_PARALLEL_PENDING_RESUME', flush=True)


if __name__ == '__main__':
    main()
