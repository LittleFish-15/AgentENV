"""Serial native template builds with durable submission state."""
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
        raise RuntimeError('node identity differs')
    work = Path('/home/jwk/root/benchmark55')
    path = work / 'build-state.json'
    key = Path('/home/jwk/root/shared-lower-87440b/server-r4/api-key').read_text().strip()
    rows = json.loads((work / 'manifest.json').read_bytes())['cases']
    state = json.loads(path.read_bytes()) if path.exists() else {'cases': {}}

    def save():
        temp = path.with_suffix('.tmp')
        temp.write_text(json.dumps(state, indent=2))
        os.replace(temp, path)

    def call(method, endpoint, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', 8000, timeout=60)
        try:
            connection.request(method, endpoint, json.dumps(body) if body is not None else None,
                               {'X-API-Key': key, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read(4 * 1024 * 1024)
            if response.status >= 300:
                raise RuntimeError('template API HTTP ' + str(response.status))
            return json.loads(raw) if raw else None
        finally:
            connection.close()

    call('GET', '/health')
    deadline = time.monotonic() + 9600
    for row in rows:
        case = row['case']
        name = case['instance_id']
        entry = state['cases'].setdefault(name, {'state': 'NEW'})
        if entry['state'] == 'READY':
            continue
        if entry['state'] == 'NEW':
            entry['state'] = 'CREATE_INTENT'
            save()
            created = call('POST', '/v3/templates', {'name': case['template_name'], 'cpuCount': 2, 'memoryMB': 4096, 'tags': []})
            entry.update(template_id=created['templateID'], build_id=created['buildID'], state='CREATED')
            save()
        if entry['state'] == 'CREATED':
            entry['state'] = 'BUILD_INTENT'
            save()
            call('POST', '/v2/templates/' + entry['template_id'] + '/builds/' + entry['build_id'],
                 {'fromImage': row['pinnedImage'], 'steps': []})
            entry['state'] = 'BUILDING'
            save()
        if entry['state'] not in ('BUILDING', 'BUILD_INTENT'):
            raise RuntimeError('unresolved build state for ' + name)
        while time.monotonic() < deadline:
            result = call('GET', '/templates/' + entry['template_id'] + '/builds/' + entry['build_id'] + '/status')
            entry['last_status'] = result
            save()
            status = result.get('status')
            print(json.dumps({'case': name, 'status': status, 'buildId': entry['build_id']}), flush=True)
            if status == 'ready':
                entry['state'] = 'READY'
                save()
                break
            if status == 'error':
                entry['state'] = 'ERROR'
                save()
                raise RuntimeError('native template build failed for ' + name)
            time.sleep(15)
        else:
            print('BENCH55_BUILD_PENDING_RESUME_BY_BUILD_ID', flush=True)
            return
    print('BENCH55_ALL_BUILDS_READY', flush=True)


if __name__ == '__main__':
    main()
