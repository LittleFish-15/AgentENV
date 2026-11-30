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
            if response.status == 404 and method == 'GET' and endpoint.endswith('/status'):
                return {'status': 'error', 'reason': {'message': 'previous build status missing (HTTP 404)'}}
            if response.status >= 300:
                raise RuntimeError('API HTTP ' + str(response.status) + ' on ' + endpoint)
            return json.loads(raw) if raw else None
        finally:
            connection.close()

    catalog = call('GET', '/v2/templates')
    ready_ids = {item['buildID'] for item in catalog if item.get('buildStatus') == 'ready'}
    for entry in state['cases'].values():
        if entry.get('build_id') in ready_ids:
            entry['state'] = 'READY'
    save()
    deadline = time.monotonic() + 9000
    by_name = {row['case']['instance_id']: row for row in rows}
    cancelled = set()
    while time.monotonic() < deadline:
        active = []
        for name, entry in state['cases'].items():
            if entry['state'] == 'READY':
                continue
            if entry.get('build_id'):
                result = call('GET', '/templates/' + entry['template_id'] + '/builds/' + entry['build_id'] + '/status')
                entry['last_status'] = result
                status = result.get('status')
                entry['state'] = {'ready': 'READY', 'error': 'ERROR'}.get(status, 'BUILDING')
                if entry['state'] == 'BUILDING':
                    active.append(name)
        save()
        for name in active[8:]:
            if name in cancelled:
                continue
            entry = state['cases'][name]
            call('DELETE', '/templates/' + entry['template_id'] + '/builds/' + entry['build_id'] + '/builder')
            cancelled.add(name)
            print(json.dumps({'cancelRequested': name, 'buildId': entry['build_id']}), flush=True)
        if len(active) <= 8:
            for name, row in by_name.items():
                if len(active) >= 8:
                    break
                entry = state['cases'].setdefault(name, {'state': 'NEW'})
                if entry['state'] not in ('NEW', 'ERROR'):
                    continue
                attempts = entry.setdefault('attempts', [])
                if entry['state'] == 'ERROR':
                    attempts.append({key: value for key, value in entry.items() if key != 'attempts'})
                if len(attempts) > 2:
                    continue
                alias = row['case']['template_name'] + '-p8-' + str(len(attempts))
                entry['state'] = 'CREATE_INTENT'
                save()
                item = call('POST', '/v3/templates', {'name': alias, 'cpuCount': 2, 'memoryMB': 4096, 'tags': []})
                entry.update(template_id=item['templateID'], build_id=item['buildID'], state='CREATED')
                save()
                entry['state'] = 'BUILD_INTENT'
                save()
                call('POST', '/v2/templates/' + entry['template_id'] + '/builds/' + entry['build_id'], {'fromImage': row['pinnedImage'], 'steps': []})
                entry['state'] = 'BUILDING'
                save()
                active.append(name)
        ready = sum(entry['state'] == 'READY' for entry in state['cases'].values())
        print(json.dumps({'limit': 8, 'ready': ready, 'active': len(active)}), flush=True)
        if ready == 55:
            print('BENCH55_ALL_READY', flush=True)
            return
        if not active and all(entry['state'] in ('READY', 'ERROR') for entry in state['cases'].values()):
            print('BENCH55_FINISHED_WITH_ERRORS', flush=True)
            return
        time.sleep(15)
    print('BENCH55_PENDING_RESUME', flush=True)


if __name__ == '__main__':
    main()

