"""Read template catalog and persisted retry state."""
import argparse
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
    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    key = (base / 'api-key').read_text().strip()
    connection = http.client.HTTPConnection('127.0.0.1', 8000, timeout=30)
    connection.request('GET', '/v2/templates', headers={'X-API-Key': key})
    response = connection.getresponse()
    data = json.loads(response.read(2000000))
    print(json.dumps({'httpStatus': response.status, 'templates': data}), flush=True)
    work = Path('/home/jwk/root/benchmark55')
    print((work / 'build-state.json').read_text(), flush=True)
    log = Path('/root/agentenv-mn-sp3/relay-sp3-20261124/jobs/mn-sp3-benchmark55-parallel8-076-node-m/stderr.log')
    with log.open('rb') as stream:
        stream.seek(max(0, log.stat().st_size - 12000))
        lines = stream.read().decode('utf8', 'replace').splitlines()
    for line in lines:
        if 'template' in line.lower() and not any(word in line.lower() for word in ('token', 'password', 'api_key', 'authorization')):
            print(line[:2500], flush=True)


if __name__ == '__main__':
    main()

