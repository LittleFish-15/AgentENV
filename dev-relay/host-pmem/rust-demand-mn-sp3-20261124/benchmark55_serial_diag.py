"""Read the failed native build status and bounded runtime logs."""
import argparse
import json
import os
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != args.boot_id:
        raise RuntimeError('identity differs')
    work = Path('/home/jwk/root/benchmark55')
    paths = [work / 'build-state.json', work / 'server-build-resume-066.log']
    paths.extend((work / 'h').glob('logs/*'))
    paths.append(Path('/home/jwk/root/shared-lower-87440b/server-r4/config.toml'))
    for root in (Path('/run/aenv-benchmark55'), Path('/run/aenv-shared-87440b-r4/firecracker'), Path('/run/aenv-shared-87440b-r4/serial')):
        if root.exists():
            for item in root.rglob('*'):
                if item.is_file() and item.suffix in ('.log', '.json') and item.stat().st_size < 4000000:
                    paths.append(item)
    for path in paths:
        if not path.is_file():
            continue
        with path.open('rb') as stream:
            stream.seek(max(0, path.stat().st_size - 45000))
            raw = stream.read().decode('utf8', 'replace')
        lines = [line[:3000] for line in raw.splitlines()
                 if not re.search(r'(?i)authorization|password|token|api[_-]?key|secret', line)]
        print(json.dumps({'path': str(path), 'tail': lines[-150:]}), flush=True)


if __name__ == '__main__':
    main()


