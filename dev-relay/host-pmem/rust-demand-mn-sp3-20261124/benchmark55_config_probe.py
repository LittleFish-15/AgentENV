"""Read bounded build configuration summaries without exporting credentials."""
import argparse
import json
import os
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.uname().nodename.split('.')[0] != 'agent1' or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != args.boot_id:
        raise RuntimeError('identity differs')
    base = Path('/home/jwk/root/shared-lower-87440b/server-r4')
    pid = int((base / 'pid').read_text())
    if Path(os.readlink(f'/proc/{pid}/exe')).name != 'server':
        raise RuntimeError('server identity differs')
    env = dict(item.split(b'=', 1) for item in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0') if b'=' in item)
    print(json.dumps({'proxyVariableNames': [key.decode() for key in env if key.lower() in (b'http_proxy', b'https_proxy', b'all_proxy')],
                      'noProxy': {key.decode(): value.decode() for key, value in env.items() if key.lower() == b'no_proxy'}}), flush=True)
    configs = Path('/home/jwk/root/benchmark55/h/image-cache/configs')
    for path in configs.glob('*.json'):
        if path.is_symlink() or path.stat().st_size > 1024 * 1024:
            continue
        data = json.loads(path.read_bytes())
        fields = []
        def walk(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key in ('shared_broker', 'sharedBroker', 'demand', 'ub') and child:
                        fields.append(key)
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)
        walk(data)
        print(json.dumps({'imageConfig': path.name, 'sharedOrDemandFields': fields}), flush=True)
    tools = Path('/home/jwk/agent/sp3-mn/relay-guest-assets-001/deps/tools/0.1.1/image.json')
    data = json.loads(tools.read_bytes())
    print(json.dumps({'toolsImageConfig': str(tools), 'topLevelFields': sorted(data),
                      'lowerCount': len(data.get('lowers', []))}), flush=True)


if __name__ == '__main__':
    main()
