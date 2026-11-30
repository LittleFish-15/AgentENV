"""Retry the failed first template under an explicit new name."""
import hashlib
import json
from pathlib import Path


def main():
    work = Path('/home/jwk/root/benchmark55')
    path = work / 'build-state.json'
    original = path.read_bytes()
    state = json.loads(original)
    entry = state['cases']['aftership__clickhouse-sql-parser-128']
    if entry['state'] != 'CREATE_INTENT' or entry['build_id'] != '01a22c37-d5ea-7602-a6e3-53e3a1aedf9d':
        raise RuntimeError('retry state differs')
    source = Path('/root/agentenv-mn-sp3/relay-sp3-20261124/jobs/mn-sp3-benchmark55-build-067-node-m/task.py').read_bytes()
    if hashlib.sha256(source).hexdigest() != '2745148af534076b7b17fb662d3fbe7f11895d3356f712ed67bcdc3c34cd305f':
        raise RuntimeError('retained build worker differs')
    (work / 'build-state-before-retry-074.json').write_bytes(original)
    entry['state'] = 'NEW'
    path.write_text(json.dumps(state, indent=2))
    code = source.decode().replace("'name': case['template_name']", "'name': case['template_name'] + ('-retry1' if name == 'aftership__clickhouse-sql-parser-128' else '')")
    exec(compile(code, 'benchmark55-build-retry1', 'exec'), {'__name__': '__main__'})


if __name__ == '__main__':
    main()

