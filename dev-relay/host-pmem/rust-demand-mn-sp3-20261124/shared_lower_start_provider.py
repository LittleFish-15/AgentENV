"""Start only the staged Provider generation and capture startup evidence."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import time
import uuid
from pathlib import Path


PROVIDER = Path('/opt/aenv-shared-lower-87440b/bin/agentenv-ub-provider')
PROVIDER_SHA = 'c5fee730a28980e1844c79d8f771534b5c31e2b0dba3fc4fd843b4a2a762a2ac'
ROLE_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


def need(value, reason):
    if not value:
        raise RuntimeError(reason)


def json_file(path):
    need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_size <= 2 * 1024 * 1024,
         'Unexpected configuration or journal file: ' + str(path))
    return json.loads(path.read_bytes())


def start(label, argv, home, logs):
    output = logs / (label + '.log')
    with output.open('xb') as stream:
        child = subprocess.Popen(argv, env={**ROLE_ENV, 'HOME': home}, cwd='/', stdin=subprocess.DEVNULL,
                                 stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
                                 close_fds=True)
    print(json.dumps({'event': 'role_dispatched', 'role': label, 'launcherPid': child.pid,
                      'log': str(output)}), flush=True)
    return child


def print_tail(label, path):
    with path.open('rb') as stream:
        stream.seek(max(0, path.stat().st_size - 4096))
        raw = stream.read(4096).decode('utf-8', 'replace')
    lines = [line for line in raw.splitlines()
             if not re.search(r'(?i)password|authorization|private.key|token', line)]
    print(json.dumps({'event': 'current_role_log', 'role': label, 'tail': lines[-20:]}), flush=True)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--boot-id',required=True);args=parser.parse_args()
    host=os.uname().nodename.split('.')[0]
    need(os.geteuid()==0 and host in ('agent1','agent2') and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==args.boot_id,'identity differs')
    rootdir=Path('/home/jwk/root/shared-lower-87440b');sdkdir=Path('/var/lib/aenv-ub-sdk/shared-lower-87440b')
    rootcfg=rootdir/'device-root.json';sdkcfg=sdkdir/'device-sdk.json'
    for path in (rootcfg,sdkcfg):
        cfg=json_file(path)
        need(cfg['run']=='87440b003898e0d55e39c49bb459d766' and cfg['node']==host and cfg['device']['bootId']==args.boot_id and cfg['device']['sharedBlocks'],'configuration differs')
    need(hashlib.sha256(PROVIDER.read_bytes()).hexdigest()==PROVIDER_SHA,'binary differs')
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:exe=Path(os.readlink(proc/'exe')).name
        except OSError:continue
        need(exe!='agentenv-ub-provider','Provider already active; preserve')
    journal=rootdir/'device-state/root.json'
    need(not journal.exists() and not os.path.lexists(sdkdir/'sdk.sock'),'existing generation state; preserve')
    logs=rootdir/'launch-evidence'
    sdkrole=start('sdk',['/usr/sbin/runuser','-u','jwk','--',str(PROVIDER),'sdk',str(sdkcfg)],'/home/jwk',logs)
    rootrole=None
    try:
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            need(sdkrole.poll() is None,'SDK exited')
            if (sdkdir/'sdk.sock').exists():break
            time.sleep(.2)
        else:raise RuntimeError('SDK socket unavailable')
        rootrole=start('root',[str(PROVIDER),'root',str(rootcfg)],'/root',logs)
        deadline=time.monotonic()+155
        while time.monotonic()<deadline:
            need(sdkrole.poll() is None and rootrole.poll() is None,'Provider role exited')
            if journal.exists():
                state=json_file(journal)
                if state.get('phase')=='serving':
                    need(state['run']=='87440b003898e0d55e39c49bb459d766' and stat.S_ISSOCK((rootdir/'broker/broker.sock').stat().st_mode),'serving identity differs')
                    print(json.dumps({'status':'SHARED_LOWER_PROVIDER_SERVING','node':host,'sdkLauncherPid':sdkrole.pid,'rootPid':rootrole.pid,'journal':str(journal),'phase':state['phase']}));return
            time.sleep(.5)
        raise RuntimeError('Provider startup deadline exceeded; retain state for diagnosis')
    except Exception:
        print_tail('sdk',logs/'sdk.log')
        if rootrole is not None:print_tail('root',logs/'root.log')
        raise
if __name__=='__main__':main()
