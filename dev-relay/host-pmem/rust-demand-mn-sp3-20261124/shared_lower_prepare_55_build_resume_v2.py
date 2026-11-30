"""Resume the retained 55-image local build Server after host setup."""
import argparse, hashlib, json, os, signal, subprocess, time
from pathlib import Path

def need(v, r):
    if not v: raise RuntimeError(r)
def emit(v): print(json.dumps(v), flush=True)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--boot-id', required=True); a=p.parse_args()
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1','identity differs')
    need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'boot differs')
    work=Path('/home/jwk/root/benchmark55'); base=Path('/home/jwk/root/shared-lower-87440b/server-r4')
    manifest=work/'manifest.json'; previous=work/'previous-server-config.toml'; current=base/'config.toml'
    need(manifest.is_file() and previous.is_file(),'retained build state missing')
    data=json.loads(manifest.read_bytes()); need(len(data.get('cases',[]))==55,'manifest is not 55')
    need(all(x['case']['cpu_count']==2 and x['case']['memory_mib']==4096 for x in data['cases']),'manifest is not 2u4g')
    oldpid=int((base/'pid').read_text().strip()); server=Path(os.readlink(f'/proc/{oldpid}/exe'))
    need(server.name=='server' and server.is_file(),'current server unavailable')
    need(current.read_text()==previous.read_text(),'current config changed unexpectedly')
    consumers=[]
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal(): continue
        try:
            exe=os.readlink(proc/'exe'); argv=(proc/'cmdline').read_bytes().split(b'\0')
        except OSError: continue
        need(Path(exe).name!='firecracker','live sandbox; preserve')
        if Path(exe).name in ('server','uvm-ublk-daemon') and str(current).encode() in argv:
            consumers.append((0 if Path(exe).name=='server' else 1,int(proc.name),exe,argv))
    for _,pid,exe,argv in sorted(consumers):
        proc=Path('/proc')/str(pid)
        if not (proc/'exe').exists(): continue
        try:
            if os.readlink(proc/'exe')!=exe or (proc/'cmdline').read_bytes().split(b'\0')!=argv: continue
        except OSError: continue
        os.kill(pid,signal.SIGTERM); deadline=time.monotonic()+30
        while (proc/'exe').exists() and time.monotonic()<deadline: time.sleep(.2)
        need(not (proc/'exe').exists(),'consumer did not stop')
    runtime=Path('/run/aenv-benchmark55'); runtime.mkdir(mode=0o700,exist_ok=True)
    config=previous.read_text().replace(str(base/'h'),str(work/'h')).replace(str(base/'r'),str(runtime/'server'))
    config='\n'.join('snapshot_store = '+json.dumps(str(work/'snapshot-store')) if line.strip().startswith('snapshot_store =') else line for line in config.splitlines())+'\n'; current.write_text(config)
    env=dict(os.environ); env.update(API_ADDR='127.0.0.1:8000',AENV_API_KEY=(base/'api-key').read_text().strip(),AENV_UBLK_DAEMON_BINARY_PATH='/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon',RUST_LOG='info',TMPDIR='/run/aenv-shared-87440b-r4/firecracker',NO_PROXY='localhost,127.0.0.1',no_proxy='localhost,127.0.0.1')
    with (work/'server-build-resume-065.log').open('xb') as out:
        child=subprocess.Popen([str(server),'--config',str(current)],env=env,extra_groups=[0,1205],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        need(child.poll() is None,'build Server exited; inspect server log')
        if subprocess.run(['/usr/bin/curl','--noproxy','*','-fsS','--max-time','2','http://127.0.0.1:8000/health'],capture_output=True,timeout=5).returncode==0: break
        time.sleep(1)
    else: raise RuntimeError('build Server health timeout')
    (base/'pid').write_text(str(child.pid)); ls=subprocess.run(['/usr/local/bin/aenv','ls'],capture_output=True,env=env,timeout=30); need(ls.returncode==0,'adapted CLI did not reach build Server')
    emit({'status':'BENCH55_LOCAL_BUILD_READY','node':'agent1','pid':child.pid,'port':8000,'mode':'local','templatesToBuild':55,'manifest':str(manifest),'manifestSha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),'snapshotStore':str(work/'snapshot-store'),'cliLsExit':ls.returncode})

if __name__=='__main__': main()
