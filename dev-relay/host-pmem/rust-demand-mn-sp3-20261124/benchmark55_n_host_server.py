import os,json,hashlib,signal,time,socket,subprocess,http.client
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
STORE=Path('/home/jwk/root/benchmark55-import-093/snapshot-store')
SERVER='/opt/aenv-shared-lower-87440b/bin/server'
WORK=Path('/home/jwk/root/benchmark55-host-096')
def need(v,m):
    if not v:raise RuntimeError(m)
def main():
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','N identity differs')
    need(not WORK.exists(),'deployment work already exists; preserve')
    state=json.loads((STORE.parent/'build-state.json').read_bytes())['cases']
    expected={x['build_id'] for x in state.values()};need(len(expected)==55,'template set differs')
    config=BASE/'config.toml';raw=config.read_bytes()
    need(hashlib.sha256(raw).hexdigest()=='7745aca4f5dceca7c15957d35081ef6fe9cfdc60ed3c3ba9dca21b85b98a877f','config changed')
    with socket.socket() as probe:probe.bind(('127.0.0.1',8000))
    consumers=[]
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            exe=os.readlink(proc/'exe');args=(proc/'cmdline').read_bytes();ticks=(proc/'stat').read_text().split(') ',1)[1].split()[19]
        except OSError:continue
        need(Path(exe).name!='firecracker','live sandbox; preserve')
        if Path(exe).name in ('server','uvm-ublk-daemon'):
            need(str(config).encode() in args,'unrelated consumer; preserve')
            consumers.append((Path(exe).name!='server',proc,exe,args,ticks))
    need(any(not x[0] for x in consumers),'old Server missing')
    WORK.mkdir(mode=0o700);(WORK/'previous-config.toml').write_bytes(raw)
    (WORK/'previous-cli').write_bytes(Path('/usr/local/bin/aenv').read_bytes())
    for _,proc,exe,args,ticks in sorted(consumers):
        if not (proc/'exe').exists():continue
        need(os.readlink(proc/'exe')==exe and (proc/'cmdline').read_bytes()==args and (proc/'stat').read_text().split(') ',1)[1].split()[19]==ticks,'process identity changed')
        os.kill(int(proc.name),signal.SIGTERM)
        deadline=time.monotonic()+30
        while (proc/'exe').exists() and time.monotonic()<deadline:time.sleep(.2)
        need(not (proc/'exe').exists(),'consumer failed to stop')
    text=raw.decode();text=chr(10).join('snapshot_store = '+json.dumps(str(STORE)) if l.strip().startswith('snapshot_store =') else l for l in text.splitlines())+chr(10)
    need('rootfs_backing_mode = "local"' in text,'mode differs')
    config.write_text(text)
    env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')}
    env.update(API_ADDR='127.0.0.1:8000',AENV_API_KEY=(BASE/'api-key').read_text().strip(),AENV_UBLK_DAEMON_BINARY_PATH='/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon',NO_PROXY='*',no_proxy='*',TMPDIR='/run/aenv-shared-87440b-r4/firecracker',RUST_LOG='info')
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()!='1':
        with (WORK/'setup-host.log').open('xb') as log:
            result=subprocess.run([SERVER,'--setup-host','--runtime-user','jwk','--runtime-group','jwk','--config',str(config)],env=env,stdout=log,stderr=subprocess.STDOUT,timeout=180)
        need(result.returncode==0,'host setup failed; inspect setup-host.log')
    with (WORK/'server.log').open('xb') as log:
        child=subprocess.Popen([SERVER,'--config',str(config)],env=env,extra_groups=[0,1205],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
    for attempt in range(120):
        need(child.poll() is None,'new Server exited; inspect server.log')
        try:
            c=http.client.HTTPConnection('127.0.0.1',8000,timeout=2);c.request('GET','/health');r=c.getresponse();r.read();ok=r.status==200;c.close()
            if ok:break
        except OSError:pass
        time.sleep(1)
    else:raise RuntimeError('host health timeout')
    need(os.readlink('/proc/'+str(child.pid)+'/ns/net')==os.readlink('/proc/1/ns/net'),'Server network differs from host')
    (BASE/'pid').write_text(str(child.pid))
    c=http.client.HTTPConnection('127.0.0.1',8000,timeout=30);c.request('GET','/v2/templates',headers={'X-API-Key':env['AENV_API_KEY']});r=c.getresponse();data=r.read();need(r.status==200,'catalog HTTP failed');rows=json.loads(data);c.close()
    found={row['buildID'] for row in rows};need(expected<=found,'55 templates missing from API')
    cli=subprocess.run(['/usr/local/bin/aenv','template','ls'],env=env,capture_output=True,timeout=60)
    (WORK/'cli.stdout').write_bytes(cli.stdout);(WORK/'cli.stderr').write_bytes(cli.stderr)
    need(cli.returncode==0,'CLI template ls failed')
    print(json.dumps({'status':'BENCH55_N_HOST_SERVER_READY','pid':child.pid,'address':'127.0.0.1:8000','hostNetwork':True,'expectedTemplates':55,'catalogTemplates':len(rows),'cliExit':cli.returncode,'mode':'local','store':str(STORE)}),flush=True)
if __name__=='__main__':main()
