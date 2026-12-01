"""Resize ublk capacity; preserve Provider and restore only this session's local Server."""
import hashlib,http.client,json,os,signal,stat,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
SERVER='/opt/aenv-shared-lower-87440b/bin/server'
DAEMON='/opt/aenv-shared-lower-87440b/bin/uvm-ublk-daemon'
OUT=Path('/home/jwk/root/benchmark55-ublk-2048-108')
PARAM=Path('/sys/module/ublk_drv/parameters/ublks_max')

def need(v,m):
    if not v:raise RuntimeError(m)

def command(argv):
    r=subprocess.run(argv,capture_output=True,text=True,timeout=60)
    print(json.dumps({'command':argv,'exit':r.returncode,'stdout':r.stdout[-2000:],'stderr':r.stderr[-2000:]}),flush=True)
    need(r.returncode==0,'command failed; preserve evidence')

def processes():
    rows=[]
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():continue
        try:
            exe=os.readlink(p/'exe');argv=(p/'cmdline').read_bytes().split(b'\0')
            if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker'):continue
            need(Path(exe).name!='firecracker','live guest present; stop before changing anything')
            need(exe in (SERVER,DAEMON) and str(BASE/'config.toml').encode() in argv,'unrelated runtime present; preserve')
            rows.append((int(p.name),exe,argv,(p/'stat').read_text().split(') ',1)[1].split()[19]))
        except FileNotFoundError:continue
    return rows

def start_server():
    env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')}
    env.update(API_ADDR='127.0.0.1:8000',AENV_API_KEY=(BASE/'api-key').read_text().strip(),AENV_UBLK_DAEMON_BINARY_PATH=DAEMON,NO_PROXY='*',no_proxy='*',TMPDIR='/run/aenv-shared-87440b-r4/firecracker',RUST_LOG='info')
    with (OUT/'server.log').open('xb') as log:
        child=subprocess.Popen([SERVER,'--config',str(BASE/'config.toml')],env=env,extra_groups=[0,1205],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
    for _ in range(100):
        need(child.poll() is None,'restored server exited; inspect scoped server.log')
        try:
            c=http.client.HTTPConnection('127.0.0.1',8000,timeout=2);c.request('GET','/health');r=c.getresponse();r.read();ok=r.status==200;c.close()
            if ok:
                need(os.readlink('/proc/'+str(child.pid)+'/ns/net')==os.readlink('/proc/1/ns/net'),'server not in host network')
                (BASE/'pid').write_text(str(child.pid));return child.pid
        except OSError:pass
        time.sleep(1)
    raise RuntimeError('restored server health timeout')

def main():
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0] in ('agent1','agent2'),'identity differs')
    need(not OUT.exists(),'prior maintenance exists; reconcile before retry')
    raw=(BASE/'config.toml').read_bytes();need(b'rootfs_backing_mode = "local"' in raw,'current mode changed')
    rows=processes();need(sum(x[1]==SERVER for x in rows)==1,'expected exactly one scoped server')
    expected={SERVER:'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c',DAEMON:'f999382ff063db5b13c23e14f1b54d99de70e3982b1ece15493a1e0f7ae0aa1d'}
    for p,digest in expected.items():need(hashlib.sha256(Path(p).read_bytes()).hexdigest()==digest,'runtime binary changed')
    need(PARAM.read_text().strip() in ('64','2048'),'unexpected current ublk capacity')
    OUT.mkdir(mode=0o700);(OUT/'config-before.toml').write_bytes(raw)
    before=PARAM.read_text().strip();stopped=False;pid=None
    try:
        if before!='2048':
            if stat.S_IMODE(PARAM.stat().st_mode)&0o200:
                PARAM.write_text('2048\n')
            else:
                (OUT/'module-parameters-before.json').write_text(json.dumps({p.name:p.read_text().strip() for p in PARAM.parent.iterdir()}))
                for p,exe,argv,ticks in sorted(rows,key=lambda r:r[1]!=SERVER):
                    q=Path('/proc')/str(p)
                    if not (q/'exe').exists():continue
                    need(os.readlink(q/'exe')==exe and (q/'cmdline').read_bytes().split(b'\0')==argv and (q/'stat').read_text().split(') ',1)[1].split()[19]==ticks,'process identity changed')
                    os.kill(p,signal.SIGTERM);stopped=True
                    for _ in range(150):
                        if not (q/'exe').exists():break
                        time.sleep(.2)
                    need(not (q/'exe').exists(),'scoped runtime did not stop')
                for _ in range(100):
                    if not list(Path('/dev').glob('ublkb*')) and not list(Path('/dev').glob('ublkc*')) and Path('/sys/module/ublk_drv/refcnt').read_text().strip()=='0':break
                    time.sleep(.2)
                else:raise RuntimeError('ublk devices/references remain; module preserved')
                need(not list(Path('/sys/module/ublk_drv/holders').iterdir()),'module holders remain')
                command(['/usr/sbin/modprobe','-r','ublk_drv'])
                try:command(['/usr/sbin/modprobe','ublk_drv','ublks_max=2048'])
                except Exception:
                    if not PARAM.exists():command(['/usr/sbin/modprobe','ublk_drv','ublks_max=64'])
                    raise
                device=Path('/dev/ublk-control')
                for _ in range(50):
                    if device.exists():break
                    time.sleep(.1)
                need(device.exists() and stat.S_ISCHR(device.stat().st_mode),'ublk control missing')
                os.chown(device,0,1205);device.chmod(0o660)
        need(PARAM.read_text().strip()=='2048','capacity readback differs')
    finally:
        if stopped and PARAM.exists():pid=start_server()
    need((BASE/'config.toml').read_bytes()==raw,'server config unexpectedly changed')
    result={'status':'UBLK_2048_APPLIED','node':os.uname().nodename,'previous':before,'actual':PARAM.read_text().strip(),'restoredServerPid':pid,'mode':'local','providerChanged':False,'persistentAcrossReboot':False}
    (OUT/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)

if __name__=='__main__':main()
