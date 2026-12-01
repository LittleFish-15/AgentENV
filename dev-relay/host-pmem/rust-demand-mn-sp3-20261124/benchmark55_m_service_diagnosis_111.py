import json,os,subprocess,http.client
from pathlib import Path
def main():
    if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent1':raise RuntimeError('M identity differs')
    rows=[]
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():continue
        try:
            exe=os.readlink(p/'exe')
            if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker','agentenv-ub-provider'):continue
            args=(p/'cmdline').read_bytes().split(b'\0');refs=[]
            for fd in (p/'fd').iterdir():
                try:target=os.readlink(fd)
                except OSError:continue
                if any(s in target for s in ('/dev/ublk','/dev/obmm','upper.')):refs.append(target)
            rows.append({'pid':int(p.name),'exe':exe,'args':[x.decode(errors='replace') for x in args if x],'cgroup':(p/'cgroup').read_text(),'network':os.readlink(p/'ns/net'),'references':refs[:80]})
        except OSError:continue
    logs={}
    for name in ('server.log','server-recovery.log','firecracker-processes.json'):
        p=Path('/home/jwk/root/benchmark55-ublk-2048-108')/name
        if p.exists():
            with p.open('rb') as f:f.seek(max(0,p.stat().st_size-12000));logs[name]=f.read().decode(errors='replace')
    r=subprocess.run(['/usr/sbin/ss','-lntp'],capture_output=True,text=True,timeout=15)
    health={}
    for path in ('/health','/healthz'):
        try:
            c=http.client.HTTPConnection('127.0.0.1',8000,timeout=3);c.request('GET',path);v=c.getresponse();health[path]={'status':v.status,'body':v.read(2048).decode(errors='replace')};c.close()
        except Exception as e:health[path]={'error':str(e)}
    print(json.dumps({'readOnly':True,'processes':rows,'listeners':r.stdout,'logs':logs,'health':health,'ublksMax':Path('/sys/module/ublk_drv/parameters/ublks_max').read_text().strip(),'ublkRefcnt':Path('/sys/module/ublk_drv/refcnt').read_text().strip()}),flush=True)
if __name__=='__main__':main()
