"""Read-only machine/software inventory for the formal 55-template report."""
import json,os,platform,subprocess,time
from pathlib import Path

def run(args):
 try:
  p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,env={**os.environ,'LC_ALL':'C'},check=False)
  return {'exit':p.returncode,'stdout':p.stdout[:20000].decode('utf-8','replace'),'stderr':p.stderr[:2000].decode('utf-8','replace')}
 except Exception as e:return {'error':type(e).__name__}
def read(p):
 try:return Path(p).read_text()[:12000]
 except OSError as e:return {'error':type(e).__name__}
r={'schema':1,'timeUnix':time.time(),'hostname':platform.node(),'architecture':platform.machine(),'kernel':platform.release(),'bootId':read('/proc/sys/kernel/random/boot_id'),'osRelease':read('/etc/os-release'),'lscpu':run(['lscpu','-J']),'numa':run(['numactl','--hardware']),'meminfo':read('/proc/meminfo'),'blockDevices':run(['lsblk','-J','-b','-o','NAME,TYPE,SIZE,MODEL,TRAN,FSTYPE,MOUNTPOINTS']),'filesystems':run(['findmnt','-J','-o','TARGET,SOURCE,FSTYPE,OPTIONS']), 'packages':run(['rpm','-qa','--qf','%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n'])}
r['packages']['stdout']='\n'.join(x for x in r['packages'].get('stdout','').splitlines() if any(k in x.lower() for k in ('kernel','ub','obmm','openssl','rdma','numa','rust','cargo','firecracker','overlaybd')))
r['modules']={n:{k:run(['modinfo','-F',k,n]) for k in ('filename','version','srcversion','vermagic')} for n in ('obmm','ubus','uburma','ummu_core','ublk_drv')}
r['network']={}
for p in sorted(Path('/sys/class/net').iterdir()):
 r['network'][p.name]={'state':read(p/'operstate'),'speedMbps':read(p/'speed'),'mtu':read(p/'mtu'),'driver':run(['ethtool','-i',p.name])}
print('BENCH55_ENVIRONMENT_READONLY='+json.dumps(r,sort_keys=True))
