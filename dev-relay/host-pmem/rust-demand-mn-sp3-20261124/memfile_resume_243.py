"""Read-only memfile readiness. No device opens or service changes."""
import os,json,subprocess,hashlib
from pathlib import Path as P
def read(p):
 try:return P(p).read_text().strip()
 except OSError:return ''
def cmd(*args):
 try:
  q=subprocess.run(args,capture_output=True,text=True,timeout=8,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  return q.stdout.strip()[:1400] if not q.returncode else 'rc='+str(q.returncode)
 except (OSError,subprocess.TimeoutExpired):return 'unavailable'
def sha(p):
 if p.resolve()!=p or not p.is_file() or p.stat().st_size>300*1024*1024:return 'missing_or_unexpected'
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
host=os.uname().nodename.split('.')[0]
if host not in ('agent1','agent2') or os.geteuid()!=0:raise RuntimeError('host differs')
base=P('/home/jwk/root')
files=base/('memfile-install-prepare-227' if host=='agent1' else 'memfile-kernel-ready-232')/'files'
rel=os.uname().release
test='6.6.0-aenv-memfile+'
efi='/boot/efi/EFI/openEuler/'
r=dict(host=host,boot=read('/proc/sys/kernel/random/boot_id'),kernel=rel,default=cmd('grubby','--config-file='+efi+'grub.cfg','--default-kernel'),grub=[l for l in cmd('grub2-editenv',efi+'grubenv','list').splitlines() if l.startswith(('saved_entry=','next_entry='))],menu='AgentENV memfile '+test in read(efi+'grub.cfg'),net=cmd('ip','-br','link','show','up').splitlines()[:10],selinux=cmd('getenforce'))
r['images']={n:cmd('ls','-lZ','/boot/'+n) for n in ['vmlinuz-'+test,'initramfs-'+test+'.img']}
r['artifacts']={n:sha(files/n) for n in ['server','agentenv-ub-provider','aenv-export-memory','firecracker','obmm_demand_test']}
r['dir']=str(files)
r['kernelConfig']={k:[l for l in read('/boot/config-'+k).splitlines() if l.startswith(('CONFIG_OBMM','CONFIG_MEMFD','CONFIG_BLK_DEV_UBLK','CONFIG_HUGETLBFS='))] for k in {rel,test}}
r['devices']=[p.name for p in P('/dev').iterdir() if p.name.startswith(('obmm','ubpmem','lcne','kvm','ublk-control'))][:32]
r['modules']=[l.split()[0] for l in read('/proc/modules').splitlines() if l.startswith(('obmm','ub','kvm','lcne'))]
r['memory']=[l for l in read('/proc/meminfo').splitlines() if l.startswith(('MemAvailable','Huge','Hugetlb'))]
r['huge']={p.name:[read(p/n) for n in ['nr_hugepages','free_hugepages','resv_hugepages']] for p in P('/sys/kernel/mm/hugepages').glob('hugepages-*')}
r['processes']=[l for l in cmd('ps','-C','server,firecracker,agentenv-ub-provider,uvm-ublk-daemon,mem_char,lcne','-o','pid,user,comm').splitlines()][:22]
r['ports']=cmd('ss','-Hlnt','sport = :8000')
r['tools']={n:cmd('which',n) for n in ['lcne','ub-decoder-client.sh','aenv']}
r['stages']=[p.name for p in base.glob('memfile-*') if p.is_dir()][-25:]
print('MEMFILE_243_READONLY='+json.dumps(r,sort_keys=True),flush=True)
