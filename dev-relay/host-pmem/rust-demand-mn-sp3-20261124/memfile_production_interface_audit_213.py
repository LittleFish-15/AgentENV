"""Bounded read-only inventory of memory sharing production interfaces. No SDK initialization."""
import hashlib,json,os,platform,re,stat,subprocess,time
from pathlib import Path

def run(args,limit=16000):
 try:
  p=subprocess.run(args,capture_output=True,timeout=15,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL)
  return {'exit':p.returncode,'stdout':p.stdout[:limit].decode('utf-8','replace'),'stderr':p.stderr[:1500].decode('utf-8','replace')}
 except Exception as e:return {'error':type(e).__name__}

def read(path,limit=12000):
 try:return Path(path).read_text(errors='replace')[:limit]
 except OSError as e:return {'error':type(e).__name__}

def walk_files(base,depth,limit):
 root=Path(base)
 if not root.is_dir():return []
 rows=[];count=0
 for parent,dirs,files in os.walk(root,followlinks=False):
  dirs[:]=sorted(d for d in dirs if not Path(parent,d).is_symlink())
  if len(Path(parent).relative_to(root).parts)>=depth:dirs[:]=[]
  for name in sorted(files):
   count+=1
   if count>limit:return rows
   rows.append(Path(parent,name))
 return rows

r={'schema':1,'timeUnix':time.time(),'hostname':platform.node(),'kernel':platform.release(),'architecture':platform.machine(),'bootId':read('/proc/sys/kernel/random/boot_id'),
'osRelease':read('/etc/os-release'),'memory':read('/proc/meminfo'),'devices':{},'tools':{},'headers':[],'libraries':[]}
for p in ('/dev/kvm','/dev/obmm','/dev/obmm_pmem'):
 try:
  s=os.stat(p);r['devices'][p]={'mode':oct(stat.S_IMODE(s.st_mode)),'char':stat.S_ISCHR(s.st_mode),'device':s.st_rdev}
 except OSError as e:r['devices'][p]={'error':type(e).__name__}
r['moduleParameters']={str(p):read(p,4096) for p in sorted(Path('/sys/module/obmm/parameters').glob('*'))}
r['modules']=run(['lsmod']);r['services']=run(['systemctl','list-units','--all','--no-pager','--plain','--no-legend'],32000)
r['services']['stdout']='\n'.join(x for x in r['services'].get('stdout','').splitlines() if re.search(r'obmm|ubsm|ubse|lcne|decoder|aenv|agentenv',x,re.I))
r['processNames']=run(['ps','-eo','pid,uid,comm'],32000)
r['processNames']['stdout']='\n'.join(x for x in r['processNames'].get('stdout','').splitlines() if re.search(r'obmm|ubsm|ubse|lcne|decoder|aenv|agentenv|firecracker',x,re.I))
r['sockets']=run(['ss','-xlH'],24000)
r['sockets']['stdout']='\n'.join(x for x in r['sockets'].get('stdout','').splitlines() if re.search(r'obmm|ubsm|ubse|lcne|decoder|aenv|agentenv',x,re.I))
packages=run(['rpm','-qa','--qf','%{NAME}\n'],100000)
names=[x for x in packages.get('stdout','').splitlines() if re.search(r'ubsm|ubs-mem|ub-memory|lcne|ubse|obmm|ubus',x,re.I)][:30]
r['packages']={n:run(['rpm','-qi',n],4000) for n in names}
candidates=[]
for name in names:
 listing=run(['rpm','-ql',name],24000)
 candidates.extend(Path(x) for x in listing.get('stdout','').splitlines() if x.startswith('/'))
for base in ('/usr/include','/usr/local/include','/opt/ubsm','/opt/ubsmem','/opt/ubs_mem','/opt/ubse','/opt/ub-memory','/usr/local/ubsm'):
 candidates.extend(walk_files(base,4,4000))
seen=set();symbol=re.compile(r'decoder|decode|translate|export|import|lease|shmem|tokenid|\buba\b|\bhpa\b',re.I)
for p in candidates:
 text=str(p)
 if text in seen:continue
 seen.add(text)
 if p.suffix not in ('.h','.hpp') or not re.search(r'ub|decoder|mami|lcne',text,re.I):continue
 try:
  s=p.stat()
  if not stat.S_ISREG(s.st_mode) or s.st_size>512*1024:continue
  raw=p.read_bytes();lines=raw.decode('utf-8','replace').splitlines();keep=set()
  for i,line in enumerate(lines):
   if symbol.search(line):keep.update(range(max(0,i-3),min(len(lines),i+7)))
  if keep:r['headers'].append({'path':text,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'declarations':[{'line':i+1,'text':lines[i][:300]} for i in sorted(keep)][:220]})
 except OSError:continue
 if len(r['headers'])>=35:break
for tool in ('ubsectl','ubse','ub-memory-decoder','ub-decoder-client.sh','cargo','rustc','gcc','clang'):
 r['tools'][tool]=run(['/usr/bin/which',tool],1000)
ld=run(['ldconfig','-p'],50000)
r['libraries']=[x for x in ld.get('stdout','').splitlines() if re.search(r'ubsm|ubse|ubs_mem|decoder|lcne',x,re.I)][:45]
r['buildRoots']={p:{'exists':Path(p).is_dir()} for p in ('/root/agentenv-sp3','/home/jwk/.rustup/toolchains','/opt/aenv-direct-origin-e1c2798','/home/jwk/root')}
r['kernelConfig']=run(['sh','-c',"if test -r /boot/config-$(uname -r); then /usr/bin/grep -E 'CONFIG_(OBMM|NUMA|KVM|MEMFD|USERFAULTFD|HUGETLB)' /boot/config-$(uname -r); fi"],10000)
print('MEMFILE_PRODUCTION_INTERFACE_AUDIT='+json.dumps(r,sort_keys=True),flush=True)
