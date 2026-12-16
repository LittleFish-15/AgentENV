"""Read-only ownership and boot compatibility check. No device opens or credentials."""
import hashlib,json,os,re,subprocess,stat
from pathlib import Path as P
K='6.6.0-aenv-memfile+'
def run(*a):
 try:
  x=subprocess.run(a,capture_output=True,timeout=35,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL)
  return [x.returncode,(x.stdout+x.stderr)[:1200].decode(errors='replace').strip()]
 except (OSError,subprocess.TimeoutExpired):return [-1,'unavailable']
def meta(p):
 try:
  s=p.lstat()
  d=[s.st_uid,oct(s.st_mode),str(p.resolve())]
  if stat.S_ISREG(s.st_mode) and s.st_size<64000000:d.append(hashlib.sha256(p.read_bytes()).hexdigest())
  return d
 except OSError:return None
if os.geteuid() or os.uname().nodename.split('.')[0] not in ['agent1','agent2']:raise RuntimeError('unexpected host')
R=P('/home/jwk/root')
S=R/'relay-sp3-20261124'
sock=P('/run/ubm/socket/ubm_nuds/restconf.sock')
paths=[S/'entry.py',R/'root-start.sh',P('/root/agentenv-mn-sp3/root-start.sh'),P('/boot/vmlinuz-'+K),P('/boot/initramfs-'+K+'.img'),sock,P('/dev/kvm'),P('/dev/ublk-control'),P('/dev/obmm')]
d={'host':os.uname().nodename,'metadata':{str(p):meta(p) for p in paths},'services':[]}
e=json.loads((S/'enrollment.json').read_text())
d['entry']=[e.get('node'),e.get('entrySha256'),e.get('identity',{}).get('kernel'),e.get('identity',{}).get('bootId')]
for p in P('/proc').glob('[0-9]*'):
 try:
  name=(p/'comm').read_text().strip()
  if name not in ['server','agentenv-ub-pro','uvm-ublk-daemon','firecracker','ubsmd','ubm','ubse']:continue
  exe=os.readlink(p/'exe')
  configs=[a for a in (p/'cmdline').read_bytes().decode(errors='replace').split(chr(0)) if re.fullmatch(r'/(?:etc|opt|home|run|var|root)/[a-zA-Z0-9_./+-]+\.(?:toml|json|yaml)',a)]
  units=re.findall(r'[a-zA-Z0-9_.@-]+\.service',(p/'cgroup').read_text())
  d['services'].append([p.name,p.stat().st_uid,exe,configs[:3],units[:3]])
 except OSError:continue
d['fcCount']=sum('firecracker' in r[2] for r in d['services'])
d['services']=d['services'][:22]
d['ubmSocket']=sock.is_socket()
d['drivers']={}
for dev in P('/sys/class/net').iterdir():
 link=dev/'device/driver/module'
 if not link.exists():continue
 mod=link.resolve().name
 if mod not in d['drivers']:
  rc,path=run('modinfo','-k',K,'-n',mod)
  d['drivers'][mod]=[rc,path,run('matchpathcon','-V',path) if not rc and path.startswith('/') else None]
d['labels']=run('restorecon','-nRFv','/usr/lib/modules/'+K,'/boot/vmlinuz-'+K,'/boot/initramfs-'+K+'.img')
d['menuCount']=P('/boot/efi/EFI/openEuler/grub.cfg').read_text().count("menuentry 'AgentENV memfile "+K+"'")
d['selftest']=meta((R/('memfile-install-prepare-227' if d['host'].startswith('agent1') else 'memfile-kernel-ready-232')/'files/obmm_demand_test'))
d['hugeMounts']=[l.split()[1] for l in P('/proc/mounts').read_text().splitlines() if l.split()[2]=='hugetlbfs']
print('MEMFILE_245='+json.dumps(d,sort_keys=True),flush=True)
