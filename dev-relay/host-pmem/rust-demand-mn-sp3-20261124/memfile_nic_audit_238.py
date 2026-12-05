"""Read-only NIC/kernel comparison after recovery; never load drivers or change networking."""
import hashlib,json,os,re,subprocess
from pathlib import Path
NEW='6.6.0-aenv-memfile+'
def query(args,limit=16000,pattern=None):
 try:
  p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=30,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
  raw=p.stdout.decode(errors='replace')
  if pattern:raw='\n'.join(x for x in raw.splitlines() if re.search(pattern,x,re.I))
  return {'exit':p.returncode,'stdout':raw[:limit],'truncated':len(raw)>limit,'stderr':p.stderr[:1500].decode(errors='replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}
def main():
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent1':raise RuntimeError('M root required')
 r={'kernel':os.uname().release,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'interfaces':[],'configs':{},'drivers':{}}
 drivers=set()
 for p in Path('/sys/class/net').iterdir():
  row={'name':p.name}
  for key in ('device','device/driver','device/driver/module'):
   q=p/key
   if q.exists():row[key]=str(q.resolve())
  if (p/'device/driver/module').exists():drivers.add((p/'device/driver/module').resolve().name)
  if p.name!='lo' and (p/'device').exists():row['ethtool']=query(['ethtool','-i',p.name],3500)
  r['interfaces'].append(row)
 r['pci']=query(['lspci','-nnk'],30000)
 r['links']=query(['ip','-br','link'],8000)
 configs={}
 for label,path in [('old',Path('/boot/config-'+os.uname().release)),('new',Path('/boot/config-'+NEW))]:
  if not path.is_file():r['configs'][label]={'missing':str(path)};continue
  raw=path.read_bytes();text=raw.decode(errors='replace');values={}
  for line in text.splitlines():
   m=re.match(r'(CONFIG_\w+)=(.*)',line)
   if m:values[m[1]]=m[2]
   m=re.match(r'# (CONFIG_\w+) is not set',line)
   if m:values[m[1]]='n'
  configs[label]=values;r['configs'][label]={'path':str(path),'sha256':hashlib.sha256(raw).hexdigest()}
 if len(configs)==2:r['configChanges']={k:{'old':configs['old'].get(k),'new':configs['new'].get(k)} for k in sorted(set(configs['old'])|set(configs['new'])) if configs['old'].get(k)!=configs['new'].get(k)}
 for name in sorted(drivers):r['drivers'][name]={'old':query(['modinfo','-k',os.uname().release,name],7000),'new':query(['modinfo','-k',NEW,name],7000)}
 pattern=r'Linux version|Command line|EFI|ACPI|PCI|hns|hinic|hisi|ubus|ummu|eth[0-9]|enp|ens[0-9]|firmware|failed|error|unknown symbol|invalid module|disagrees|vermagic|probe'
 r['boots']=query(['journalctl','--list-boots','-n','4','--no-pager'],5000)
 r['previousKernelLog']=query(['journalctl','-k','-b','-1','--no-pager','-o','short-monotonic'],48000,pattern)
 r['currentKernelLog']=query(['dmesg'],20000,pattern)
 r['default']=query(['grubby','--default-kernel'],3000)
 r['bootMounts']=query(['findmnt','--target','/boot','-o','TARGET,SOURCE,FSTYPE,OPTIONS'],3000)
 r['efi']=Path('/sys/firmware/efi').exists();r['grubPaths']={}
 for name in ('/boot/grub/grub.cfg','/boot/grub2/grub.cfg','/etc/grub2.cfg','/etc/grub2-efi.cfg'):
  p=Path(name);r['grubPaths'][name]={'exists':p.exists(),'symlink':p.is_symlink(),'resolved':str(p.resolve())}
 print('MEMFILE_NIC_AUDIT='+json.dumps(r),flush=True)
if __name__=='__main__':main()
