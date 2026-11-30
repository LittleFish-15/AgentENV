import argparse,json,os,re,subprocess
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent1' or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 base=Path('/home/jwk/root/shared-lower-87440b/server-r4');pid=int((base/'pid').read_text())
 count=0
 for root in [base/'h/logs',Path('/run/aenv-shared-87440b-r4/firecracker')]:
  for parent,dirs,files in os.walk(root):
   if len(Path(parent).relative_to(root).parts)>4:dirs[:]=[];continue
   for name in files:
    q=Path(parent)/name
    if not any(s in name.lower() for s in ('log','serial','stderr','stdout','console')):continue
    if not q.is_file() or q.is_symlink():continue
    count+=1
    if count>40:break
    with q.open('rb') as f:f.seek(max(0,q.stat().st_size-16000));raw=f.read(16000).decode('utf8','replace')
    lines=[x[:2000] for x in raw.splitlines() if not re.search(r'(?i)token|password|authorization|api.key|private.key',x)]
    print(json.dumps({'log':str(q),'tail':lines[-70:]}))
 for args in [['ip','addr'],['ip','route'],['ip','netns','list'],['ss','-tn']]:
  r=subprocess.run(['/usr/bin/nsenter','-t',str(pid),'-n','--']+args,capture_output=True,text=True,timeout=10)
  print(json.dumps({'command':args,'exit':r.returncode,'stdout':r.stdout[:12000],'stderr':r.stderr[:1000]}))
 print(json.dumps({'status':'GUEST_READY_TIMEOUT_DIAGNOSTICS'}))
if __name__=='__main__':main()