import json,os,re,stat,subprocess
from pathlib import Path

def main():
 node=os.uname().nodename.split('.')[0]
 name='aenv_01a230e8615b79218871a20d88185104'
 out={'readOnly':True,'node':node,'objectName':name,'logs':{},'records':{},'device':{},'journals':{}}
 for p in (Path('/var/log/ubsm/ubsmd.log'),Path('/var/log/ubsm/ubsmd.audit.log')):
  if not p.exists():continue
  st=p.stat();out['logs'][str(p)]={'bytes':st.st_size,'matches':[]}
  with p.open(errors='replace') as f:
   for n,line in enumerate(f,1):
    if name in line or '01a230e8-615b-7921-8871-a20d88185104' in line:
     out['logs'][str(p)]['matches'].append({'line':n,'text':line.rstrip()[:1200]})
     if len(out['logs'][str(p)]['matches'])>=100:break
 q=Path('/dev/shm/ubsm_records')
 if q.exists():
  st=q.stat();out['records']={'path':str(q),'mode':oct(stat.S_IMODE(st.st_mode)),'uid':st.st_uid,'gid':st.st_gid,'bytes':st.st_size,'kind':'regular' if stat.S_ISREG(st.st_mode) else 'other'}
 for p in Path('/sys/devices/obmm').glob('obmm_shmdev*'):
  try:
   raw=(p/'priv').read_bytes()[:512];size=int((p/'priv_len').read_text());text=raw[:size].decode('ascii','replace')
   if name in text or '01a230e8' in text:out['device'][p.name]={'type':(p/'type').read_text().strip(),'priv_len':size,'privText':text[:400]}
  except OSError:out['device'][p.name]={'readError':True}
 for p in (Path('/var/lib/aenv-ub-sdk/benchmark55-100/state/sdk.json'),Path('/run/aenv-benchmark55-100/state/root.json')):
  if p.exists():out['journals'][str(p)]=json.loads(p.read_bytes())
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
