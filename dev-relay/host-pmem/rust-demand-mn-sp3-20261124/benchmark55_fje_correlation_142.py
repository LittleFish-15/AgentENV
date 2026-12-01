import json,os,subprocess
from pathlib import Path

def run(argv,limit=24000):
 try:
  r=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20,check=False)
  return {'rc':r.returncode,'stdout':r.stdout[-limit:].decode('utf-8','replace'),'stderr':r.stderr[-4000:].decode('utf-8','replace')}
 except Exception as e:return {'error':str(e)[:400]}
def main():
 out={'readOnly':True,'node':os.uname().nodename,'fjeProcesses':[],'units':None,'journal':None,'mounts':[],'ubseObjectLines':[]}
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');cmd=(p/'cmdline').read_bytes().replace(b'\0',b' ').decode('utf-8','replace')
   if '/home/fje/' in exe or '/home/fje/' in cmd or 'fje' in Path(exe).name.lower():out['fjeProcesses'].append({'pid':int(p.name),'exe':exe,'cmdline':cmd[:1200]})
  except (FileNotFoundError,ProcessLookupError,PermissionError):continue
 out['units']=run(['/usr/bin/systemctl','list-units','--all','--type=service','--no-pager','--plain'])
 out['unitFiles']=run(['/usr/bin/systemctl','list-unit-files','--type=service','--no-pager'])
 # Keep journal scope read-only and bounded; identify fje-related units before querying logs.
 names=set()
 for row in out['units']['stdout'].splitlines()+out['unitFiles']['stdout'].splitlines():
  if 'fje' in row.lower():
   names.add(row.split()[0])
 out['fjeUnitNames']=sorted(names)[:20]
 logs=[]
 for unit in sorted(names)[:10]:
  r=run(['/usr/bin/journalctl','--no-pager','-o','short-iso','-u',unit,'--since','2026-12-01 16:45:00','--until','2026-12-01 19:30:00'],16000)
  logs.append({'unit':unit,**r})
 out['journal']=logs
 out['mounts']=[x for x in Path('/proc/self/mountinfo').read_text().splitlines() if 'fje' in x.lower() or 'obmm' in x.lower()]
 for path in (Path('/var/log/ubse/ubse_mem_scheduler.log'),Path('/var/log/ubsm/ubsmd.log')):
  if not path.exists():continue
  with path.open('rb') as f:f.seek(max(0,path.stat().st_size-12*1024*1024));lines=f.read().decode('utf-8','replace').splitlines()
  target='aenv_01a230e8615b79218871a20d88185104';found=[x for x in lines if target in x and ('UnImport' in x or 'Borrow' in x or 'ShmDelete' in x or 'Detach' in x or 'refCount' in x)]
  out['ubseObjectLines'].append({'path':str(path),'bytes':path.stat().st_size,'matches':found[-50:]})
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
