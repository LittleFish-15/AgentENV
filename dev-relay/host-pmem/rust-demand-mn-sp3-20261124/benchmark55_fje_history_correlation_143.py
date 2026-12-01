import json,os,re,subprocess
from pathlib import Path
PIDS=('539457','539976','540029','540030','610886','749494')
TERMS=PIDS+('fje','aenv_01a230e8615b79218871a20d88185104','ubse_borrow_0035')
def scan(path,limit=80):
 try:
  st=path.stat()
  if not path.is_file() or st.st_size>16*1024*1024:return None
  with path.open('rb') as f:f.seek(max(0,st.st_size-8*1024*1024));lines=f.read().decode('utf-8','replace').splitlines()
  rows=[]
  for i,line in enumerate(lines):
   if any(t in line.lower() for t in TERMS):rows.append({'line':i+1,'text':line[:1400]})
  return {'path':str(path),'bytes':st.st_size,'matches':rows[-limit:]}
 except OSError:return None
def main():
 out={'readOnly':True,'node':os.uname().nodename,'systemJournal':{},'auditFiles':[],'fjeProjectLogs':[],'projectInventory':[]}
 for argv,key in ((['/usr/bin/journalctl','--no-pager','-o','short-iso','--since','2026-12-01 16:45:00','--until','2026-12-01 19:30:00','--grep','fje|539457|539976|540029|540030|610886|749494'],'timeRange'),):
  try:
   r=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25,check=False)
   out['systemJournal'][key]={'rc':r.returncode,'text':r.stdout[-40000:].decode('utf-8','replace'),'err':r.stderr[-3000:].decode('utf-8','replace')}
  except Exception as e:out['systemJournal'][key]={'error':str(e)[:300]}
 for p in (Path('/var/log/audit/audit.log'),Path('/var/log/messages'),Path('/var/log/secure')):
  row=scan(p,100)
  if row:out['auditFiles'].append(row)
 base=Path('/home/fje/AgentENV')
 if base.exists():
  for p in list(base.iterdir())[:100]:out['projectInventory'].append({'path':str(p),'dir':p.is_dir(),'size':p.stat().st_size if p.is_file() else None})
  for name in ('log','logs','output','outputs','run','tmp'):
   root=base/name
   if root.is_dir():
    for p in sorted(root.rglob('*')):
     if p.is_file():
      row=scan(p,30)
      if row and row['matches']:out['fjeProjectLogs'].append(row)
      if len(out['fjeProjectLogs'])>=30:break
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
