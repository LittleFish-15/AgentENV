import json,os,re
from pathlib import Path

def tail_matches(path,terms,limit=160):
 if not path.exists():return {'absent':True}
 size=path.stat().st_size
 with path.open('rb') as f:f.seek(max(0,size-8*1024*1024));raw=f.read()
 lines=raw.decode('utf-8','replace').splitlines();found=[]
 for i,line in enumerate(lines):
  if any(term in line for term in terms):
   lo=max(0,i-2);hi=min(len(lines),i+4)
   found.append({'lineInTail':i+1,'context':[x[:1600] for x in lines[lo:hi]]})
 return {'bytes':size,'scannedTailBytes':len(raw),'matches':found[-limit:]}
def main():
 node=os.uname().nodename.split('.')[0]
 name='aenv_01a230e8615b79218871a20d88185104'
 out={'readOnly':True,'node':node,'object':name,'logs':{}}
 for path in (Path('/var/log/ubsm/ubsmd.log'),Path('/var/log/ubsm/ubsmd.audit.log')):
  out['logs'][str(path)]=tail_matches(path,(name,'ShmUnimport','errCode=800','ret: 800'))
 for base in (Path('/var/log/ubse'),Path('/var/log/ubse_mem'),Path('/var/log/ubsm')):
  if not base.exists():continue
  for path in sorted(base.glob('*.log'))[:40]:
   if str(path) in out['logs']:continue
   out['logs'][str(path)]=tail_matches(path,(name,'errCode=800','ret: 800'),40)
 print(json.dumps(out),flush=True)
if __name__=='__main__':main()
