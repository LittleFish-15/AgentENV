"""Recover genuine166 periodic endpoint samples and command outcome signatures."""
import hashlib,json,os,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
STAGE=BASE.parent/'benchmark55-ub-formal-166'
OUT=Path('/home/jwk/root/benchmark55-endpoint-recovery-168')
RUN='d36b437456e747a4b9efc4e88fe5689b'
BOOTS={'agent1':'1e92d6eb-2614-47ea-95f0-92acf113bad3','agent2':'c1d97db2-0fc3-41bb-a825-4710682be5c5'}
# Authenticated167 receipts: latest end of replay across all110 Guests.
ALL_FINISHED=1796188897.3056095
def need(x,m):
 if not x:raise RuntimeError(m)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def main():
 host=os.uname().nodename.split('.')[0];need(os.geteuid()==0 and host in BOOTS,'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOTS[host],'boot changed')
 need(not OUT.exists(),'prior audit exists; preserve');OUT.mkdir(mode=0o700)
 report={'node':host,'run':RUN,'readOnly':True,'allNodesReplayFinishedLocalUnix':ALL_FINISHED,'timeUnix':time.time(),
   'outcomes':[],'nonzeroOutputs':[],'sampleCandidates':[],'samplingLimits':[]}
 actions=json.loads((STAGE/'benchmark55-replay-actions.private.json').read_bytes())
 for name in sorted(actions):
  work=STAGE/name;value=json.loads((work/'result.json').read_bytes())
  rows=value['rows'];report['outcomes'].append({'case':name,'steps':len(rows),'signature':hashlib.sha256(json.dumps(
      [(r['index'],r['commandSha256'],r['transportExit'],r['commandExit'],r['delaySeconds'],r.get('commandTimedOut',False)) for r in rows],separators=(',',':')).encode()).hexdigest(),
      'nonzero':[[r['index'],r['commandExit']] for r in rows if r['commandExit']!=0]})
  for r in rows:
   if r['commandExit']==0:continue
   row={'case':name,'index':r['index'],'exit':r['commandExit']}
   for suffix in ('stdout','stderr'):
    p=work/('%03d.%s'%(r['index'],suffix));row[suffix]={'bytes':p.stat().st_size,'sha256':sha(p)}
   report['nonzeroOutputs'].append(row)
 # Sample timestamps are host wall-clock measurements, not proof of exact
 # cross-host simultaneity. Keep original values and relay scheduling evidence.
 samples=STAGE/'samples.jsonl';candidates=[];nearest_before=None;first_reduced_fc=None
 with samples.open('rb') as f:
  for number,line in enumerate(f,1):
   try:d=json.loads(line)
   except ValueError:continue
   if 'sampleError' in d:continue
   fc=[p for p in d.get('processes',[]) if Path(p['exe']).name=='firecracker'];stamp=d['timeUnix']
   if len(fc)==55 and stamp<ALL_FINISHED:nearest_before=(number,line,d)
   if stamp>=ALL_FINISHED:
    if len(fc)==55:candidates.append((number,line,d))
    elif first_reduced_fc is None:first_reduced_fc={'line':number,'timeUnix':stamp,'count':len(fc)}
 report['firstReducedFCObserved']=first_reduced_fc
 selected=[]
 if candidates:selected=[candidates[0]]+([candidates[-1]] if len(candidates)>1 else [])
 elif nearest_before:selected=[nearest_before];report['samplingLimits'].append('No periodic sample with55 FC after the latest known replay finish; preceding sample is not a completed endpoint.')
 for number,line,d in selected:
  p=OUT/('sample-line-%d.json'%number);p.write_bytes(line)
  fc=[x for x in d['processes'] if Path(x['exe']).name=='firecracker']
  row={k:d.get(k) for k in ('timeUnix','memory','providerPhase','bindings','poolBytes','poolCount','volumeCount','rootJournal')}
  row.update(line=number,sha256=hashlib.sha256(line).hexdigest(),file=str(p),afterAllFinished=d['timeUnix']>=ALL_FINISHED,firecrackerCount=len(fc),
    firecrackerTotals={k:sum(x.get(k,0) for x in fc) for k in ('Rss','Pss','Pss_Anon','Pss_File','Pss_Shmem')},
    processTotals={k:sum(x.get(k,0) for x in d['processes']) for k in ('Rss','Pss','Pss_Anon','Pss_File','Pss_Shmem')},
    directory={k:v for k,v in d.get('directory',{}).items() if k!='sampleUnits'})
  report['sampleCandidates'].append(row)
 report['qualifyingSampleCount']=len(candidates)
 for label in ('baseline','after-delete'):
  p=STAGE/(label+'.json');d=json.loads(p.read_bytes());root={k:d.get(k) for k in ('timeUnix','memory','lowerResidentBytes','lowerFileBytes','bindings','poolBytes','poolCount','volumeCount')}
  report[label]={'sha256':sha(p),**root}
 # Re-read small actual summaries; do not copy full workload outputs to GitHub.
 summary=json.loads((STAGE/'summary.json').read_bytes())
 status=summary['providerStatusAfter'];root=status['root'];directory=status['directory']
 report['bindingEvidence']={'root':{k:root[k] for k in ('bindings','volumeCount','poolCount','poolBytes','sampleBindingIndices','journal')},
   'directory':directory}
 report['samplingLimits'].extend(['Periodic166 samples did not run mincore; exact completed-pre-delete lower residency is unavailable.',
  'after-delete mincore is retained under its actual phase and cannot be relabeled pre-delete.',
  'Nonzero stdout includes random completion markers; differing stdout hashes alone do not establish semantic divergence.'])
 (OUT/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
