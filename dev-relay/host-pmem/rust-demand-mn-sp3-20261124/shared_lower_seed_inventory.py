import argparse,json,os,stat,hashlib
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 if os.geteuid()!=0 or Path('/proc/sys/kernel/random/boot_id').read_text().strip()!=a.boot_id:raise RuntimeError('identity differs')
 rows=[]
 for root in ['/etc/aenv/ub','/var/lib/aenv-ub-sdk','/opt/aenv-layered-006-012107ba','/root/aenv-t0005']:
  base=Path(root)
  if not base.exists():rows.append({'path':root,'present':False});continue
  for parent,dirs,files in os.walk(base,followlinks=False):
   dirs[:]=sorted(d for d in dirs if not Path(parent,d).is_symlink())
   if len(Path(parent).relative_to(base).parts)>=4:dirs[:]=[]
   for name in sorted(files):
    q=Path(parent,name);s=q.lstat();row={'path':str(q),'uid':s.st_uid,'gid':s.st_gid,'mode':oct(stat.S_IMODE(s.st_mode)),'bytes':s.st_size}
    if q.suffix=='.json' and stat.S_ISREG(s.st_mode) and s.st_size<131072:
     try:
      cfg=json.loads(q.read_bytes());row['keys']=list(cfg)[:40]
      if isinstance(cfg,dict) and isinstance(cfg.get('sdk'),dict):
       row['identity']={k:cfg.get(k) for k in ('run','node','ownerNode','peerNode')}
       row['sdk']={k:cfg['sdk'].get(k) for k in ('uid','gid','adapter','adapterSha256','region')}
       row['tlsFiles']={k:(cfg.get(k) or {}).get('files') for k in ('tlsClient','tlsServer')}
     except Exception as e:row['parseError']=type(e).__name__
    rows.append(row)
    if len(rows)>=300:raise RuntimeError('inventory bound exceeded')
 print(json.dumps({'status':'SHARED_LOWER_PERSISTENT_SEED_INVENTORY','node':os.uname().nodename,'files':rows}))
if __name__=='__main__':main()
