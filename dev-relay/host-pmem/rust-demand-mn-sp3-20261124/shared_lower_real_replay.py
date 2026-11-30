import argparse,hashlib,http.client,json,os,secrets,subprocess,time,urllib.parse
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
TEMPLATE='01a21c5a-b2bf-7400-94a3-f860187d7df7'
def need(x,m):
 if not x:raise RuntimeError(m)
def call(method,path,headers=None,body=None,timeout=30):
 c=http.client.HTTPConnection('127.0.0.1',19385,timeout=timeout)
 try:
  c.request(method,path,body,headers or {});r=c.getresponse();data=r.read(1048577);need(len(data)<=1048576,'response oversized');return r.status,data
 finally:c.close()
def require(result,codes,label):
 code,data=result;need(code in codes,label+' HTTP '+str(code));return data
def main():
 import concurrent.futures,shlex,re,threading
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);ap.add_argument('--inside',action='store_true');a=ap.parse_args()
 need(os.geteuid()==0 and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 host=os.uname().nodename.split('.')[0];need(host in ('agent1','agent2'),'hostname differs')
 stage=BASE.parent/'real-replay-054';cli=Path('/opt/aenv-origin-fix-bc408d/bin/aenv')
 need(hashlib.sha256(cli.read_bytes()).hexdigest()=='4ca811b81cf3020666a516b144f4ae272dcac197d08666960673c225fc15c082','CLI differs')
 if not a.inside:
  pid=int((BASE/'pid').read_text());need(os.readlink('/proc/'+str(pid)+'/exe')=='/opt/aenv-shared-lower-87440b/bin/server','Server identity differs')
  stage.mkdir(mode=0o700);script=stage/'worker.py';script.write_bytes(Path(__file__).read_bytes())
  cfg=stage/'config/aenv';cfg.mkdir(parents=True,mode=0o700)
  (cfg/'credentials').write_text('url = "http://127.0.0.1:19385"\napi_key = '+json.dumps((BASE/'api-key').read_text().strip())+'\n');(cfg/'credentials').chmod(0o600)
  env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')};env.update(XDG_CONFIG_HOME=str(stage/'config'),NO_PROXY='*',no_proxy='*')
  r=subprocess.run(['/usr/bin/nsenter','-t',str(pid),'-n','--','/usr/bin/python3','-I','-B',str(script),'--boot-id',a.boot_id,'--inside'],env=env,timeout=7200)
  need(r.returncode==0,'real replay failed; scoped evidence retained');return
 auth={'X-API-Key':(BASE/'api-key').read_text().strip()};lock=threading.Lock();results=[]
 specs=[('datreeio__datree-401','01a21c5a-b2bf-7400-94a3-f860187d7df7','fff03d00efe7d4694da8d565ab595b961f0568c271c4059e4c3505c628158f6e'),('caarlos0__env-223','01a21c5c-0417-75b0-8471-71c24a0b55ee','505a2b8221cd0778e96f10c883de2d34c13d92557871e79a7d79d8160243d2be')]
 def emit(row):
  with lock:print(json.dumps(row),flush=True)
 def replay(spec):
  name,template,digest=spec;raw=(BASE.parent/'real-replay-051'/(name+'.json')).read_bytes();need(hashlib.sha256(raw).hexdigest()==digest,'trajectory differs')
  steps=json.loads(raw)['trajectory'];work=stage/name;work.mkdir(mode=0o700)
  payload={'templateID':template,'timeout':7200,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'real-trajectory-054','node':host}}
  guest=json.loads(require(call('POST','/sandboxes',{**auth,'Content-Type':'application/json'},json.dumps(payload).encode(),200),(200,201),'create'))
  sid=guest['sandboxID'];began=time.time();rows=[];deleted=False
  emit({'event':'REAL_REPLAY_STARTED','node':host,'trajectory':name,'sandboxId':sid,'timeUnix':began})
  try:
   for index,item in enumerate(steps):
    action=item.get('action','')
    if not action.strip():continue
    if action.strip().lower() in ('submit','finish','done'):break
    need(time.time()-began<6600,'replay deadline reached')
    delay=float(item.get('delay_time',0));need(0<=delay<3600,'invalid delay')
    marker='AENV_STEP_'+secrets.token_hex(12)
    inner='set +o pipefail; export PAGER=cat MANPAGER=cat GIT_PAGER=cat LESS=-FRX; cd / || exit 125; '+action
    wrapped='set +e; /agentenv/bin/busybox timeout -s TERM -k 5 300 /bin/bash -l -c '+shlex.quote(inner)+'; code=$?; printf "\n'+marker+' %s\n" "$code"; exit 0'
    out=work/('%03d.stdout'%index);err=work/('%03d.stderr'%index);started=time.time()
    with out.open('xb') as o,err.open('xb') as e:
     r=subprocess.run([str(cli),'exec',sid,'/bin/bash','-c',wrapped],stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=330)
    with out.open('rb') as f:f.seek(max(0,out.stat().st_size-4096));tail=f.read()
    match=re.search(re.escape(marker.encode())+rb' (\d+)',tail)
    row={'index':index,'commandSha256':hashlib.sha256(action.encode()).hexdigest(),'transportExit':r.returncode,'commandExit':int(match.group(1)) if match else None,'started':started,'finished':time.time(),'delaySeconds':delay,'stdoutBytes':out.stat().st_size,'stderrBytes':err.stat().st_size}
    rows.append(row);emit({'event':'REAL_REPLAY_STEP','node':host,'trajectory':name,**row})
    need(r.returncode==0 and match is not None,'CLI transport or command completion failed')
    time.sleep(delay)
   result={'trajectory':name,'template':template,'sandboxId':sid,'started':began,'finished':time.time(),'steps':len(rows),'nonzeroCommands':sum(x['commandExit']!=0 for x in rows),'commandTimeouts':sum(x['commandExit']==124 for x in rows),'rows':rows}
   (work/'result.json').write_text(json.dumps(result,indent=2));return result
  finally:
   require(call('DELETE','/sandboxes/'+sid,auth,timeout=90),(200,204),'delete sandbox');emit({'event':'REAL_REPLAY_SANDBOX_DELETED','node':host,'sandboxId':sid})
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
  futures=[pool.submit(replay,s) for s in specs];errors=[]
  for f in concurrent.futures.as_completed(futures):
   try:results.append(f.result())
   except Exception as e:errors.append(str(e));emit({'event':'REAL_REPLAY_FAILED','reason':str(e)})
 summary={'status':'REAL_TRAJECTORIES_COMPLETED' if not errors else 'REAL_TRAJECTORIES_FAILED','node':host,'results':[{k:v for k,v in r.items() if k!='rows'} for r in results],'errors':errors}
 (stage/'summary.json').write_text(json.dumps(summary,indent=2));emit(summary);need(not errors,'real replay transport failed')
if __name__=='__main__':main()