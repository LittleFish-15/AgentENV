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
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);ap.add_argument('--inside',action='store_true');a=ap.parse_args()
 need(os.geteuid()==0 and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 host=os.uname().nodename.split('.')[0]
 if not a.inside:
  pid=int((BASE/'pid').read_text());need(os.readlink('/proc/'+str(pid)+'/exe')=='/opt/aenv-shared-lower-87440b/bin/server','Server PID identity differs')
  p=BASE/'datree-live-diag.py';need(not p.exists(),'test already staged; preserve');p.write_bytes(Path(__file__).read_bytes());p.chmod(0o700)
  child=subprocess.Popen(['/usr/bin/nsenter','-t',str(pid),'-n','--','/usr/bin/python3','-I','-B',str(p),'--boot-id',a.boot_id,'--inside'])
  deadline=time.monotonic()+480
  while child.poll() is None and time.monotonic()<deadline:
   time.sleep(12)
   targets=[pid]
   for proc in Path('/proc').iterdir():
    if not proc.name.isdecimal():continue
    try:
     if os.readlink(proc/'exe')!='/opt/aenv-origin-fix-bc408d/bin/firecracker':continue
     targets.append(int(proc.name))
     threads=[]
     for t in (proc/'task').iterdir():
      threads.append({'tid':t.name,'comm':(t/'comm').read_text().strip(),'wchan':(t/'wchan').read_text(),'stat':(t/'stat').read_text()[:500]})
     print(json.dumps({'liveFirecracker':int(proc.name),'threads':threads}),flush=True)
    except OSError:pass
   for target in targets:
    for args in [['ip','-br','addr'],['ip','route'],['ss','-tn'],['ip','neigh']]:
     r=subprocess.run(['/usr/bin/nsenter','-t',str(target),'-n','--']+args,capture_output=True,text=True,timeout=5)
     print(json.dumps({'liveNetPid':target,'command':args,'exit':r.returncode,'stdout':r.stdout[:6000],'stderr':r.stderr[:500]}),flush=True)
  if child.poll() is None:raise RuntimeError('live diagnostic deadline exceeded')
  result=child
  for log in [BASE/'server-envd-debug.log',BASE/'h/logs/ublk-daemon.log',BASE.parent/'launch-evidence-r4/root.log']:
   if not log.exists():continue
   with log.open('rb') as f:f.seek(max(0,log.stat().st_size-16000));raw=f.read(16000).decode('utf8','replace')
   import re
   lines=[x for x in raw.splitlines() if not re.search(r'(?i)token|password|authorization|api.key|private.key',x)]
   print(json.dumps({'log':str(log),'tail':lines[-40:]}),flush=True)
  need(result.returncode==0,'guest test failed; diagnostics attached');return
 journal=Path('/run/aenv-shared-87440b-r4/state/root.json')
 before=json.loads(journal.read_bytes())
 auth={'X-API-Key':(BASE/'api-key').read_text().strip()}
 payload={'templateID':TEMPLATE,'timeout':360,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'shared-lower-datree-cow','node':host}}
 guest=json.loads(require(call('POST','/sandboxes',{**auth,'Content-Type':'application/json'},json.dumps(payload).encode(),200),(200,201),'sandbox create'))
 sid=guest['sandboxID'];print(json.dumps({'event':'SHARED_DATREE_SANDBOX_CREATED','node':host,'sandboxId':sid}),flush=True)
 try:
  headers={'x-agentenv-sandbox-id':sid,'x-agentenv-target-port':'49983','X-Access-Token':guest['envdAccessToken']}
  def file(method,path,data=None):
   uri='/proxy/files?'+urllib.parse.urlencode({'path':path,'username':'root'})
   if data is None:return call(method,uri,headers,timeout=45)
   boundary='aenv-'+secrets.token_hex(12)
   body=(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="marker"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()+data+f'\r\n--{boundary}--\r\n'.encode()
   return call(method,uri,{**headers,'Content-Type':'multipart/form-data; boundary='+boundary},body,45)
  hashes={}
  for name in ('/etc/os-release','/usr/bin/env'):
   raw=require(file('GET',name),(200,),'lower read');need(raw,'empty lower read');hashes[name]=hashlib.sha256(raw).hexdigest()
  marker='/opt/.aenv-shared-87440b-cow';require(file('GET',marker),(404,),'fresh marker')
  content=(host+' shared-lower-private-upper\n').encode();require(file('POST',marker,content),(200,201),'CoW write')
  need(require(file('GET',marker),(200,),'CoW read')==content,'CoW contents differ')
  after=json.loads(journal.read_bytes())
  print(json.dumps({'status':'SHARED_DATREE_GUEST_IO_OK','node':host,'sandboxId':sid,'lowerSha256':hashes,'markerSha256':hashlib.sha256(content).hexdigest(),'bindingsBefore':before.get('bindings'),'bindingsAfter':after.get('bindings'),'pools':after.get('pools'),'written':after.get('written')}),flush=True)
 finally:
  require(call('DELETE','/sandboxes/'+sid,auth,timeout=90),(200,204),'sandbox delete')
  print(json.dumps({'event':'SHARED_DATREE_SANDBOX_DELETED','node':host,'sandboxId':sid}),flush=True)
if __name__=='__main__':main()

