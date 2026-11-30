import argparse,hashlib,http.client,json,os,secrets,subprocess,time,urllib.parse
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
TEMPLATES=['01a21c5a-b2bf-7400-94a3-f860187d7df7','01a21c5c-0417-75b0-8471-71c24a0b55ee']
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
 import concurrent.futures
 ap=argparse.ArgumentParser();ap.add_argument('--boot-id',required=True);ap.add_argument('--inside',action='store_true');a=ap.parse_args()
 need(os.geteuid()==0 and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 host=os.uname().nodename.split('.')[0];need(host in ('agent1','agent2'),'hostname differs')
 if not a.inside:
  pid=int((BASE/'pid').read_text());need(os.readlink('/proc/'+str(pid)+'/exe')=='/opt/aenv-shared-lower-87440b/bin/server','Server identity differs')
  script=BASE/'multi-template-050.py'
  with script.open('xb') as f:f.write(Path(__file__).read_bytes())
  result=subprocess.run(['/usr/bin/nsenter','-t',str(pid),'-n','--','/usr/bin/python3','-I','-B',str(script),'--boot-id',a.boot_id,'--inside'],timeout=600)
  log=BASE.parent/'launch-evidence-r4/root.log'
  with log.open('rb') as f:f.seek(max(0,log.stat().st_size-12000));raw=f.read(12000).decode('utf8','replace')
  print(json.dumps({'rootLogTail':raw.splitlines()[-35:]}),flush=True)
  need(result.returncode==0,'concurrent test failed');return
 auth={'X-API-Key':(BASE/'api-key').read_text().strip()};guests=[];report=[];cleanup=[]
 def create(i):
  started=time.time();payload={'templateID':TEMPLATES[i],'timeout':480,'autoPause':False,'secure':True,'allow_internet_access':False,'metadata':{'purpose':'multi-template-050','node':host,'slot':str(i)}}
  guest=json.loads(require(call('POST','/sandboxes',{**auth,'Content-Type':'application/json'},json.dumps(payload).encode(),200),(200,201),'create '+str(i)))
  return i,guest,started,time.time()
 def file(guest,method,path,data=None):
  headers={'x-agentenv-sandbox-id':guest['sandboxID'],'x-agentenv-target-port':'49983','X-Access-Token':guest['envdAccessToken']}
  uri='/proxy/files?'+urllib.parse.urlencode({'path':path,'username':'root'})
  if data is None:return call(method,uri,headers,timeout=45)
  boundary='aenv-'+secrets.token_hex(12)
  body=(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="marker"\r\nContent-Type: application/octet-stream\r\n\r\n').encode()+data+f'\r\n--{boundary}--\r\n'.encode()
  return call(method,uri,{**headers,'Content-Type':'multipart/form-data; boundary='+boundary},body,45)
 try:
  errors=[]
  with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
   futures=[pool.submit(create,i) for i in range(2)]
   for future in concurrent.futures.as_completed(futures):
    try:guests.append(future.result())
    except Exception as error:errors.append(str(error))
  need(not errors,'parallel create failed '+repr(errors));guests.sort()
  both_ready=time.time();print(json.dumps({'event':'TWO_SANDBOXES_READY','node':host,'timeUnix':both_ready,'ids':[g['sandboxID'] for _,g,_,_ in guests]}),flush=True)
  marker='/opt/.aenv-multi-template-050'
  expected={}
  for i,g,started,ready in guests:
   require(file(g,'GET',marker),(404,),'fresh marker')
   hashes={}
   for name in ('/etc/os-release','/usr/bin/env'):
    data=require(file(g,'GET',name),(200,),'lower read');hashes[name]=hashlib.sha256(data).hexdigest()
   report.append({'slot':i,'sandboxId':g['sandboxID'],'template':TEMPLATES[i],'createStart':started,'createReady':ready,'lowerSha256':hashes})
  for i,g,_,_ in guests:
   content=(host+' sandbox '+str(i)+' '+secrets.token_hex(16)+'\n').encode();expected[i]=content
   require(file(g,'POST',marker,content),(200,201),'write private marker')
   for other,peer,_,_ in guests:
    if other in expected:need(require(file(peer,'GET',marker),(200,),'private read')==expected[other],'CoW isolation violated')
    else:require(file(peer,'GET',marker),(404,),'peer remains untouched')
  time.sleep(60)
  for i,g,_,_ in guests:need(require(file(g,'GET',marker),(200,),'retained marker')==expected[i],'private marker changed')
  print(json.dumps({'status':'MULTI_TEMPLATE_COW_IO_OK','node':host,'bothReady':both_ready,'checkedUntil':time.time(),'guests':report,'markerSha256':{i:hashlib.sha256(v).hexdigest() for i,v in expected.items()}}),flush=True)
 finally:
  for i,g,_,_ in guests:
   try:require(call('DELETE','/sandboxes/'+g['sandboxID'],auth,timeout=90),(200,204),'delete');cleanup.append(g['sandboxID'])
   except Exception as error:print(json.dumps({'cleanupFailure':g['sandboxID'],'reason':str(error)}),flush=True)
  print(json.dumps({'event':'MULTI_TEMPLATE_COW_CLEANUP','deleted':cleanup,'created':len(guests)}),flush=True)
  need(len(cleanup)==len(guests),'cleanup incomplete')
if __name__=='__main__':main()