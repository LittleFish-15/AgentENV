"""Verify targeted AWS-LC RNDR mask, then replace only idle N Server."""
import hashlib,http.client,json,os,signal,struct,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
OUT=Path('/home/jwk/root/benchmark55-rng-mask-180')
SERVER='/opt/aenv-read-backpressure-a3aecb0/server'
FC='/opt/aenv-origin-fix-bc408d/bin/firecracker'
MASK='~0x20000'
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','N root only')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=='c1d97db2-0fc3-41bb-a825-4710682be5c5','boot differs')
 need(not OUT.exists(),'previous attempt preserved');OUT.mkdir(mode=0o700)
 key=(BASE/'api-key').read_text().strip()
 def api(path):
  c=http.client.HTTPConnection('127.0.0.1',8000,timeout=15)
  try:c.request('GET',path,headers={'X-API-Key':key});r=c.getresponse();return r.status,r.read(1000000)
  finally:c.close()
 code,body=api('/sandboxes');need(code==200 and json.loads(body)==[],'live Guest; preserve')
 pid=int((BASE/'pid').read_text());proc=Path('/proc')/str(pid)
 need(os.readlink(proc/'exe')==SERVER,'Server identity differs')
 need(hashlib.sha256(Path(SERVER).read_bytes()).hexdigest()=='6ec0351532f96d6170d3051da04868383d8b5aaa96a52699d96779335c61a165','Server bytes differ')
 argv=[os.fsdecode(x) for x in (proc/'cmdline').read_bytes().split(b'\0') if x]
 need(argv==[SERVER,'--config',str(BASE/'config.toml')],'Server argv differs')
 environment={os.fsdecode(k):os.fsdecode(v) for k,v in (x.split(b'=',1) for x in (proc/'environ').read_bytes().split(b'\0') if b'=' in x)}
 old=(proc/'stat').read_text();net=os.readlink(proc/'ns/net');need(net==os.readlink('/proc/1/ns/net'),'not host network')
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:need(Path(os.readlink(p/'exe')).name!='firecracker','FC remains; preserve')
  except OSError:continue
 nm=subprocess.run(['/usr/bin/nm','-n',FC],capture_output=True,text=True,timeout=20);need(nm.returncode==0,'symbols unavailable')
 found=[int(x.split()[0],16) for x in nm.stdout.splitlines() if x.split() and x.split()[-1].endswith('OPENSSL_armcap_P')]
 need(len(found)==1,'capability symbol differs');addr=found[0]
 def probe(name,env):
  sock=OUT/(name+'.sock');log=OUT/(name+'.log')
  with log.open('xb') as f:p=subprocess.Popen([FC,'--api-sock',str(sock)],env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:
   for _ in range(100):
    need(p.poll() is None,'FC capability probe exited')
    if sock.exists():break
    time.sleep(.05)
   else:raise RuntimeError('FC probe socket deadline')
   fd=os.open('/proc/'+str(p.pid)+'/mem',os.O_RDONLY)
   try:bits=struct.unpack('<I',os.pread(fd,4,addr))[0]
   finally:os.close(fd)
   return bits
  finally:
   if p.poll() is None:p.terminate()
   try:p.wait(timeout=10)
   except subprocess.TimeoutExpired:p.kill();p.wait(timeout=10)
 default=dict(environment);default.pop('OPENSSL_armcap',None)
 before=probe('default',default);after=probe('masked',{**default,'OPENSSL_armcap':MASK})
 need(before&0x20000 and after==before&~0x20000,'targeted mask not verified; do not replace')
 report={'operation':'RNDR-targeted-operational-mitigation','mask':MASK,'defaultCapabilities':hex(before),'maskedCapabilities':hex(after),'onlyRNDRChanged':True,'oldServerPid':pid,'ProviderStopped':False,'formalMeasurementStarted':False,'rootCauseFullyProven':False}
 (OUT/'before.json').write_text(json.dumps({'argv':argv,'stat':old,'network':net,'environment':environment}));(OUT/'before.json').chmod(0o600)
 (OUT/'mask-verified.json').write_text(json.dumps(report,indent=2))
 pidfd=os.pidfd_open(pid)
 try:
  need((proc/'stat').read_text().split(') ',1)[1].split()[19]==old.split(') ',1)[1].split()[19],'PID reused')
  signal.pidfd_send_signal(pidfd,signal.SIGTERM)
  end=time.monotonic()+30
  while proc.exists() and time.monotonic()<end:time.sleep(.2)
  if proc.exists():signal.pidfd_send_signal(pidfd,signal.SIGKILL);report['serverRequiredSIGKILL']=True
  end=time.monotonic()+10
  while proc.exists() and time.monotonic()<end:time.sleep(.2)
  need(not proc.exists(),'old Server remains; preserve')
 finally:os.close(pidfd)
 environment['OPENSSL_armcap']=MASK
 with (OUT/'server.log').open('xb') as f:p=subprocess.Popen(argv,env=environment,cwd='/',stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
 (OUT/'server.pid').write_text(str(p.pid));(BASE/'pid').write_text(str(p.pid))
 for _ in range(90):
  need(p.poll() is None,'new Server exited; inspect retained server.log')
  try:
   health,_=api('/health')
   if health in (200,204):break
  except OSError:pass
  time.sleep(1)
 else:raise RuntimeError('new Server health deadline')
 code,body=api('/v2/templates');need(code==200 and len(json.loads(body))==55,'catalog differs')
 code,body=api('/sandboxes');need(code==200 and json.loads(body)==[],'unexpected Guest')
 report.update(status='N_SERVER_RNDR_MASK_APPLIED_NOT_FORMAL_TEST',newServerPid=p.pid,health=health,catalogCount=55)
 (OUT/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
