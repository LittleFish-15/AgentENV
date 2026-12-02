"""Read-only172 reconciliation and existing AArch64 core frame extraction."""
import ctypes,hashlib,http.client,json,os,shutil,struct,subprocess,time
from pathlib import Path
RUN='703d541316574392bdd2182d928af366'
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')

def need(x,m):
 if not x:raise RuntimeError(m)

def run(args,limit=18000):
 try:
  r=subprocess.run(args,capture_output=True,timeout=90)
  return {'exit':r.returncode,'stdout':r.stdout[:limit].decode('utf-8','replace'),'stderr':r.stderr[:2000].decode('utf-8','replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}

def main():
 host=os.uname().nodename.split('.')[0]
 need(os.geteuid()==0 and host in ('agent1','agent2'),'identity differs')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=={'agent1':'1e92d6eb-2614-47ea-95f0-92acf113bad3','agent2':'c1d97db2-0fc3-41bb-a825-4710682be5c5'}[host],'boot differs')
 out=Path('/home/jwk/root/benchmark55-interrupted-core-audit-176');need(not out.exists(),'prior evidence preserved');out.mkdir(mode=0o700)
 report={'node':host,'run':RUN,'processes':[],'timeUnix':time.time()}
 key=(BASE/'api-key').read_text().strip()
 c=http.client.HTTPConnection('127.0.0.1',8000,timeout=20)
 try:
  c.request('GET','/sandboxes',headers={'X-API-Key':key});r=c.getresponse();raw=r.read(1000000);report['inventory']={'code':r.status,'body':json.loads(raw)}
 except Exception as e:report['inventory']={'error':type(e).__name__}
 finally:c.close()
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe');argv=(p/'cmdline').read_bytes()
   if Path(exe).name not in ('firecracker','server','uvm-ublk-daemon','agentenv-ub-provider') and b'benchmark55' not in argv:continue
   report['processes'].append({'pid':int(p.name),'exe':exe,'argv':argv.decode(errors='replace').replace('\0',' ')[:1200],'stat':(p/'stat').read_text(),'status':(p/'status').read_text()[:2200]})
  except OSError:continue
 stage=BASE.parent/'benchmark55-ub-formal-172'
 report['measurementFiles']={p.name:{'bytes':p.stat().st_size,'tail':p.read_bytes()[-14000:].decode(errors='replace')} for p in stage.iterdir() if p.name in ('summary.json','events.jsonl','completion-barrier-error.json') and p.is_file()}
 report['provider']=run(['/opt/aenv-direct-origin-e1c2798/agentenv-ub-provider','status','/home/jwk/root/benchmark55-provider-172/device-root.json'],28000)
 if host=='agent2':
  core=out/'firecracker-1692252.core'
  report['coreDump']=run(['/usr/bin/coredumpctl','--no-pager','--output='+str(core),'dump','1692252'],1500)
  if report['coreDump'].get('exit')==0:
   core.chmod(0o600);report['coreBytes']=core.stat().st_size
   with core.open('rb') as f:
    hdr=f.read(64);need(hdr[:6]==b'\x7fELF\x02\x01','ELF format differs')
    phoff=struct.unpack_from('<Q',hdr,32)[0];ents,num=struct.unpack_from('<HH',hdr,54);segments=[];notes=[]
    for i in range(num):
     f.seek(phoff+i*ents);p=struct.unpack('<IIQQQQQQ',f.read(56));segments.append(p)
    for p in segments:
     if p[0]!=4:continue
     need(p[5]<16*1024**2,'note oversized');f.seek(p[2]);buf=f.read(p[5]);pos=0
     while pos+12<=len(buf):
      namesz,descsz,typ=struct.unpack_from('<III',buf,pos);pos+=12;name=buf[pos:pos+namesz].rstrip(b'\0');pos+=(namesz+3)&~3;desc=buf[pos:pos+descsz];pos+=(descsz+3)&~3;notes.append((name,typ,desc))
    maps=[]
    for name,typ,desc in notes:
     if typ!=0x46494c45:continue
     count,page=struct.unpack_from('<QQ',desc);need(count<100000,'map count');names=desc[16+24*count:].split(b'\0')
     for i in range(count):
      a,b,o=struct.unpack_from('<QQQ',desc,16+24*i);maps.append({'start':a,'end':b,'offset':o*page,'file':names[i].decode(errors='replace')})
    def memory(addr,size):
     for p in segments:
      if p[0]==1 and p[3]<=addr and addr+size<=p[3]+p[5]:f.seek(p[2]+addr-p[3]);return f.read(size)
     return None
    threads=[]
    for name,typ,desc in notes:
     if typ!=1 or len(desc)<384:continue
     regs=struct.unpack_from('<34Q',desc,112);fp,sp,pc=regs[29],regs[31],regs[32];frames=[pc,regs[30]];seen=set()
     for _ in range(32):
      if fp in seen or fp<sp or fp-sp>32*1024**2:break
      seen.add(fp);raw=memory(fp,16)
      if not raw:break
      fp,lr=struct.unpack('<QQ',raw);frames.append(lr)
     rows=[]
     for addr in frames:
      mapping=next((x for x in maps if x['start']<=addr<x['end']),None)
      row={'address':hex(addr),'map':mapping}
      if mapping:
       row['fileOffset']=hex(addr-mapping['start']+mapping['offset'])
       if shutil.which('addr2line') and Path(mapping['file']).is_file():row['symbol']=run([shutil.which('addr2line'),'-f','-C','-e',mapping['file'],row['fileOffset']],2000)
      rows.append(row)
     threads.append({'pid':struct.unpack_from('<i',desc,32)[0],'pc':hex(pc),'sp':hex(sp),'frames':rows})
    report['coreThreads']=threads;report['coreMappings']=maps
 report['tools']={x:shutil.which(x) for x in ('gdb','eu-stack','addr2line','llvm-symbolizer','nm')}
 raw=json.dumps(report,ensure_ascii=False).replace(key,'[REDACTED_API_KEY]');(out/'report.json').write_text(raw);print(raw,flush=True)
if __name__=='__main__':main()
