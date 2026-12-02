"""Extract only address/count registers and exact entropy initialization code."""
import json,os,struct,subprocess
from pathlib import Path
BIN='/opt/aenv-origin-fix-bc408d/bin/firecracker'
def run(args,limit=45000):
 r=subprocess.run(args,capture_output=True,timeout=30)
 return {'exit':r.returncode,'stdout':r.stdout[:limit].decode(errors='replace'),'stderr':r.stderr[:1000].decode(errors='replace')}
def main():
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent2':raise RuntimeError('N root only')
 out=Path('/home/jwk/root/benchmark55-rand-state-179')
 if out.exists():raise RuntimeError('preserve existing evidence')
 out.mkdir(mode=0o700);report={}
 core=Path('/home/jwk/root/benchmark55-interrupted-core-audit-176/firecracker-1692252.core')
 with core.open('rb') as f:
  h=f.read(64);phoff=struct.unpack_from('<Q',h,32)[0];ents,num=struct.unpack_from('<HH',h,54);segs=[]
  for i in range(num):f.seek(phoff+i*ents);segs.append(struct.unpack('<IIQQQQQQ',f.read(56)))
  for p in segs:
   if p[0]!=4:continue
   f.seek(p[2]);data=f.read(p[5]);pos=0
   while pos+12<=len(data):
    namesz,size,typ=struct.unpack_from('<III',data,pos);pos+=12+((namesz+3)&~3);desc=data[pos:pos+size];pos+=(size+3)&~3
    if typ!=1 or len(desc)<384 or struct.unpack_from('<i',desc,32)[0]!=1692252:continue
    regs=struct.unpack_from('<34Q',desc,112)
    report['calleeSavedAddressCountRegisters']={str(i):hex(regs[i]) for i in range(19,32)}
 report['randEntry']=run(['/usr/bin/objdump','-d','--start-address=0x5d7d60','--stop-address=0x5d7e18',BIN],12000)
 report['entropyInit']=run(['/usr/bin/objdump','-d','--start-address=0x5d1000','--stop-address=0x5d1c00',BIN],52000)
 report['tlsAndMutex']=run(['/usr/bin/objdump','-d','--start-address=0x5d8af0','--stop-address=0x5d8e20',BIN],24000)
 report['abortImplementation']=run(['/usr/bin/objdump','-d','--start-address=0x5ef558','--stop-address=0x5ef590',BIN],6000)
 report['cryptoSymbols']=run(['/usr/bin/nm','-n','-C',BIN],10000000)
 report['cryptoSymbols']['stdout']='\n'.join(x for x in report['cryptoSymbols']['stdout'].splitlines() if any(s in x.lower() for s in ('entropy','jitter','rand_bytes','pthread_key','thread_local','ube_generation')))[:20000]
 (out/'report.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
if __name__=='__main__':main()
