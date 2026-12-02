"""N-only read-only full kernel/exit evidence for six failed FC restores."""
import json,os,re,subprocess,time
from pathlib import Path

BASE=Path('/home/jwk/root/shared-lower-87440b')
STAGE=BASE/'benchmark55-ub-formal-172'
OUT=Path('/home/jwk/root/benchmark55-direct-origin-exit-audit-174')

def read(p,limit=16000):
 try:
  with Path(p).open('rb') as f:return f.read(limit).decode('utf-8','replace')
 except OSError as e:return {'errno':e.errno}

def command(args,limit=100000):
 try:
  r=subprocess.run(args,capture_output=True,timeout=25)
  return {'exit':r.returncode,'stdout':r.stdout[-limit:].decode('utf-8','replace'),'stderr':r.stderr[-2000:].decode('utf-8','replace')}
 except (OSError,subprocess.TimeoutExpired) as e:return {'error':type(e).__name__}

def main():
 if os.geteuid()!=0 or os.uname().nodename.split('.')[0]!='agent2':raise RuntimeError('N root only')
 if Path('/proc/sys/kernel/random/boot_id').read_text().strip()!='c1d97db2-0fc3-41bb-a825-4710682be5c5':raise RuntimeError('boot changed')
 if OUT.exists():raise RuntimeError('prior evidence exists; preserve')
 OUT.mkdir(mode=0o700)
 summary=json.loads((STAGE/'summary.json').read_bytes())
 if summary['run']!='703d541316574392bdd2182d928af366':raise RuntimeError('run differs')
 baseline=summary['measurements']['baseline']['timeUnix']
 now=time.time();uptime=float(Path('/proc/uptime').read_text().split()[0]);kernel=command(['/usr/bin/dmesg'],6000000)
 lines=[]
 for line in kernel.get('stdout','').splitlines():
  stamp=re.match(r'\[\s*([0-9.]+)\]',line)
  if stamp and baseline-15<=now-uptime+float(stamp.group(1))<=baseline+180:lines.append(line)
 report={'operation':'read-only174-exit-kernel-evidence','timeUnix':now,'baselineUnix':baseline,
 'kernelAllLevelsRestoreWindow':lines[-600:],'kernelReadExit':kernel.get('exit'),
 'journalRestoreWindow':command(['/usr/bin/journalctl','--no-pager','-o','short-unix','--since','@'+str(int(baseline)-15),'--until','@'+str(int(baseline)+180)],150000),
 'coredumpList':command(['/usr/bin/coredumpctl','--no-pager','--since','@'+str(int(baseline)-15),'--until','@'+str(int(baseline)+180),'list'],16000),
 'meminfo':read('/proc/meminfo'),'memoryPressure':read('/proc/pressure/memory'),'corePattern':read('/proc/sys/kernel/core_pattern'),
 'percpuStats':read('/sys/kernel/debug/percpu_stats',20000),'processes':[],'cgroups':{}}
 for p in Path('/proc').iterdir():
  if not p.name.isdecimal():continue
  try:
   exe=os.readlink(p/'exe')
   if Path(exe).name not in ('server','uvm-ublk-daemon','agentenv-ub-provider','firecracker','python3','python3.11','python3.9'):continue
   argv=(p/'cmdline').read_bytes()
   if Path(exe).name.startswith('python') and b'benchmark55' not in argv:continue
   report['processes'].append({'pid':int(p.name),'exe':exe,'status':read(p/'status',3000),'cgroup':read(p/'cgroup',2000),'limits':read(p/'limits',3000)})
  except (OSError,ProcessLookupError):continue
 root=Path('/sys/fs/cgroup/aenv')
 groups=[Path('/sys/fs/cgroup')]
 if root.exists():groups+=[root]+sorted(root.glob('firecracker-*'))[:128]
 for p in groups:
  if not p.is_dir():continue
  report['cgroups'][str(p)]={name:read(p/name,5000) for name in ('memory.events','memory.events.local','memory.max','memory.current','pids.current','pids.max','cgroup.procs')}
 key=(BASE/'server-r4/api-key').read_text().strip()
 raw=json.dumps(report,ensure_ascii=False).replace(key,'[REDACTED_API_KEY]')
 (OUT/'report.json').write_text(raw)
 print(raw,flush=True)

if __name__=='__main__':main()
