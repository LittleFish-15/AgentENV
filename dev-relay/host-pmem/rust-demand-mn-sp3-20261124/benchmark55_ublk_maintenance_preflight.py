import os,json,subprocess
from pathlib import Path

def main():
    if os.geteuid()!=0:raise RuntimeError('root required')
    result={'node':os.uname().nodename,'module':{},'devices':[],'processes':[]}
    for p in [Path('/sys/module/ublk_drv/refcnt'),Path('/sys/module/ublk_drv/parameters/ublks_max')]:
        if p.exists():result['module'][str(p)]={'value':p.read_text().strip(),'mode':oct(p.stat().st_mode & 0o777)}
    result['module']['holders']=[p.name for p in Path('/sys/module/ublk_drv/holders').glob('*')]
    for pattern in ('ublkc*','ublkb*','ublk-control'):
        result['devices'] += [str(p) for p in Path('/dev').glob(pattern)]
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            exe=os.readlink(proc/'exe')
            if Path(exe).name not in ('server','uvm-ublk-daemon','firecracker'):continue
            result['processes'].append({'pid':int(proc.name),'exe':exe,'cgroup':(proc/'cgroup').read_text(),'configArgs':[s.decode(errors='replace') for s in (proc/'cmdline').read_bytes().split(bytes([0])) if s.endswith((b'.toml',b'.json'))]})
        except OSError:continue
    for args in [['/usr/sbin/modinfo','-n','ublk_drv'],['/usr/sbin/modinfo','-F','vermagic','ublk_drv']]:
        r=subprocess.run(args,capture_output=True,text=True,timeout=15);result[' '.join(args)]={'exit':r.returncode,'stdout':r.stdout,'stderr':r.stderr}
    print(json.dumps(result),flush=True)
if __name__=='__main__':main()
