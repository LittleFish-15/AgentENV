import os,json,hashlib,re
from pathlib import Path

def main():
    result={'node':os.uname().nodename,'processes':[],'configs':{}}
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal(): continue
        try:
            exe=os.readlink(proc/'exe')
            if Path(exe).name not in ('server','uvm-ublk-daemon','agentenv-ub-provider','firecracker'):continue
            argv=(proc/'cmdline').read_bytes().split(bytes([0]))
            result['processes'].append({'pid':int(proc.name),'exe':exe,'role':Path(exe).name,'configArgs':[x.decode(errors='replace') for x in argv if x.endswith((b'.json',b'.toml'))]})
        except OSError:continue
    base=Path('/home/jwk/root/shared-lower-87440b')
    wanted=[base/'server-r4/config.toml',base/'device-root-r4.json',base/'device-root-r3.json']
    for p in wanted:
        if not p.is_file():continue
        raw=p.read_bytes()
        lines=[]
        for line in raw.decode().splitlines():
            if re.search('key|token|password|secret',line,re.I):continue
            lines.append(line)
        result['configs'][str(p)]={'sha256':hashlib.sha256(raw).hexdigest(),'text':chr(10).join(lines)[:16000]}
    result['runtimeFiles']=[str(p) for p in base.glob('*')][:80]
    print(json.dumps(result),flush=True)
if __name__=='__main__':main()
