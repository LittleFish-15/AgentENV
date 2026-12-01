#!/usr/bin/env python3
import json, os, platform, re, socket, subprocess, time

def run(cmd):
    try:
        p = subprocess.run(cmd, shell=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        return p.stdout[-12000:]
    except Exception as e:
        return "ERROR: " + repr(e)

def read(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()[:12000]
    except Exception as e:
        return "ERROR: " + repr(e)

def proc_snapshot():
    out=[]
    for d in os.listdir('/proc'):
        if not d.isdigit(): continue
        try:
            exe=os.readlink('/proc/'+d+'/exe')
            if not any(x in os.path.basename(exe) for x in ('server','uvm-ublk-daemon','agentenv-ub-provider','firecracker')): continue
            cmd=open('/proc/'+d+'/cmdline','rb').read().replace(b'\0',b' ').decode(errors='replace')[:1000]
            out.append({'pid':int(d),'exe':exe,'cmdline':cmd})
        except Exception: pass
    return out

def redact(s):
    return '\n'.join('[REDACTED]' if re.search(r'(token|secret|password|credential|private.?key)', x, re.I) else x for x in s.splitlines())

paths=['/home/jwk/root/shared-lower-87440b/server-r4/config.toml','/home/jwk/root/benchmark55-preparation-099/server-ub-candidate.toml','/home/jwk/root/benchmark55-provider-100/device-root.json','/var/lib/aenv-ub-sdk/benchmark55-100/device-sdk.json']
print(json.dumps({'schema':1,'readOnly':True,'time':time.time(),'hostname':socket.gethostname(),'bootId':read('/proc/sys/kernel/random/boot_id').strip(),'kernel':platform.release(),'arch':platform.machine(),'processes':proc_snapshot(),'ublk':{'refcnt':read('/sys/module/ublk_drv/refcnt').strip(),'ublks_max':read('/sys/module/ublk_drv/parameters/ublks_max').strip(),'devices':run("ls -l /dev/ublk* 2>&1")},'listeners':run("ss -lntp 2>&1"),'configs':{p:redact(read(p)) for p in paths}},ensure_ascii=False,indent=2))
