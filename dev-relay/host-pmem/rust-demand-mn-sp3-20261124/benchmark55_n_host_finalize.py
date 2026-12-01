import os,json,http.client,subprocess
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def need(v,m):
    if not v:raise RuntimeError(m)
def main():
    need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2','identity differs')
    matches=[]
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():continue
        try:
            if os.readlink(proc/'exe')=='/opt/aenv-shared-lower-87440b/bin/server' and str(BASE/'config.toml').encode() in (proc/'cmdline').read_bytes():matches.append(proc)
        except OSError:continue
    need(len(matches)==1,'Server count differs');proc=matches[0]
    need(os.readlink(proc/'ns/net')==os.readlink('/proc/1/ns/net'),'Server outside host network')
    key=(BASE/'api-key').read_text().strip();c=http.client.HTTPConnection('127.0.0.1',8000,timeout=30)
    c.request('GET','/v2/templates',headers={'X-API-Key':key});r=c.getresponse();raw=r.read();need(r.status==200,'authenticated catalog HTTP '+str(r.status));rows=json.loads(raw);c.close()
    state=json.loads(Path('/home/jwk/root/benchmark55-import-093/build-state.json').read_bytes())['cases'];expected={x['build_id'] for x in state.values()}
    need(len(expected)==55 and expected<={x['buildID'] for x in rows},'55 template IDs missing')
    (BASE/'pid').write_text(proc.name)
    cli=subprocess.run(['/usr/local/bin/aenv','template','ls'],capture_output=True,timeout=60)
    work=Path('/home/jwk/root/benchmark55-host-096');(work/'cli.stdout').write_bytes(cli.stdout);(work/'cli.stderr').write_bytes(cli.stderr)
    need(cli.returncode==0,'CLI failed; inspect cli.stderr')
    print(json.dumps({'status':'BENCH55_N_HOST_SERVER_READY','pid':int(proc.name),'hostNetwork':True,'address':'127.0.0.1:8000','catalogTemplates':len(rows),'verifiedTemplateIDs':55,'cliExit':cli.returncode,'mode':'local'}),flush=True)
if __name__=='__main__':main()
