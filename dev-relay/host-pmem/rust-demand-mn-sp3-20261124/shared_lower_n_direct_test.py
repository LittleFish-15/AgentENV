import argparse,hashlib,json,os,signal,stat,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent2' and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
 src=Path('/home/jwk/agent/sp3-mn/artifacts/deps/firecracker/firecracker');digest='a64b8f068d47bd6ec85aa755b8f8863e16d0ae14be551376218fed401ee0bdf8'
 need(hashlib.sha256(src.read_bytes()).hexdigest()==digest,'Firecracker digest differs')
 dst=Path('/opt/aenv-origin-fix-bc408d/bin/firecracker')
 if not dst.exists():
  with dst.open('xb') as f:f.write(src.read_bytes())
 need(not dst.is_symlink() and hashlib.sha256(dst.read_bytes()).hexdigest()==digest,'staged Firecracker differs');dst.chmod(0o755)
 work=Path('/run/aenv-shared-87440b-r4/firecracker');work.mkdir(mode=0o700,exist_ok=True)
 need(work.stat().st_uid==0 and not work.is_symlink(),'work directory differs')
 targets=[]
 for proc in Path('/proc').iterdir():
  if not proc.name.isdecimal():continue
  try:exe=os.readlink(proc/'exe');argv=(proc/'cmdline').read_bytes().split(b'\0')
  except OSError:continue
  need(Path(exe).name!='firecracker','live guest; preserve')
  if Path(exe).name in ('server','uvm-ublk-daemon'):
   need(b'/home/jwk/root/shared-lower-87440b/server-r4/config.toml' in argv,'unrelated consumer; preserve')
   targets.append((0 if Path(exe).name=='server' else 1,int(proc.name),exe))
 for _,pid,exe in sorted(targets):
  proc=Path('/proc')/str(pid)
  if not (proc/'exe').exists():continue
  need(os.readlink(proc/'exe')==exe,'PID changed');os.kill(pid,signal.SIGTERM)
  end=time.monotonic()+25
  while (proc/'exe').exists() and time.monotonic()<end:time.sleep(.2)
  need(not (proc/'exe').exists(),'consumer did not stop')
 cfg=BASE/'config.toml';text=cfg.read_text();backup=BASE/'config.toml.before-fc-path'
 if not backup.exists():backup.write_text(text);backup.chmod(0o600)
 text=text.replace(str(src),str(dst)).replace('[firecracker]','[firecracker]\nwork_dir = "/run/aenv-shared-87440b-r4/firecracker"\nlog_level = "Debug"\nserial_dir = "/run/aenv-shared-87440b-r4/serial"')
 cfg.write_text(text)
 oldpid=int((BASE/'pid').read_text())
 # Report proxy variable names only. Values may contain credentials.
 inherited=[k for k in os.environ if k.lower() in ('http_proxy','https_proxy','all_proxy','no_proxy')]
 print(json.dumps({'relayProxyVariableNames':inherited}),flush=True)
 env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy')}
 env.update(TMPDIR=str(work),NO_PROXY='*',no_proxy='*')
 launch=BASE/'launch-direct.py'
 launch.write_text((BASE/'launch.py').read_text().replace("RUST_LOG='info'","RUST_LOG='info,agentenv::sandbox::envd=trace'"))
 launch.chmod(0o700)
 with (BASE/'server-envd-direct.log').open('xb') as log:
  child=subprocess.Popen(['/usr/bin/unshare','--net','--','/usr/bin/python3','-I','-B',str(launch),'--boot-id',a.boot_id,'--inside'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 end=time.monotonic()+100
 while time.monotonic()<end:
  need(child.poll() is None,'Server exited; see server-fc-path.log')
  r=subprocess.run(['/usr/bin/nsenter','-t',str(child.pid),'-n','--','/usr/bin/curl','-fsS','--max-time','2','http://127.0.0.1:19385/health'],capture_output=True,timeout=5)
  if r.returncode==0:
   (BASE/'pid').write_text(str(child.pid));print(json.dumps({'status':'SERVER_FIRECRACKER_PATH_FIXED','pid':child.pid,'binary':str(dst),'workDir':str(work)}),flush=True)
   import base64
   trial=BASE/'envd-direct-test.py'
   with trial.open('xb') as f:f.write(base64.b64decode('aW1wb3J0IGFyZ3BhcnNlLGhhc2hsaWIsaHR0cC5jbGllbnQsanNvbixvcyxzZWNyZXRzLHN1YnByb2Nlc3MsdGltZSx1cmxsaWIucGFyc2UKZnJvbSBwYXRobGliIGltcG9ydCBQYXRoCkJBU0U9UGF0aCgnL2hvbWUvandrL3Jvb3Qvc2hhcmVkLWxvd2VyLTg3NDQwYi9zZXJ2ZXItcjQnKQpURU1QTEFURT0nMDFhMjFjNWEtYjJiZi03NDAwLTk0YTMtZjg2MDE4N2Q3ZGY3JwpkZWYgbmVlZCh4LG0pOgogaWYgbm90IHg6cmFpc2UgUnVudGltZUVycm9yKG0pCmRlZiBjYWxsKG1ldGhvZCxwYXRoLGhlYWRlcnM9Tm9uZSxib2R5PU5vbmUsdGltZW91dD0zMCk6CiBjPWh0dHAuY2xpZW50LkhUVFBDb25uZWN0aW9uKCcxMjcuMC4wLjEnLDE5Mzg1LHRpbWVvdXQ9dGltZW91dCkKIHRyeToKICBjLnJlcXVlc3QobWV0aG9kLHBhdGgsYm9keSxoZWFkZXJzIG9yIHt9KTtyPWMuZ2V0cmVzcG9uc2UoKTtkYXRhPXIucmVhZCgxMDQ4NTc3KTtuZWVkKGxlbihkYXRhKTw9MTA0ODU3NiwncmVzcG9uc2Ugb3ZlcnNpemVkJyk7cmV0dXJuIHIuc3RhdHVzLGRhdGEKIGZpbmFsbHk6Yy5jbG9zZSgpCmRlZiByZXF1aXJlKHJlc3VsdCxjb2RlcyxsYWJlbCk6CiBjb2RlLGRhdGE9cmVzdWx0O25lZWQoY29kZSBpbiBjb2RlcyxsYWJlbCsnIEhUVFAgJytzdHIoY29kZSkpO3JldHVybiBkYXRhCmRlZiBtYWluKCk6CiBhcD1hcmdwYXJzZS5Bcmd1bWVudFBhcnNlcigpO2FwLmFkZF9hcmd1bWVudCgnLS1ib290LWlkJyxyZXF1aXJlZD1UcnVlKTthcC5hZGRfYXJndW1lbnQoJy0taW5zaWRlJyxhY3Rpb249J3N0b3JlX3RydWUnKTthPWFwLnBhcnNlX2FyZ3MoKQogbmVlZChvcy5nZXRldWlkKCk9PTAgYW5kIFBhdGgoJy9wcm9jL3N5cy9rZXJuZWwvcmFuZG9tL2Jvb3RfaWQnKS5yZWFkX3RleHQoKS5zdHJpcCgpPT1hLmJvb3RfaWQsJ2lkZW50aXR5IGRpZmZlcnMnKQogaG9zdD1vcy51bmFtZSgpLm5vZGVuYW1lLnNwbGl0KCcuJylbMF0KIGlmIG5vdCBhLmluc2lkZToKICBwaWQ9aW50KChCQVNFLydwaWQnKS5yZWFkX3RleHQoKSk7bmVlZChvcy5yZWFkbGluaygnL3Byb2MvJytzdHIocGlkKSsnL2V4ZScpPT0nL29wdC9hZW52LXNoYXJlZC1sb3dlci04NzQ0MGIvYmluL3NlcnZlcicsJ1NlcnZlciBQSUQgaWRlbnRpdHkgZGlmZmVycycpCiAgcD1CQVNFLydkYXRyZWUtZGlyZWN0LXJldHJ5LnB5JztuZWVkKG5vdCBwLmV4aXN0cygpLCd0ZXN0IGFscmVhZHkgc3RhZ2VkOyBwcmVzZXJ2ZScpO3Aud3JpdGVfYnl0ZXMoUGF0aChfX2ZpbGVfXykucmVhZF9ieXRlcygpKTtwLmNobW9kKDBvNzAwKQogIHJlc3VsdD1zdWJwcm9jZXNzLnJ1bihbJy91c3IvYmluL25zZW50ZXInLCctdCcsc3RyKHBpZCksJy1uJywnLS0nLCcvdXNyL2Jpbi9weXRob24zJywnLUknLCctQicsc3RyKHApLCctLWJvb3QtaWQnLGEuYm9vdF9pZCwnLS1pbnNpZGUnXSx0aW1lb3V0PTQ4MCkKICBmb3IgbG9nIGluIFtCQVNFLydzZXJ2ZXItZW52ZC1kaXJlY3QubG9nJyxCQVNFLydoL2xvZ3MvdWJsay1kYWVtb24ubG9nJyxCQVNFLnBhcmVudC8nbGF1bmNoLWV2aWRlbmNlLXI0L3Jvb3QubG9nJ106CiAgIGlmIG5vdCBsb2cuZXhpc3RzKCk6Y29udGludWUKICAgd2l0aCBsb2cub3BlbigncmInKSBhcyBmOmYuc2VlayhtYXgoMCxsb2cuc3RhdCgpLnN0X3NpemUtMTYwMDApKTtyYXc9Zi5yZWFkKDE2MDAwKS5kZWNvZGUoJ3V0ZjgnLCdyZXBsYWNlJykKICAgaW1wb3J0IHJlCiAgIGxpbmVzPVt4IGZvciB4IGluIHJhdy5zcGxpdGxpbmVzKCkgaWYgbm90IHJlLnNlYXJjaChyJyg/aSl0b2tlbnxwYXNzd29yZHxhdXRob3JpemF0aW9ufGFwaS5rZXl8cHJpdmF0ZS5rZXknLHgpXQogICBwcmludChqc29uLmR1bXBzKHsnbG9nJzpzdHIobG9nKSwndGFpbCc6bGluZXNbLTQwOl19KSxmbHVzaD1UcnVlKQogIG5lZWQocmVzdWx0LnJldHVybmNvZGU9PTAsJ2d1ZXN0IHRlc3QgZmFpbGVkOyBkaWFnbm9zdGljcyBhdHRhY2hlZCcpO3JldHVybgogam91cm5hbD1QYXRoKCcvcnVuL2FlbnYtc2hhcmVkLTg3NDQwYi1yNC9zdGF0ZS9yb290Lmpzb24nKQogYmVmb3JlPWpzb24ubG9hZHMoam91cm5hbC5yZWFkX2J5dGVzKCkpCiBhdXRoPXsnWC1BUEktS2V5JzooQkFTRS8nYXBpLWtleScpLnJlYWRfdGV4dCgpLnN0cmlwKCl9CiBwYXlsb2FkPXsndGVtcGxhdGVJRCc6VEVNUExBVEUsJ3RpbWVvdXQnOjM2MCwnYXV0b1BhdXNlJzpGYWxzZSwnc2VjdXJlJzpUcnVlLCdhbGxvd19pbnRlcm5ldF9hY2Nlc3MnOkZhbHNlLCdtZXRhZGF0YSc6eydwdXJwb3NlJzonc2hhcmVkLWxvd2VyLWRhdHJlZS1jb3cnLCdub2RlJzpob3N0fX0KIGd1ZXN0PWpzb24ubG9hZHMocmVxdWlyZShjYWxsKCdQT1NUJywnL3NhbmRib3hlcycseyoqYXV0aCwnQ29udGVudC1UeXBlJzonYXBwbGljYXRpb24vanNvbid9LGpzb24uZHVtcHMocGF5bG9hZCkuZW5jb2RlKCksMjAwKSwoMjAwLDIwMSksJ3NhbmRib3ggY3JlYXRlJykpCiBzaWQ9Z3Vlc3RbJ3NhbmRib3hJRCddO3ByaW50KGpzb24uZHVtcHMoeydldmVudCc6J1NIQVJFRF9EQVRSRUVfU0FOREJPWF9DUkVBVEVEJywnbm9kZSc6aG9zdCwnc2FuZGJveElkJzpzaWR9KSxmbHVzaD1UcnVlKQogdHJ5OgogIGhlYWRlcnM9eyd4LWFnZW50ZW52LXNhbmRib3gtaWQnOnNpZCwneC1hZ2VudGVudi10YXJnZXQtcG9ydCc6JzQ5OTgzJywnWC1BY2Nlc3MtVG9rZW4nOmd1ZXN0WydlbnZkQWNjZXNzVG9rZW4nXX0KICBkZWYgZmlsZShtZXRob2QscGF0aCxkYXRhPU5vbmUpOgogICB1cmk9Jy9wcm94eS9maWxlcz8nK3VybGxpYi5wYXJzZS51cmxlbmNvZGUoeydwYXRoJzpwYXRoLCd1c2VybmFtZSc6J3Jvb3QnfSkKICAgaWYgZGF0YSBpcyBOb25lOnJldHVybiBjYWxsKG1ldGhvZCx1cmksaGVhZGVycyx0aW1lb3V0PTQ1KQogICBib3VuZGFyeT0nYWVudi0nK3NlY3JldHMudG9rZW5faGV4KDEyKQogICBib2R5PShmJy0te2JvdW5kYXJ5fVxyXG5Db250ZW50LURpc3Bvc2l0aW9uOiBmb3JtLWRhdGE7IG5hbWU9ImZpbGUiOyBmaWxlbmFtZT0ibWFya2VyIlxyXG5Db250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL29jdGV0LXN0cmVhbVxyXG5cclxuJykuZW5jb2RlKCkrZGF0YStmJ1xyXG4tLXtib3VuZGFyeX0tLVxyXG4nLmVuY29kZSgpCiAgIHJldHVybiBjYWxsKG1ldGhvZCx1cmkseyoqaGVhZGVycywnQ29udGVudC1UeXBlJzonbXVsdGlwYXJ0L2Zvcm0tZGF0YTsgYm91bmRhcnk9Jytib3VuZGFyeX0sYm9keSw0NSkKICBoYXNoZXM9e30KICBmb3IgbmFtZSBpbiAoJy9ldGMvb3MtcmVsZWFzZScsJy91c3IvYmluL2VudicpOgogICByYXc9cmVxdWlyZShmaWxlKCdHRVQnLG5hbWUpLCgyMDAsKSwnbG93ZXIgcmVhZCcpO25lZWQocmF3LCdlbXB0eSBsb3dlciByZWFkJyk7aGFzaGVzW25hbWVdPWhhc2hsaWIuc2hhMjU2KHJhdykuaGV4ZGlnZXN0KCkKICBtYXJrZXI9Jy9vcHQvLmFlbnYtc2hhcmVkLTg3NDQwYi1jb3cnO3JlcXVpcmUoZmlsZSgnR0VUJyxtYXJrZXIpLCg0MDQsKSwnZnJlc2ggbWFya2VyJykKICBjb250ZW50PShob3N0Kycgc2hhcmVkLWxvd2VyLXByaXZhdGUtdXBwZXJcbicpLmVuY29kZSgpO3JlcXVpcmUoZmlsZSgnUE9TVCcsbWFya2VyLGNvbnRlbnQpLCgyMDAsMjAxKSwnQ29XIHdyaXRlJykKICBuZWVkKHJlcXVpcmUoZmlsZSgnR0VUJyxtYXJrZXIpLCgyMDAsKSwnQ29XIHJlYWQnKT09Y29udGVudCwnQ29XIGNvbnRlbnRzIGRpZmZlcicpCiAgYWZ0ZXI9anNvbi5sb2Fkcyhqb3VybmFsLnJlYWRfYnl0ZXMoKSkKICBwcmludChqc29uLmR1bXBzKHsnc3RhdHVzJzonU0hBUkVEX0RBVFJFRV9HVUVTVF9JT19PSycsJ25vZGUnOmhvc3QsJ3NhbmRib3hJZCc6c2lkLCdsb3dlclNoYTI1Nic6aGFzaGVzLCdtYXJrZXJTaGEyNTYnOmhhc2hsaWIuc2hhMjU2KGNvbnRlbnQpLmhleGRpZ2VzdCgpLCdiaW5kaW5nc0JlZm9yZSc6YmVmb3JlLmdldCgnYmluZGluZ3MnKSwnYmluZGluZ3NBZnRlcic6YWZ0ZXIuZ2V0KCdiaW5kaW5ncycpLCdwb29scyc6YWZ0ZXIuZ2V0KCdwb29scycpLCd3cml0dGVuJzphZnRlci5nZXQoJ3dyaXR0ZW4nKX0pLGZsdXNoPVRydWUpCiBmaW5hbGx5OgogIHJlcXVpcmUoY2FsbCgnREVMRVRFJywnL3NhbmRib3hlcy8nK3NpZCxhdXRoLHRpbWVvdXQ9OTApLCgyMDAsMjA0KSwnc2FuZGJveCBkZWxldGUnKQogIHByaW50KGpzb24uZHVtcHMoeydldmVudCc6J1NIQVJFRF9EQVRSRUVfU0FOREJPWF9ERUxFVEVEJywnbm9kZSc6aG9zdCwnc2FuZGJveElkJzpzaWR9KSxmbHVzaD1UcnVlKQppZiBfX25hbWVfXz09J19fbWFpbl9fJzptYWluKCkNCg0K'))
   result=subprocess.run(['/usr/bin/python3','-I','-B',str(trial),'--boot-id',a.boot_id],timeout=500)
   for root in [Path('/run/aenv-shared-87440b-r4/serial'),work]:
    for parent,dirs,files in os.walk(root):
     for name in files:
      q=Path(parent)/name
      if not q.is_file() or q.is_symlink() or not any(x in name for x in ('log','stdout','stderr','serial')):continue
      with q.open('rb') as f:f.seek(max(0,q.stat().st_size-20000));raw=f.read(20000).decode('utf8','replace')
      import re
      lines=[x for x in raw.splitlines() if not re.search(r'(?i)token|password|authorization|api.key|private.key',x)]
      print(json.dumps({'guestLog':str(q),'tail':lines[-100:]}),flush=True)
   need(result.returncode==0,'guest readiness test failed; logs attached');return
  time.sleep(1)
 raise RuntimeError('Server health timeout')
if __name__=='__main__':main()