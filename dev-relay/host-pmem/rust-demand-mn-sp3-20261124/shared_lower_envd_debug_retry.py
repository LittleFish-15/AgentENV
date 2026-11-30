import argparse,hashlib,json,os,signal,stat,subprocess,time
from pathlib import Path
BASE=Path('/home/jwk/root/shared-lower-87440b/server-r4')
def need(x,m):
 if not x:raise RuntimeError(m)
def main():
 p=argparse.ArgumentParser();p.add_argument('--boot-id',required=True);a=p.parse_args()
 need(os.geteuid()==0 and os.uname().nodename.split('.')[0]=='agent1' and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==a.boot_id,'identity differs')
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
 text=text.replace('[firecracker]','[firecracker]\nlog_level = "Debug"\nserial_dir = "/run/aenv-shared-87440b-r4/serial"')
 cfg.write_text(text)
 env=dict(os.environ,TMPDIR=str(work))
 with (BASE/'server-envd-debug.log').open('xb') as log:
  child=subprocess.Popen(['/usr/bin/unshare','--net','--','/usr/bin/python3','-I','-B',str(BASE/'launch.py'),'--boot-id',a.boot_id,'--inside'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 end=time.monotonic()+100
 while time.monotonic()<end:
  need(child.poll() is None,'Server exited; see server-fc-path.log')
  r=subprocess.run(['/usr/bin/nsenter','-t',str(child.pid),'-n','--','/usr/bin/curl','-fsS','--max-time','2','http://127.0.0.1:19385/health'],capture_output=True,timeout=5)
  if r.returncode==0:
   (BASE/'pid').write_text(str(child.pid));print(json.dumps({'status':'SERVER_FIRECRACKER_PATH_FIXED','pid':child.pid,'binary':str(dst),'workDir':str(work)}),flush=True)
   import base64
   trial=BASE/'envd-debug-test.py'
   with trial.open('xb') as f:f.write(base64.b64decode('aW1wb3J0IGFyZ3BhcnNlLGhhc2hsaWIsaHR0cC5jbGllbnQsanNvbixvcyxzZWNyZXRzLHN1YnByb2Nlc3MsdGltZSx1cmxsaWIucGFyc2UKZnJvbSBwYXRobGliIGltcG9ydCBQYXRoCkJBU0U9UGF0aCgnL2hvbWUvandrL3Jvb3Qvc2hhcmVkLWxvd2VyLTg3NDQwYi9zZXJ2ZXItcjQnKQpURU1QTEFURT0nMDFhMjFjNWEtYjJiZi03NDAwLTk0YTMtZjg2MDE4N2Q3ZGY3JwpkZWYgbmVlZCh4LG0pOgogaWYgbm90IHg6cmFpc2UgUnVudGltZUVycm9yKG0pCmRlZiBjYWxsKG1ldGhvZCxwYXRoLGhlYWRlcnM9Tm9uZSxib2R5PU5vbmUsdGltZW91dD0zMCk6CiBjPWh0dHAuY2xpZW50LkhUVFBDb25uZWN0aW9uKCcxMjcuMC4wLjEnLDE5Mzg1LHRpbWVvdXQ9dGltZW91dCkKIHRyeToKICBjLnJlcXVlc3QobWV0aG9kLHBhdGgsYm9keSxoZWFkZXJzIG9yIHt9KTtyPWMuZ2V0cmVzcG9uc2UoKTtkYXRhPXIucmVhZCgxMDQ4NTc3KTtuZWVkKGxlbihkYXRhKTw9MTA0ODU3NiwncmVzcG9uc2Ugb3ZlcnNpemVkJyk7cmV0dXJuIHIuc3RhdHVzLGRhdGEKIGZpbmFsbHk6Yy5jbG9zZSgpCmRlZiByZXF1aXJlKHJlc3VsdCxjb2RlcyxsYWJlbCk6CiBjb2RlLGRhdGE9cmVzdWx0O25lZWQoY29kZSBpbiBjb2RlcyxsYWJlbCsnIEhUVFAgJytzdHIoY29kZSkpO3JldHVybiBkYXRhCmRlZiBtYWluKCk6CiBhcD1hcmdwYXJzZS5Bcmd1bWVudFBhcnNlcigpO2FwLmFkZF9hcmd1bWVudCgnLS1ib290LWlkJyxyZXF1aXJlZD1UcnVlKTthcC5hZGRfYXJndW1lbnQoJy0taW5zaWRlJyxhY3Rpb249J3N0b3JlX3RydWUnKTthPWFwLnBhcnNlX2FyZ3MoKQogbmVlZChvcy5nZXRldWlkKCk9PTAgYW5kIFBhdGgoJy9wcm9jL3N5cy9rZXJuZWwvcmFuZG9tL2Jvb3RfaWQnKS5yZWFkX3RleHQoKS5zdHJpcCgpPT1hLmJvb3RfaWQsJ2lkZW50aXR5IGRpZmZlcnMnKQogaG9zdD1vcy51bmFtZSgpLm5vZGVuYW1lLnNwbGl0KCcuJylbMF0KIGlmIG5vdCBhLmluc2lkZToKICBwaWQ9aW50KChCQVNFLydwaWQnKS5yZWFkX3RleHQoKSk7bmVlZChvcy5yZWFkbGluaygnL3Byb2MvJytzdHIocGlkKSsnL2V4ZScpPT0nL29wdC9hZW52LXNoYXJlZC1sb3dlci04NzQ0MGIvYmluL3NlcnZlcicsJ1NlcnZlciBQSUQgaWRlbnRpdHkgZGlmZmVycycpCiAgcD1CQVNFLydkYXRyZWUtZGVidWctcmV0cnkucHknO25lZWQobm90IHAuZXhpc3RzKCksJ3Rlc3QgYWxyZWFkeSBzdGFnZWQ7IHByZXNlcnZlJyk7cC53cml0ZV9ieXRlcyhQYXRoKF9fZmlsZV9fKS5yZWFkX2J5dGVzKCkpO3AuY2htb2QoMG83MDApCiAgcmVzdWx0PXN1YnByb2Nlc3MucnVuKFsnL3Vzci9iaW4vbnNlbnRlcicsJy10JyxzdHIocGlkKSwnLW4nLCctLScsJy91c3IvYmluL3B5dGhvbjMnLCctSScsJy1CJyxzdHIocCksJy0tYm9vdC1pZCcsYS5ib290X2lkLCctLWluc2lkZSddLHRpbWVvdXQ9NDgwKQogIGZvciBsb2cgaW4gW0JBU0UvJ3NlcnZlci1lbnZkLWRlYnVnLmxvZycsQkFTRS8naC9sb2dzL3VibGstZGFlbW9uLmxvZycsQkFTRS5wYXJlbnQvJ2xhdW5jaC1ldmlkZW5jZS1yNC9yb290LmxvZyddOgogICBpZiBub3QgbG9nLmV4aXN0cygpOmNvbnRpbnVlCiAgIHdpdGggbG9nLm9wZW4oJ3JiJykgYXMgZjpmLnNlZWsobWF4KDAsbG9nLnN0YXQoKS5zdF9zaXplLTE2MDAwKSk7cmF3PWYucmVhZCgxNjAwMCkuZGVjb2RlKCd1dGY4JywncmVwbGFjZScpCiAgIGltcG9ydCByZQogICBsaW5lcz1beCBmb3IgeCBpbiByYXcuc3BsaXRsaW5lcygpIGlmIG5vdCByZS5zZWFyY2gocicoP2kpdG9rZW58cGFzc3dvcmR8YXV0aG9yaXphdGlvbnxhcGkua2V5fHByaXZhdGUua2V5Jyx4KV0KICAgcHJpbnQoanNvbi5kdW1wcyh7J2xvZyc6c3RyKGxvZyksJ3RhaWwnOmxpbmVzWy00MDpdfSksZmx1c2g9VHJ1ZSkKICBuZWVkKHJlc3VsdC5yZXR1cm5jb2RlPT0wLCdndWVzdCB0ZXN0IGZhaWxlZDsgZGlhZ25vc3RpY3MgYXR0YWNoZWQnKTtyZXR1cm4KIGpvdXJuYWw9UGF0aCgnL3J1bi9hZW52LXNoYXJlZC04NzQ0MGItcjQvc3RhdGUvcm9vdC5qc29uJykKIGJlZm9yZT1qc29uLmxvYWRzKGpvdXJuYWwucmVhZF9ieXRlcygpKQogYXV0aD17J1gtQVBJLUtleSc6KEJBU0UvJ2FwaS1rZXknKS5yZWFkX3RleHQoKS5zdHJpcCgpfQogcGF5bG9hZD17J3RlbXBsYXRlSUQnOlRFTVBMQVRFLCd0aW1lb3V0JzozNjAsJ2F1dG9QYXVzZSc6RmFsc2UsJ3NlY3VyZSc6VHJ1ZSwnYWxsb3dfaW50ZXJuZXRfYWNjZXNzJzpGYWxzZSwnbWV0YWRhdGEnOnsncHVycG9zZSc6J3NoYXJlZC1sb3dlci1kYXRyZWUtY293Jywnbm9kZSc6aG9zdH19CiBndWVzdD1qc29uLmxvYWRzKHJlcXVpcmUoY2FsbCgnUE9TVCcsJy9zYW5kYm94ZXMnLHsqKmF1dGgsJ0NvbnRlbnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nfSxqc29uLmR1bXBzKHBheWxvYWQpLmVuY29kZSgpLDIwMCksKDIwMCwyMDEpLCdzYW5kYm94IGNyZWF0ZScpKQogc2lkPWd1ZXN0WydzYW5kYm94SUQnXTtwcmludChqc29uLmR1bXBzKHsnZXZlbnQnOidTSEFSRURfREFUUkVFX1NBTkRCT1hfQ1JFQVRFRCcsJ25vZGUnOmhvc3QsJ3NhbmRib3hJZCc6c2lkfSksZmx1c2g9VHJ1ZSkKIHRyeToKICBoZWFkZXJzPXsneC1hZ2VudGVudi1zYW5kYm94LWlkJzpzaWQsJ3gtYWdlbnRlbnYtdGFyZ2V0LXBvcnQnOic0OTk4MycsJ1gtQWNjZXNzLVRva2VuJzpndWVzdFsnZW52ZEFjY2Vzc1Rva2VuJ119CiAgZGVmIGZpbGUobWV0aG9kLHBhdGgsZGF0YT1Ob25lKToKICAgdXJpPScvcHJveHkvZmlsZXM/Jyt1cmxsaWIucGFyc2UudXJsZW5jb2RlKHsncGF0aCc6cGF0aCwndXNlcm5hbWUnOidyb290J30pCiAgIGlmIGRhdGEgaXMgTm9uZTpyZXR1cm4gY2FsbChtZXRob2QsdXJpLGhlYWRlcnMsdGltZW91dD00NSkKICAgYm91bmRhcnk9J2FlbnYtJytzZWNyZXRzLnRva2VuX2hleCgxMikKICAgYm9keT0oZictLXtib3VuZGFyeX1cclxuQ29udGVudC1EaXNwb3NpdGlvbjogZm9ybS1kYXRhOyBuYW1lPSJmaWxlIjsgZmlsZW5hbWU9Im1hcmtlciJcclxuQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9vY3RldC1zdHJlYW1cclxuXHJcbicpLmVuY29kZSgpK2RhdGErZidcclxuLS17Ym91bmRhcnl9LS1cclxuJy5lbmNvZGUoKQogICByZXR1cm4gY2FsbChtZXRob2QsdXJpLHsqKmhlYWRlcnMsJ0NvbnRlbnQtVHlwZSc6J211bHRpcGFydC9mb3JtLWRhdGE7IGJvdW5kYXJ5PScrYm91bmRhcnl9LGJvZHksNDUpCiAgaGFzaGVzPXt9CiAgZm9yIG5hbWUgaW4gKCcvZXRjL29zLXJlbGVhc2UnLCcvdXNyL2Jpbi9lbnYnKToKICAgcmF3PXJlcXVpcmUoZmlsZSgnR0VUJyxuYW1lKSwoMjAwLCksJ2xvd2VyIHJlYWQnKTtuZWVkKHJhdywnZW1wdHkgbG93ZXIgcmVhZCcpO2hhc2hlc1tuYW1lXT1oYXNobGliLnNoYTI1NihyYXcpLmhleGRpZ2VzdCgpCiAgbWFya2VyPScvb3B0Ly5hZW52LXNoYXJlZC04NzQ0MGItY293JztyZXF1aXJlKGZpbGUoJ0dFVCcsbWFya2VyKSwoNDA0LCksJ2ZyZXNoIG1hcmtlcicpCiAgY29udGVudD0oaG9zdCsnIHNoYXJlZC1sb3dlci1wcml2YXRlLXVwcGVyXG4nKS5lbmNvZGUoKTtyZXF1aXJlKGZpbGUoJ1BPU1QnLG1hcmtlcixjb250ZW50KSwoMjAwLDIwMSksJ0NvVyB3cml0ZScpCiAgbmVlZChyZXF1aXJlKGZpbGUoJ0dFVCcsbWFya2VyKSwoMjAwLCksJ0NvVyByZWFkJyk9PWNvbnRlbnQsJ0NvVyBjb250ZW50cyBkaWZmZXInKQogIGFmdGVyPWpzb24ubG9hZHMoam91cm5hbC5yZWFkX2J5dGVzKCkpCiAgcHJpbnQoanNvbi5kdW1wcyh7J3N0YXR1cyc6J1NIQVJFRF9EQVRSRUVfR1VFU1RfSU9fT0snLCdub2RlJzpob3N0LCdzYW5kYm94SWQnOnNpZCwnbG93ZXJTaGEyNTYnOmhhc2hlcywnbWFya2VyU2hhMjU2JzpoYXNobGliLnNoYTI1Nihjb250ZW50KS5oZXhkaWdlc3QoKSwnYmluZGluZ3NCZWZvcmUnOmJlZm9yZS5nZXQoJ2JpbmRpbmdzJyksJ2JpbmRpbmdzQWZ0ZXInOmFmdGVyLmdldCgnYmluZGluZ3MnKSwncG9vbHMnOmFmdGVyLmdldCgncG9vbHMnKSwnd3JpdHRlbic6YWZ0ZXIuZ2V0KCd3cml0dGVuJyl9KSxmbHVzaD1UcnVlKQogZmluYWxseToKICByZXF1aXJlKGNhbGwoJ0RFTEVURScsJy9zYW5kYm94ZXMvJytzaWQsYXV0aCx0aW1lb3V0PTkwKSwoMjAwLDIwNCksJ3NhbmRib3ggZGVsZXRlJykKICBwcmludChqc29uLmR1bXBzKHsnZXZlbnQnOidTSEFSRURfREFUUkVFX1NBTkRCT1hfREVMRVRFRCcsJ25vZGUnOmhvc3QsJ3NhbmRib3hJZCc6c2lkfSksZmx1c2g9VHJ1ZSkKaWYgX19uYW1lX189PSdfX21haW5fXyc6bWFpbigpDQoNCg=='))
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