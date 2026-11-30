"""Three scoped lower-path comparisons using the existing templates and replays."""
import argparse
import base64
import ctypes
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path

REPLAY = 'aW1wb3J0IGFyZ3BhcnNlLGhhc2hsaWIsaHR0cC5jbGllbnQsanNvbixvcyxzZWNyZXRzLHN1YnByb2Nlc3MsdGltZSx1cmxsaWIucGFyc2UKZnJvbSBwYXRobGliIGltcG9ydCBQYXRoCkJBU0U9UGF0aCgnL2hvbWUvandrL3Jvb3Qvc2hhcmVkLWxvd2VyLTg3NDQwYi9zZXJ2ZXItcjQnKQpURU1QTEFURT0nMDFhMjFjNWEtYjJiZi03NDAwLTk0YTMtZjg2MDE4N2Q3ZGY3JwpkZWYgbmVlZCh4LG0pOgogaWYgbm90IHg6cmFpc2UgUnVudGltZUVycm9yKG0pCmRlZiBjYWxsKG1ldGhvZCxwYXRoLGhlYWRlcnM9Tm9uZSxib2R5PU5vbmUsdGltZW91dD0zMCk6CiBjPWh0dHAuY2xpZW50LkhUVFBDb25uZWN0aW9uKCcxMjcuMC4wLjEnLDE5Mzg1LHRpbWVvdXQ9dGltZW91dCkKIHRyeToKICBjLnJlcXVlc3QobWV0aG9kLHBhdGgsYm9keSxoZWFkZXJzIG9yIHt9KTtyPWMuZ2V0cmVzcG9uc2UoKTtkYXRhPXIucmVhZCgxMDQ4NTc3KTtuZWVkKGxlbihkYXRhKTw9MTA0ODU3NiwncmVzcG9uc2Ugb3ZlcnNpemVkJyk7cmV0dXJuIHIuc3RhdHVzLGRhdGEKIGZpbmFsbHk6Yy5jbG9zZSgpCmRlZiByZXF1aXJlKHJlc3VsdCxjb2RlcyxsYWJlbCk6CiBjb2RlLGRhdGE9cmVzdWx0O25lZWQoY29kZSBpbiBjb2RlcyxsYWJlbCsnIEhUVFAgJytzdHIoY29kZSkpO3JldHVybiBkYXRhCmRlZiBtYWluKCk6CiBpbXBvcnQgY29uY3VycmVudC5mdXR1cmVzLHNobGV4LHJlLHRocmVhZGluZwogYXA9YXJncGFyc2UuQXJndW1lbnRQYXJzZXIoKTthcC5hZGRfYXJndW1lbnQoJy0tYm9vdC1pZCcscmVxdWlyZWQ9VHJ1ZSk7YXAuYWRkX2FyZ3VtZW50KCctLWluc2lkZScsYWN0aW9uPSdzdG9yZV90cnVlJyk7YT1hcC5wYXJzZV9hcmdzKCkKIG5lZWQob3MuZ2V0ZXVpZCgpPT0wIGFuZCBQYXRoKCcvcHJvYy9zeXMva2VybmVsL3JhbmRvbS9ib290X2lkJykucmVhZF90ZXh0KCkuc3RyaXAoKT09YS5ib290X2lkLCdpZGVudGl0eSBkaWZmZXJzJykKIGhvc3Q9b3MudW5hbWUoKS5ub2RlbmFtZS5zcGxpdCgnLicpWzBdO25lZWQoaG9zdCBpbiAoJ2FnZW50MScsJ2FnZW50MicpLCdob3N0bmFtZSBkaWZmZXJzJykKIHN0YWdlPUJBU0UucGFyZW50LydyZWFsLXJlcGxheS0wNTQnO2NsaT1QYXRoKCcvb3B0L2FlbnYtb3JpZ2luLWZpeC1iYzQwOGQvYmluL2FlbnYnKQogbmVlZChoYXNobGliLnNoYTI1NihjbGkucmVhZF9ieXRlcygpKS5oZXhkaWdlc3QoKT09JzRjYTgxMWI4MWNmMzAyMDY2NmE1MTZiMTQ0ZjRhZTI3MmRjYWMxOTdkMDg2NjY5NjA2NzNjMjI1ZmMxNWMwODInLCdDTEkgZGlmZmVycycpCiBpZiBub3QgYS5pbnNpZGU6CiAgcGlkPWludCgoQkFTRS8ncGlkJykucmVhZF90ZXh0KCkpO25lZWQob3MucmVhZGxpbmsoJy9wcm9jLycrc3RyKHBpZCkrJy9leGUnKT09Jy9vcHQvYWVudi1zaGFyZWQtbG93ZXItODc0NDBiL2Jpbi9zZXJ2ZXInLCdTZXJ2ZXIgaWRlbnRpdHkgZGlmZmVycycpCiAgc3RhZ2UubWtkaXIobW9kZT0wbzcwMCk7c2NyaXB0PXN0YWdlLyd3b3JrZXIucHknO3NjcmlwdC53cml0ZV9ieXRlcyhQYXRoKF9fZmlsZV9fKS5yZWFkX2J5dGVzKCkpCiAgY2ZnPXN0YWdlLydjb25maWcvYWVudic7Y2ZnLm1rZGlyKHBhcmVudHM9VHJ1ZSxtb2RlPTBvNzAwKQogIChjZmcvJ2NyZWRlbnRpYWxzJykud3JpdGVfdGV4dCgndXJsID0gImh0dHA6Ly8xMjcuMC4wLjE6MTkzODUiXG5hcGlfa2V5ID0gJytqc29uLmR1bXBzKChCQVNFLydhcGkta2V5JykucmVhZF90ZXh0KCkuc3RyaXAoKSkrJ1xuJyk7KGNmZy8nY3JlZGVudGlhbHMnKS5jaG1vZCgwbzYwMCkKICBlbnY9e2s6diBmb3Igayx2IGluIG9zLmVudmlyb24uaXRlbXMoKSBpZiBrLmxvd2VyKCkgbm90IGluICgnaHR0cF9wcm94eScsJ2h0dHBzX3Byb3h5JywnYWxsX3Byb3h5Jywnbm9fcHJveHknKX07ZW52LnVwZGF0ZShYREdfQ09ORklHX0hPTUU9c3RyKHN0YWdlLydjb25maWcnKSxOT19QUk9YWT0nKicsbm9fcHJveHk9JyonKQogIHI9c3VicHJvY2Vzcy5ydW4oWycvdXNyL2Jpbi9uc2VudGVyJywnLXQnLHN0cihwaWQpLCctbicsJy0tJywnL3Vzci9iaW4vcHl0aG9uMycsJy1JJywnLUInLHN0cihzY3JpcHQpLCctLWJvb3QtaWQnLGEuYm9vdF9pZCwnLS1pbnNpZGUnXSxlbnY9ZW52LHRpbWVvdXQ9NzIwMCkKICBuZWVkKHIucmV0dXJuY29kZT09MCwncmVhbCByZXBsYXkgZmFpbGVkOyBzY29wZWQgZXZpZGVuY2UgcmV0YWluZWQnKTtyZXR1cm4KIGF1dGg9eydYLUFQSS1LZXknOihCQVNFLydhcGkta2V5JykucmVhZF90ZXh0KCkuc3RyaXAoKX07bG9jaz10aHJlYWRpbmcuTG9jaygpO3Jlc3VsdHM9W10KIHNwZWNzPVsoJ2RhdHJlZWlvX19kYXRyZWUtNDAxJywnMDFhMjFjNWEtYjJiZi03NDAwLTk0YTMtZjg2MDE4N2Q3ZGY3JywnZmZmMDNkMDBlZmU3ZDQ2OTRkYThkNTY1YWI1OTViOTYxZjA1NjhjMjcxYzQwNTllNGMzNTA1YzYyODE1OGY2ZScpLCgnY2FhcmxvczBfX2Vudi0yMjMnLCcwMWEyMWM1Yy0wNDE3LTc1YjAtODQ3MS03MWMyNGEwYjU1ZWUnLCc1MDVhMmI4MjIxY2QwNzc4ZTk2ZjEwYzg4M2RlMmQzNGMxM2Q5MjU1Nzg3MWU3OWE3ZDc5ZDgxNjAyNDNkMmJlJyldCiBkZWYgZW1pdChyb3cpOgogIHdpdGggbG9jazpwcmludChqc29uLmR1bXBzKHJvdyksZmx1c2g9VHJ1ZSkKIGRlZiByZXBsYXkoc3BlYyk6CiAgbmFtZSx0ZW1wbGF0ZSxkaWdlc3Q9c3BlYztyYXc9KEJBU0UucGFyZW50LydyZWFsLXJlcGxheS0wNTEnLyhuYW1lKycuanNvbicpKS5yZWFkX2J5dGVzKCk7bmVlZChoYXNobGliLnNoYTI1NihyYXcpLmhleGRpZ2VzdCgpPT1kaWdlc3QsJ3RyYWplY3RvcnkgZGlmZmVycycpCiAgc3RlcHM9anNvbi5sb2FkcyhyYXcpWyd0cmFqZWN0b3J5J107d29yaz1zdGFnZS9uYW1lO3dvcmsubWtkaXIobW9kZT0wbzcwMCkKICBwYXlsb2FkPXsndGVtcGxhdGVJRCc6dGVtcGxhdGUsJ3RpbWVvdXQnOjcyMDAsJ2F1dG9QYXVzZSc6RmFsc2UsJ3NlY3VyZSc6VHJ1ZSwnYWxsb3dfaW50ZXJuZXRfYWNjZXNzJzpGYWxzZSwnbWV0YWRhdGEnOnsncHVycG9zZSc6J3JlYWwtdHJhamVjdG9yeS0wNTQnLCdub2RlJzpob3N0fX0KICBndWVzdD1qc29uLmxvYWRzKHJlcXVpcmUoY2FsbCgnUE9TVCcsJy9zYW5kYm94ZXMnLHsqKmF1dGgsJ0NvbnRlbnQtVHlwZSc6J2FwcGxpY2F0aW9uL2pzb24nfSxqc29uLmR1bXBzKHBheWxvYWQpLmVuY29kZSgpLDIwMCksKDIwMCwyMDEpLCdjcmVhdGUnKSkKICBzaWQ9Z3Vlc3RbJ3NhbmRib3hJRCddO2JlZ2FuPXRpbWUudGltZSgpO3Jvd3M9W107ZGVsZXRlZD1GYWxzZQogIGVtaXQoeydldmVudCc6J1JFQUxfUkVQTEFZX1NUQVJURUQnLCdub2RlJzpob3N0LCd0cmFqZWN0b3J5JzpuYW1lLCdzYW5kYm94SWQnOnNpZCwndGltZVVuaXgnOmJlZ2FufSkKICB0cnk6CiAgIGZvciBpbmRleCxpdGVtIGluIGVudW1lcmF0ZShzdGVwcyk6CiAgICBhY3Rpb249aXRlbS5nZXQoJ2FjdGlvbicsJycpCiAgICBpZiBub3QgYWN0aW9uLnN0cmlwKCk6Y29udGludWUKICAgIGlmIGFjdGlvbi5zdHJpcCgpLmxvd2VyKCkgaW4gKCdzdWJtaXQnLCdmaW5pc2gnLCdkb25lJyk6YnJlYWsKICAgIG5lZWQodGltZS50aW1lKCktYmVnYW48NjYwMCwncmVwbGF5IGRlYWRsaW5lIHJlYWNoZWQnKQogICAgZGVsYXk9ZmxvYXQoaXRlbS5nZXQoJ2RlbGF5X3RpbWUnLDApKTtuZWVkKDA8PWRlbGF5PDM2MDAsJ2ludmFsaWQgZGVsYXknKQogICAgbWFya2VyPSdBRU5WX1NURVBfJytzZWNyZXRzLnRva2VuX2hleCgxMikKICAgIGlubmVyPSdzZXQgK28gcGlwZWZhaWw7IGV4cG9ydCBQQUdFUj1jYXQgTUFOUEFHRVI9Y2F0IEdJVF9QQUdFUj1jYXQgTEVTUz0tRlJYOyBjZCAvIHx8IGV4aXQgMTI1OyAnK2FjdGlvbgogICAgd3JhcHBlZD0nc2V0ICtlOyAvYWdlbnRlbnYvYmluL2J1c3lib3ggdGltZW91dCAtcyBURVJNIC1rIDUgMzAwIC9iaW4vYmFzaCAtbCAtYyAnK3NobGV4LnF1b3RlKGlubmVyKSsnOyBjb2RlPSQ/OyBwcmludGYgIlxuJyttYXJrZXIrJyAlc1xuIiAiJGNvZGUiOyBleGl0IDAnCiAgICBvdXQ9d29yay8oJyUwM2Quc3Rkb3V0JyVpbmRleCk7ZXJyPXdvcmsvKCclMDNkLnN0ZGVyciclaW5kZXgpO3N0YXJ0ZWQ9dGltZS50aW1lKCkKICAgIHdpdGggb3V0Lm9wZW4oJ3hiJykgYXMgbyxlcnIub3BlbigneGInKSBhcyBlOgogICAgIHI9c3VicHJvY2Vzcy5ydW4oW3N0cihjbGkpLCdleGVjJyxzaWQsJy9iaW4vYmFzaCcsJy1jJyx3cmFwcGVkXSxzdGRpbj1zdWJwcm9jZXNzLkRFVk5VTEwsc3Rkb3V0PW8sc3RkZXJyPWUsdGltZW91dD0zMzApCiAgICB3aXRoIG91dC5vcGVuKCdyYicpIGFzIGY6Zi5zZWVrKG1heCgwLG91dC5zdGF0KCkuc3Rfc2l6ZS00MDk2KSk7dGFpbD1mLnJlYWQoKQogICAgbWF0Y2g9cmUuc2VhcmNoKHJlLmVzY2FwZShtYXJrZXIuZW5jb2RlKCkpK3JiJyAoXGQrKScsdGFpbCkKICAgIHJvdz17J2luZGV4JzppbmRleCwnY29tbWFuZFNoYTI1Nic6aGFzaGxpYi5zaGEyNTYoYWN0aW9uLmVuY29kZSgpKS5oZXhkaWdlc3QoKSwndHJhbnNwb3J0RXhpdCc6ci5yZXR1cm5jb2RlLCdjb21tYW5kRXhpdCc6aW50KG1hdGNoLmdyb3VwKDEpKSBpZiBtYXRjaCBlbHNlIE5vbmUsJ3N0YXJ0ZWQnOnN0YXJ0ZWQsJ2ZpbmlzaGVkJzp0aW1lLnRpbWUoKSwnZGVsYXlTZWNvbmRzJzpkZWxheSwnc3Rkb3V0Qnl0ZXMnOm91dC5zdGF0KCkuc3Rfc2l6ZSwnc3RkZXJyQnl0ZXMnOmVyci5zdGF0KCkuc3Rfc2l6ZX0KICAgIHJvd3MuYXBwZW5kKHJvdyk7ZW1pdCh7J2V2ZW50JzonUkVBTF9SRVBMQVlfU1RFUCcsJ25vZGUnOmhvc3QsJ3RyYWplY3RvcnknOm5hbWUsKipyb3d9KQogICAgbmVlZChyLnJldHVybmNvZGU9PTAgYW5kIG1hdGNoIGlzIG5vdCBOb25lLCdDTEkgdHJhbnNwb3J0IG9yIGNvbW1hbmQgY29tcGxldGlvbiBmYWlsZWQnKQogICAgdGltZS5zbGVlcChkZWxheSkKICAgcmVzdWx0PXsndHJhamVjdG9yeSc6bmFtZSwndGVtcGxhdGUnOnRlbXBsYXRlLCdzYW5kYm94SWQnOnNpZCwnc3RhcnRlZCc6YmVnYW4sJ2ZpbmlzaGVkJzp0aW1lLnRpbWUoKSwnc3RlcHMnOmxlbihyb3dzKSwnbm9uemVyb0NvbW1hbmRzJzpzdW0oeFsnY29tbWFuZEV4aXQnXSE9MCBmb3IgeCBpbiByb3dzKSwnY29tbWFuZFRpbWVvdXRzJzpzdW0oeFsnY29tbWFuZEV4aXQnXT09MTI0IGZvciB4IGluIHJvd3MpLCdyb3dzJzpyb3dzfQogICAod29yay8ncmVzdWx0Lmpzb24nKS53cml0ZV90ZXh0KGpzb24uZHVtcHMocmVzdWx0LGluZGVudD0yKSk7cmV0dXJuIHJlc3VsdAogIGZpbmFsbHk6CiAgIHJlcXVpcmUoY2FsbCgnREVMRVRFJywnL3NhbmRib3hlcy8nK3NpZCxhdXRoLHRpbWVvdXQ9OTApLCgyMDAsMjA0KSwnZGVsZXRlIHNhbmRib3gnKTtlbWl0KHsnZXZlbnQnOidSRUFMX1JFUExBWV9TQU5EQk9YX0RFTEVURUQnLCdub2RlJzpob3N0LCdzYW5kYm94SWQnOnNpZH0pCiB3aXRoIGNvbmN1cnJlbnQuZnV0dXJlcy5UaHJlYWRQb29sRXhlY3V0b3IobWF4X3dvcmtlcnM9MikgYXMgcG9vbDoKICBmdXR1cmVzPVtwb29sLnN1Ym1pdChyZXBsYXkscykgZm9yIHMgaW4gc3BlY3NdO2Vycm9ycz1bXQogIGZvciBmIGluIGNvbmN1cnJlbnQuZnV0dXJlcy5hc19jb21wbGV0ZWQoZnV0dXJlcyk6CiAgIHRyeTpyZXN1bHRzLmFwcGVuZChmLnJlc3VsdCgpKQogICBleGNlcHQgRXhjZXB0aW9uIGFzIGU6ZXJyb3JzLmFwcGVuZChzdHIoZSkpO2VtaXQoeydldmVudCc6J1JFQUxfUkVQTEFZX0ZBSUxFRCcsJ3JlYXNvbic6c3RyKGUpfSkKIHN1bW1hcnk9eydzdGF0dXMnOidSRUFMX1RSQUpFQ1RPUklFU19DT01QTEVURUQnIGlmIG5vdCBlcnJvcnMgZWxzZSAnUkVBTF9UUkFKRUNUT1JJRVNfRkFJTEVEJywnbm9kZSc6aG9zdCwncmVzdWx0cyc6W3trOnYgZm9yIGssdiBpbiByLml0ZW1zKCkgaWYgayE9J3Jvd3MnfSBmb3IgciBpbiByZXN1bHRzXSwnZXJyb3JzJzplcnJvcnN9CiAoc3RhZ2UvJ3N1bW1hcnkuanNvbicpLndyaXRlX3RleHQoanNvbi5kdW1wcyhzdW1tYXJ5LGluZGVudD0yKSk7ZW1pdChzdW1tYXJ5KTtuZWVkKG5vdCBlcnJvcnMsJ3JlYWwgcmVwbGF5IHRyYW5zcG9ydCBmYWlsZWQnKQppZiBfX25hbWVfXz09J19fbWFpbl9fJzptYWluKCk='
BASE = Path('/home/jwk/root/shared-lower-87440b/server-r4')
ROOT = BASE.parent / 'benefit-comparison-057'
CONFIG = BASE / 'config.toml'
SERVER = '/opt/aenv-shared-lower-87440b/bin/server'
TEMPLATES = ['01a21c5a-b2bf-7400-94a3-f860187d7df7', '01a21c5c-0417-75b0-8471-71c24a0b55ee']


def need(value, message):
    if not value:
        raise RuntimeError(message)


def emit(value):
    print(json.dumps(value), flush=True)


def processes():
    rows = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            exe = os.readlink(proc / 'exe')
            argv = (proc / 'cmdline').read_bytes().split(b'\0')
            ticks = (proc / 'stat').read_text().split(') ', 1)[1].split()[19]
        except OSError:
            continue
        if Path(exe).name in ('server', 'uvm-ublk-daemon', 'firecracker'):
            rows.append((int(proc.name), exe, argv, ticks))
    return rows


def stop_consumers():
    rows = processes()
    for pid, exe, argv, ticks in rows:
        need(Path(exe).name != 'firecracker', 'live guest remains; preserve')
        need(str(CONFIG).encode() in argv, 'unrelated consumer; preserve')
    rows.sort(key=lambda row: Path(row[1]).name != 'server')
    for pid, exe, argv, ticks in rows:
        proc = Path('/proc') / str(pid)
        if not (proc / 'exe').exists():
            continue
        need(os.readlink(proc / 'exe') == exe
             and (proc / 'cmdline').read_bytes().split(b'\0') == argv
             and (proc / 'stat').read_text().split(') ', 1)[1].split()[19] == ticks,
             'process identity changed')
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 30
        while (proc / 'exe').exists() and time.monotonic() < deadline:
            time.sleep(.2)
        need(not (proc / 'exe').exists(), 'consumer did not stop')


def start_server(config, label, boot):
    CONFIG.write_text(config)
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
    env.update(NO_PROXY='*', no_proxy='*', TMPDIR='/run/aenv-shared-87440b-r4/firecracker')
    with (ROOT / (label + '-server.log')).open('xb') as log:
        child = subprocess.Popen(
            ['/usr/bin/unshare', '--net', '--', '/usr/bin/python3', '-I', '-B',
             str(BASE / 'launch-direct.py'), '--boot-id', boot, '--inside'],
            env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True)
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        need(child.poll() is None, 'Server exited; inspect comparison server log')
        result = subprocess.run(
            ['/usr/bin/nsenter', '-t', str(child.pid), '-n', '--', '/usr/bin/curl',
             '-fsS', '--max-time', '2', 'http://127.0.0.1:19385/health'],
            capture_output=True, timeout=5)
        if result.returncode == 0:
            (BASE / 'pid').write_text(str(child.pid))
            return
        time.sleep(1)
    raise RuntimeError('Server health timeout')


def lower_files(host):
    repo = (Path('/opt/aenv-datree-import-001/snapshot-store/repository') if host == 'agent1'
            else Path('/home/jwk/agent/sp3-mn/aenv-tit-d01/h/snapshot-store/repository'))
    rows = {}
    for tid in TEMPLATES:
        doc = json.loads((repo / 'catalog/records' / (tid + '.json')).read_bytes())
        for item in doc['committed']['rootfs_layers']:
            layer = item['Managed']
            path = repo / 'managed-layers' / (layer['digest'].replace(':', '_') + '.overlaybd.commit')
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_size == layer['size'], 'lower identity differs')
            key = (info.st_dev, info.st_ino)
            if key not in rows:
                rows[key] = {'path': str(path), 'digest': layer['digest'], 'bytes': info.st_size,
                             'device': info.st_dev, 'inode': info.st_ino, 'templates': []}
            rows[key]['templates'].append(tid)
    return list(rows.values())


LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.mmap.restype = ctypes.c_void_p
LIBC.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
LIBC.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
LIBC.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]


def resident(row, evict=False):
    fd = os.open(row['path'], os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need((info.st_dev, info.st_ino, info.st_size) == (row['device'], row['inode'], row['bytes']),
             'lower file changed')
        if evict:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        size = info.st_size
        page = os.sysconf('SC_PAGE_SIZE')
        addr = LIBC.mmap(None, size, 0, 1, fd, 0)
        need(addr != ctypes.c_void_p(-1).value, 'mincore mmap failed')
        try:
            vector = (ctypes.c_ubyte * ((size + page - 1) // page))()
            need(LIBC.mincore(addr, size, vector) == 0, 'mincore failed')
            return sum(min(page, size - i * page) for i, value in enumerate(vector) if value & 1)
        finally:
            LIBC.munmap(addr, size)
    finally:
        os.close(fd)


def snapshot(files):
    resident_rows = [{**row, 'residentBytes': resident(row)} for row in files]
    process_rows = []
    for pid, exe, argv, ticks in processes():
        proc = Path('/proc') / str(pid)
        try:
            values = {}
            for line in (proc / 'smaps_rollup').read_text().splitlines():
                name, _, tail = line.partition(':')
                if name in ('Rss', 'Pss', 'Pss_Anon', 'Pss_File', 'Pss_Shmem'):
                    values[name] = int(tail.split()[0]) * 1024
            process_rows.append({'pid': pid, 'exe': exe, **values})
        except OSError:
            pass
    root = json.loads(Path('/run/aenv-shared-87440b-r4/state/root.json').read_bytes())
    result = {'timeUnix': time.time(), 'lowers': resident_rows,
              'lowerResidentBytes': sum(row['residentBytes'] for row in resident_rows),
              'processes': process_rows, 'bindings': root['bindings'], 'written': root['written'],
              'poolIds': list(root['pools'])}
    directory = Path('/var/lib/aenv-ub-sdk/shared-lower-87440b/directory-87440b003898e0d55e39c49bb459d768.json')
    if directory.exists():
        doc = json.loads(directory.read_bytes())
        result['directory'] = {
            'readyUnits': len([row for row in doc['units'].values() if row['ready']]),
            'readyBytes': sum(row['unit']['length'] for row in doc['units'].values() if row['ready']),
            'allocatedBytes': sum(row['descriptor']['bytes'] for row in doc['pools']),
            'faulted': doc['faulted'], 'pending': len(doc['pending'])}
        effective = {}
        for key, (index, layer_bytes) in doc['block_indices'].items():
            block = int(key.rsplit(':', 1)[1])
            if str(index) in doc['units'] and doc['units'][str(index)]['ready']:
                effective[index] = min(262144, layer_bytes - block * 262144)
        result['directory']['effectiveLowerBytes'] = sum(effective.values())
        result['directory']['effectiveBoundBytes'] = sum(effective.get(index, 0) for index in root['bindings'])
    return result


def replay(label, files, boot):
    source = base64.b64decode(REPLAY).decode().replace('real-replay-054', 'benefit-' + label + '-057')
    # Add create latency to the existing replay result without changing any trajectory action.
    source = source.replace("  guest=json.loads(require(call('POST'", "  create_started=time.time()\n  guest=json.loads(require(call('POST'")
    source = source.replace("'started':began,'finished':time.time(),'steps'",
                            "'createStarted':create_started,'started':began,'finished':time.time(),'steps'")
    script = ROOT / (label + '-replay.py')
    script.write_text(source)
    before = snapshot(files)
    stop = threading.Event()
    errors = []
    sample_path = ROOT / (label + '-samples.jsonl')

    def sample():
        with sample_path.open('x') as stream:
            while not stop.is_set():
                try:
                    stream.write(json.dumps(snapshot(files)) + '\n')
                    stream.flush()
                except Exception as error:
                    errors.append(str(error))
                    return
                stop.wait(5)

    thread = threading.Thread(target=sample)
    thread.start()
    try:
        with (ROOT / (label + '-replay.log')).open('xb') as output:
            result = subprocess.run(['/usr/bin/python3', '-I', '-B', str(script), '--boot-id', boot],
                                    stdout=output, stderr=subprocess.STDOUT, timeout=2400)
    finally:
        stop.set()
        thread.join(30)
    after = snapshot(files)
    summary_path = BASE.parent / ('benefit-' + label + '-057') / 'summary.json'
    summary = json.loads(summary_path.read_bytes()) if summary_path.exists() else None
    series = []
    for line in sample_path.read_text().splitlines():
        point = json.loads(line)
        series.append({
            'timeUnix': point['timeUnix'], 'lowerResidentBytes': point['lowerResidentBytes'],
            'firecrackerPssBytes': sum(row.get('Pss', 0) for row in point['processes']
                                       if Path(row['exe']).name == 'firecracker'),
            'serverUblkPssBytes': sum(row.get('Pss', 0) for row in point['processes']
                                     if Path(row['exe']).name != 'firecracker'),
            'firecrackerCount': sum(Path(row['exe']).name == 'firecracker' for row in point['processes'])})
    row = {'phase': label, 'before': before, 'after': after, 'replayExit': result.returncode,
           'summary': summary, 'samplerErrors': errors, 'samplesFile': str(sample_path), 'series': series}
    (ROOT / (label + '-result.json')).write_text(json.dumps(row, indent=2))
    emit({'event': 'BENEFIT_PHASE_RESULT', **row})
    need(result.returncode == 0 and not errors and not thread.is_alive(), 'comparison phase failed')
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--boot-id', required=True)
    args = parser.parse_args()
    host = os.uname().nodename.split('.')[0]
    need(os.geteuid() == 0 and host in ('agent1', 'agent2')
         and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == args.boot_id, 'identity differs')
    need(hashlib.sha256(Path(SERVER).read_bytes()).hexdigest() ==
         'a53f02b3c0af7385b518a15289182f66b23ec95da8ffa76cca3939fb2a9afe9c', 'Server binary differs')
    original = CONFIG.read_text()
    need('rootfs_backing_mode = "ub_shared"' in original, 'expected current shared mode')
    local = original.replace('rootfs_backing_mode = "ub_shared"', 'rootfs_backing_mode = "local"')
    local = '\n'.join(line for line in local.splitlines() if not line.strip().startswith('shared_broker =')) + '\n'
    ROOT.mkdir(mode=0o700)
    (ROOT / 'original-config.toml').write_text(original)
    (ROOT / 'original-config.toml').chmod(0o600)
    files = lower_files(host)
    results = []
    try:
        stop_consumers()
        initial = snapshot(files)
        emit({'event': 'BENEFIT_INITIAL_STATE', **initial})
        for row in files:
            resident(row, evict=True)
        emit({'event': 'BENEFIT_AFTER_SCOPED_CACHE_ADVICE', 'phase': 'shared_ub_warm', **snapshot(files)})
        start_server(original, 'shared-start', args.boot_id)
        results.append(replay('shared_ub_warm', files, args.boot_id))
        stop_consumers()
        for row in files:
            resident(row, evict=True)
        emit({'event': 'BENEFIT_AFTER_SCOPED_CACHE_ADVICE', 'phase': 'local_first', **snapshot(files)})
        start_server(local, 'local-start', args.boot_id)
        results.append(replay('local_first', files, args.boot_id))
        results.append(replay('local_repeat', files, args.boot_id))
    finally:
        # If any test guest remains, stop_consumers refuses and leaves the evidence intact.
        stop_consumers()
        start_server(original, 'shared-restored', args.boot_id)
        emit({'event': 'UB_SHARED_SERVER_RESTORED', 'node': host})
    emit({'status': 'BENEFIT_COMPARISON_COMPLETED', 'node': host,
          'phases': [row['phase'] for row in results], 'directory': str(ROOT)})


if __name__ == '__main__':
    main()
