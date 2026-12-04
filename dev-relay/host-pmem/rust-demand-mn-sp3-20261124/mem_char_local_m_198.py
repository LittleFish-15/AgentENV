"""Copy the pinned N source and run the M local DRAM baseline."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile
import time

SOURCE_SHA = "ba703934f4dc4a015d20c19fd1e51380748f0f2418f479751eceb87fbbc84b0b"
REMOTE = "jwk@90.96.12.112:/home/jwk/agent/zj/memtest/mem_char.c"
HOST = "90.96.12.112"
HOST_KEY = "SHA256:OWbB11cJjmHBjk27fV7+OP7/ksWj/AxB7g7iuh5bYzM"
CPUS = list(range(96, 162, 2))


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    need(os.geteuid() == 0 and os.uname().nodename.split(".")[0] == "agent1", "M only")
    user = pwd.getpwnam("jwk")
    identities = set()
    for cpu in CPUS:
        location = Path("/sys/devices/system/cpu") / ("cpu" + str(cpu))
        need(cpu in os.sched_getaffinity(0) and (location / "node1").exists(), "CPU unavailable")
        identities.add(tuple((location / "topology" / name).read_text().strip()
                             for name in ("physical_package_id", "core_id")))
    need(len(identities) == len(CPUS), "CPU list includes SMT siblings")
    known_hosts = Path(user.pw_dir) / ".ssh/known_hosts"
    lookup = subprocess.check_output(["ssh-keygen", "-F", HOST, "-f", str(known_hosts)])
    fingerprints = subprocess.check_output(["ssh-keygen", "-lf", "-"], input=lookup, text=False)
    ed25519 = [line.split()[1] for line in fingerprints.splitlines() if line.endswith(b"(ED25519)")]
    need(set(ed25519) == {HOST_KEY.encode()}, "N trusted fingerprint differs")
    dest = Path(tempfile.mkdtemp(prefix="mem-char-m-local-198-", dir=user.pw_dir))
    os.chown(dest, user.pw_uid, user.pw_gid)
    run_as_jwk = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [],
                  "env": {**os.environ, "HOME": user.pw_dir}}
    source = dest / "mem_char.c"
    with open("/dev/tty", "r+b", buffering=0) as tty:
        subprocess.run(["/usr/bin/scp", "-o", "StrictHostKeyChecking=yes",
                        "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=15",
                        "-o", "GlobalKnownHostsFile=/dev/null",
                        "-o", "UserKnownHostsFile=" + str(known_hosts), "--", REMOTE, str(source)],
                       stdin=tty, stdout=tty, stderr=tty, timeout=180, check=True, **run_as_jwk)
    need(hashlib.sha256(source.read_bytes()).hexdigest() == SOURCE_SHA, "N source digest differs")
    subprocess.run(["gcc", "-O3", "-pthread", "mem_char.c", "-o", "mem_char"],
                   cwd=dest, check=True, timeout=180, **run_as_jwk)
    command = ["/usr/bin/numactl", "--cpunodebind=1", "--membind=1", "./mem_char",
               str(CPUS[0]), ",".join(map(str, CPUS[1:])), "3"]
    print(json.dumps({"stage": "M_LOCAL_STARTED", "command": command, "directory": str(dest),
                      "source_sha256": SOURCE_SHA}), flush=True)
    for batch in range(1, 4):
        out, err = dest / ("run%d.jsonl" % batch), dest / ("run%d.stderr" % batch)
        evidence = dest / ("run%d.numa.jsonl" % batch)
        with out.open("w") as stdout, err.open("w") as stderr, evidence.open("w") as mappings:
            child = subprocess.Popen(command, cwd=dest, stdout=stdout, stderr=stderr, **run_as_jwk)
            deadline = time.monotonic() + 600
            try:
                while child.poll() is None:
                    need(time.monotonic() < deadline, "benchmark time bound exceeded")
                    try:
                        rows = (Path("/proc") / str(child.pid) / "numa_maps").read_text().splitlines()
                        rows = [r for r in rows if re.search(r"\bbind:1\b", r) and "anon=" in r]
                        if rows:
                            addresses = {r.split()[0] for r in rows}
                            smaps = (Path("/proc") / str(child.pid) / "smaps").read_text().splitlines()
                            pages = {}
                            address = ""
                            for line in smaps:
                                if re.match(r"^[0-9a-f]+-[0-9a-f]+ ", line):
                                    address = line.split("-", 1)[0]
                                if address in addresses and line.startswith(
                                        ("Size:", "KernelPageSize:", "AnonHugePages:")):
                                    pages.setdefault(address, []).append(line)
                            mappings.write(json.dumps({"numa": rows, "pages": pages}) + "\n")
                    except FileNotFoundError:
                        pass
                    time.sleep(2)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        rows = [json.loads(row) for row in out.read_text().splitlines()]
        need(child.returncode == 0 and "sched_setaffinity" not in err.read_text()
             and len(rows) == 65, "benchmark output invalid; see " + str(dest))
        print(json.dumps({"batch": batch, "rows": rows, "numa_evidence": str(evidence)}), flush=True)


if __name__ == "__main__":
    main()
