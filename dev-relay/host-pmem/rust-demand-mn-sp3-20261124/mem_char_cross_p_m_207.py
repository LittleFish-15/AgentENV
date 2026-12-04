"""Measure M Socket 0 CPU access to Socket 1 DRAM."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile
import time


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    need(os.geteuid() == 0 and os.uname().nodename.split(".")[0] == "agent1", "M only")
    cpus = list(range(96, 162, 2))
    sys_cpu = Path("/sys/devices/system/cpu")
    identities = set()
    for cpu in cpus:
        path = sys_cpu / ("cpu%d" % cpu)
        need(cpu in os.sched_getaffinity(0) and (path / "node1").exists(), "baseline CPU unavailable")
        identities.add(tuple((path / "topology" / name).read_text().strip()
                             for name in ("physical_package_id", "core_id")))
    target_cpus = (Path("/sys/devices/system/node/node2") / "cpulist").read_text().strip()
    target_cpu = int(target_cpus.split(",")[0].split("-")[0])
    target_socket = (sys_cpu / ("cpu%d" % target_cpu) / "topology/physical_package_id").read_text().strip()
    need(len(identities) == 33 and {item[0] for item in identities} == {"0"}
         and target_socket == "1", "cross-socket topology differs")
    baseline = Path("/home/jwk/mem-char-m-local-198-8yopmgtb")
    raw = (baseline / "mem_char.c").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    need(digest == "ba703934f4dc4a015d20c19fd1e51380748f0f2418f479751eceb87fbbc84b0b",
         "baseline source differs")
    for batch in range(1, 4):
        data = (baseline / ("run%d.numa.jsonl" % batch)).read_bytes()
        samples = [json.loads(line) for line in data.splitlines()]
        n1 = sum(any(re.search(r"\bN1=\d+", row) for row in sample["numa"]) for sample in samples)
        print(json.dumps({"stage": "M_LOCAL_198_MAPPING_RECOVERED", "batch": batch,
                          "snapshots": len(samples), "snapshots_with_n1": n1,
                          "sha256": hashlib.sha256(data).hexdigest()}), flush=True)
    user = pwd.getpwnam("jwk")
    dest = Path(tempfile.mkdtemp(prefix="mem-char-cross-p-207-", dir=user.pw_dir))
    os.chown(dest, user.pw_uid, user.pw_gid)
    source = dest / "mem_char.c"
    source.write_bytes(raw)
    os.chown(source, user.pw_uid, user.pw_gid)
    run_as_jwk = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [],
                  "env": {**os.environ, "HOME": user.pw_dir}}
    subprocess.run(["gcc", "-O3", "-pthread", "mem_char.c", "-o", "mem_char"],
                   cwd=dest, check=True, timeout=120, **run_as_jwk)
    command = ["/usr/bin/numactl", "--cpunodebind=1", "--membind=2", "./mem_char",
               str(cpus[0]), ",".join(map(str, cpus[1:])), "3"]
    print(json.dumps({"stage": "M_CROSS_P_STARTED", "command": command,
                      "directory": str(dest), "source_sha256": digest}), flush=True)
    measure(command, dest, run_as_jwk, 2)


def measure(command, dest, run_as_jwk, target):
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
                        rows = [r for r in rows if re.search(rf"\bbind:{target}\b", r) and "anon=" in r]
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
        samples = [json.loads(line) for line in evidence.read_text().splitlines()]
        mapped = []
        for sample in samples:
            for row in sample["numa"]:
                fields = sample["pages"].get(row.split()[0], [])
                size = next((int(field.split()[1]) for field in fields if field.startswith("Size:")), 0)
                pages = {int(node): int(count) for node, count in re.findall(r"\bN(\d+)=(\d+)", row)}
                if size >= 8192 and pages:
                    mapped.append((size, pages))
        need(any(size >= 262144 and pages.get(target, 0) >= 65536 for size, pages in mapped),
             "full-size target mapping missing")
        need(all(set(pages) == {target} for _, pages in mapped), "off-target workload mapping")
        peak_huge = max((int(line.split()[1]) for sample in samples
                         for lines in sample["pages"].values() for line in lines
                         if line.startswith("AnonHugePages:")), default=0)
        print(json.dumps({"batch": batch, "rows": rows, "numa_evidence": str(evidence),
                          "snapshots": len(samples), "peak_mapping_huge_kib": peak_huge}), flush=True)

if __name__ == "__main__":
    main()
