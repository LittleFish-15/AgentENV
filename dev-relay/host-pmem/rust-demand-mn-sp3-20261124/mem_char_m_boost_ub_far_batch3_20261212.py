"""Resume the last UB-far batch of the 950 boost retest."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import subprocess
import tempfile
import time

HELPER = '\n#include <stdbool.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n#include <ubs_mem.h>\n\nint main(int argc, char **argv) {\n    if (argc != 4) return 5;\n    int report_fd = atoi(argv[1]);\n    if (report_fd < 3) return 5;\n    ubsmem_options_t opts;\n    int rc = ubsmem_init_attributes(&opts);\n    if (!rc) rc = ubsmem_initialize(&opts);\n    if (rc) { fprintf(stderr, "SDK init rc=%d\\n", rc); return 1; }\n    unsigned socket = (unsigned)atoi(argv[2]);\n    unsigned numa = (unsigned)atoi(argv[3]);\n    if (!((socket == 0 && numa == 0) || (socket == 1 && numa == 2))) return 5;\n    const ubs_mem_location_t provider = { .slot_id=2, .socket_id=socket, .numa_id=numa, .port_id=1 };\n    void *lease = NULL;\n    rc = ubsmem_lease_malloc_with_location(&provider, 4ULL << 30,\n                                           UBSM_FLAG_MALLOC_WITH_NUMA, &lease);\n    if (rc || !lease) {\n        fprintf(stderr, "NUMA lease rc=%d\\n", rc);\n        ubsmem_finalize();\n        return 2;\n    }\n    int sent = dprintf(report_fd, "LEASE %p\\n", lease);\n    close(report_fd);\n    if (sent < 0) {\n        rc = ubsmem_lease_free(lease);\n        if (!rc) ubsmem_finalize();\n        return 6;\n    }\n    (void)getchar();\n    rc = ubsmem_lease_free(lease);\n    fprintf(stderr, "NUMA lease free rc=%d\\n", rc);\n    if (rc) return 3;\n    return ubsmem_finalize() ? 4 : 0;\n}\n'
SOURCE_SHA = "ba703934f4dc4a015d20c19fd1e51380748f0f2418f479751eceb87fbbc84b0b"
SOURCE = Path("/home/jwk/mem-char-m-local-198-8yopmgtb/mem_char.c")
CPUS = list(range(0, 66, 2))
SYS_NODES = Path("/sys/devices/system/node")


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def mem_kib(node, field):
    data = (SYS_NODES / ("node%d" % node) / "meminfo").read_text()
    return int(re.search(r"\b" + field + r":\s+(\d+) kB", data)[1])


def main():
    need(os.geteuid() == 0 and os.uname().nodename.split(".")[0] == "agent1", "M only")
    need(Path("/dev/obmm").exists(), "OBMM device missing")
    topology = subprocess.check_output(["ubsectl", "display", "topo", "-t", "cpu"],
                                       text=True, timeout=20)
    need(re.search(r"1/0/1-2/0/1\s+agent1\(1\)\s+0\s+1\s+\S+\s+agent2\(2\)\s+0\s+1", topology),
         "N Socket 0 provider topology differs")
    identities = set()
    for cpu in CPUS:
        path = Path("/sys/devices/system/cpu") / ("cpu%d" % cpu)
        need(cpu in os.sched_getaffinity(0) and (path / "node0").exists(), "baseline CPU unavailable")
        identities.add(tuple((path / "topology" / name).read_text().strip()
                             for name in ("physical_package_id", "core_id")))
    need(len(identities) == 33, "baseline CPU physical core identities differ")
    raw = SOURCE.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == SOURCE_SHA, "198 source digest differs")
    user = pwd.getpwnam("jwk")
    dest = Path(tempfile.mkdtemp(prefix="mem-char-m-boost-ub-far-resume-", dir=user.pw_dir))
    os.chown(dest, user.pw_uid, user.pw_gid)
    source = dest / "mem_char.c"
    source.write_bytes(raw)
    os.chown(source, user.pw_uid, user.pw_gid)
    run_as_jwk = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [],
                  "env": {**os.environ, "HOME": user.pw_dir}}
    subprocess.run(["gcc", "-O3", "-pthread", "mem_char.c", "-o", "mem_char"],
                   cwd=dest, check=True, timeout=120, **run_as_jwk)
    for scene, socket, numa in (("ub-far", 1, 2),):
        need(re.search(rf"1/{socket}/1-2/{socket}/1\s+agent1\(1\)\s+{socket}\s+1\s+\S+\s+agent2\(2\)\s+{socket}\s+1",
                       topology), "requested N provider link topology differs")
        output_dir = dest / scene
        output_dir.mkdir(mode=0o700)
        os.chown(output_dir, user.pw_uid, user.pw_gid)
        os.link(dest / "mem_char", output_dir / "mem_char")
        borrow_and_measure(output_dir, run_as_jwk, scene, socket, numa)


def borrow_and_measure(dest, run_as_jwk, scene, socket, numa):
    before = {int(path.name[4:]) for path in SYS_NODES.glob("node[0-9]*")}
    need(before == {0, 1, 2, 3}, "unexpected pre-existing NUMA node; preserve")
    # Compile and run the SDK client from a root-owned private directory.
    with tempfile.TemporaryDirectory(prefix="mem-char-lease-boost-ub-far-resume-", dir="/root/agentenv-mn-sp3") as private:
        helper = Path(private) / "borrow"
        private_source = Path(private) / "borrow.c"
        private_source.write_text(HELPER)
        subprocess.run(["gcc", "-O2", str(private_source), "-o", str(helper), "-lubsm_sdk"],
                       check=True, timeout=120)
        report_read, report_write = os.pipe()
        try:
            lease = subprocess.Popen([str(helper), str(report_write), str(socket), str(numa)], stdin=subprocess.PIPE,
                                     stdout=None, text=True, pass_fds=(report_write,))
        except BaseException:
            os.close(report_read)
            raise
        finally:
            os.close(report_write)
        target = None
        try:
            with os.fdopen(report_read) as report:
                need(select.select([report], [], [], 120)[0], "UB lease startup timed out")
                line = report.readline()
            need(re.fullmatch(r"LEASE 0x[0-9a-f]+\s*", line), "UB lease did not report a mapping")
            address = line.split()[1][2:]
            maps = (Path("/proc") / str(lease.pid) / "numa_maps").read_text().splitlines()
            policy = next((r.split()[1] for r in maps if r.split()[0] == address), "")
            match = re.fullmatch(r"prefer(?:red)?:([0-9]+)", policy)
            need(match, "SDK mapping did not identify a preferred remote NUMA node")
            target = int(match[1])
            after = {int(path.name[4:]) for path in SYS_NODES.glob("node[0-9]*")}
            need(after - before == {target} and not (SYS_NODES / ("node%d" % target) /
                 "cpulist").read_text().strip() and mem_kib(target, "MemFree") >= 3 * 1024**2,
                 "borrowed NUMA node or capacity differs")
            command = ["/usr/bin/numactl", "--membind=" + str(target), "./mem_char",
                       str(CPUS[0]), ",".join(map(str, CPUS[1:])), "3"]
            print(json.dumps({"stage": "M_BORROWS_N_STARTED", "scene": scene, "provider": [2, socket, numa, 1],
                              "target": target, "command": command, "directory": str(dest),
                              "source_sha256": SOURCE_SHA}), flush=True)
            measure(command, dest, run_as_jwk, target, scene)
        finally:
            lease.stdin.close()
            need(lease.wait(timeout=180) == 0, "SDK did not confirm lease release")
            if target is not None:
                path = SYS_NODES / ("node%d" % target) / "meminfo"
                deadline = time.monotonic() + 20
                while path.exists() and mem_kib(target, "MemTotal") and time.monotonic() < deadline:
                    time.sleep(1)
                need(not path.exists() or mem_kib(target, "MemTotal") == 0, "borrowed NUMA capacity remains")
            print(json.dumps({"stage": "M_BORROWS_N_RETURNED", "scene": scene, "target": target}), flush=True)


def measure(command, dest, run_as_jwk, target, scene):
    for batch in (3,):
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
        stderr_text = err.read_text()
        valid = child.returncode == 0 and "sched_setaffinity" not in stderr_text and len(rows) == 65
        if not valid:
            print(json.dumps({"stage": "BOOST_UB_FAR_BATCH_FAILED", "batch": batch,
                              "exit_code": child.returncode, "row_count": len(rows),
                              "stderr_tail": stderr_text[-6000:]}), flush=True)
        need(valid, "benchmark output invalid; see " + str(dest))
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
        print(json.dumps({"scene": scene, "batch": batch, "target": target, "rows": rows, "numa_evidence": str(evidence),
                          "snapshots": len(samples), "peak_mapping_huge_kib": peak_huge}), flush=True)


def tail(path, limit=6000):
    with path.open("rb") as handle:
        handle.seek(max(0, os.fstat(handle.fileno()).st_size - limit))
        return handle.read(limit).decode("utf-8", errors="replace")


def previous_batch():
    previous = Path('/home/jwk/mem-char-m-node0-ub-209-t16ghs4f/ub-far')
    data, stderr = previous / "run3.jsonl", previous / "run3.stderr"
    last = None
    count = 0
    if data.is_file():
        with data.open("rb") as handle:
            for line in handle:
                count += 1
                last = line
    print(json.dumps({"stage": "BOOST_UB_FAR_PREVIOUS_BATCH", "batch": 3,
                      "directory": str(previous), "row_count": count,
                      "last_row": last.decode("utf-8", errors="replace")[:4000] if last else None,
                      "stderr_tail": tail(stderr) if stderr.is_file() else None}), flush=True)


def boost_snapshot(checkpoint):
    sys_cpu = Path("/sys/devices/system/cpu")
    global_boost = (sys_cpu / "cpufreq/boost").read_text().strip()
    policies = {cpu: sys_cpu / f"cpu{cpu}/cpufreq" for cpu in CPUS}
    core_boost = {cpu: (policy / "boost").read_text().strip() for cpu, policy in policies.items()}
    sampled = {cpu: {field: (policies[cpu] / field).read_text().strip() for field in
                     ("scaling_max_freq", "scaling_cur_freq", "cpuinfo_cur_freq")}
               for cpu in (0, 2, 32, 64)}
    print(json.dumps({"stage": "MEM_CHAR_BOOST_SNAPSHOT", "baseline_round": "209",
                      "checkpoint": checkpoint, "global_boost": global_boost,
                      "test_core_boost": core_boost, "frequency_khz": sampled}), flush=True)
    need(global_boost == "1" and set(core_boost.values()) == {"1"}
         and all(item["scaling_max_freq"] == "2600000" for item in sampled.values()),
         "CPUFreq boost or the verified upper bound changed")


if __name__ == "__main__":
    need(os.geteuid() == 0 and os.uname().nodename.split(".")[0] == "agent1", "M only")
    previous_batch()
    boost_snapshot("resume-before")
    main()
    boost_snapshot("resume-after")
