"""Inspect the rebooted 950 hosts without starting mem_char or changing host state."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


CPU_SYSFS = Path("/sys/devices/system/cpu")
NUMA_SYSFS = Path("/sys/devices/system/node")
BASELINE_SOURCE = Path("/home/jwk/mem-char-m-local-198-8yopmgtb/mem_char.c")
BASELINE_SHA256 = "ba703934f4dc4a015d20c19fd1e51380748f0f2418f479751eceb87fbbc84b0b"
TEST_CPUS = range(0, 66, 2)


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def capture(argv):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=25,
                                env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"error": type(error).__name__}
    return {"exit": result.returncode, "stdout": result.stdout[:24000],
            "stderr": result.stderr[:4000]}


def frequency(cpu):
    policy = CPU_SYSFS / f"cpu{cpu}" / "cpufreq"
    return {name: read(policy / name) for name in (
        "scaling_driver", "scaling_governor", "scaling_min_freq", "scaling_max_freq",
        "scaling_cur_freq", "cpuinfo_min_freq", "cpuinfo_max_freq", "cpuinfo_cur_freq",
        "bios_limit", "boost", "energy_performance_preference")}


def test_core(cpu, affinity):
    path = CPU_SYSFS / f"cpu{cpu}"
    return {
        "cpu": cpu,
        "in_affinity": cpu in affinity,
        "node0": (path / "node0").exists(),
        "socket": read(path / "topology/physical_package_id"),
        "core": read(path / "topology/core_id"),
    }


def main():
    affinity = os.sched_getaffinity(0)
    cores = [test_core(cpu, affinity) for cpu in TEST_CPUS]
    source = None
    if os.uname().nodename.split(".")[0] == "agent1":
        try:
            digest = hashlib.sha256(BASELINE_SOURCE.read_bytes()).hexdigest()
            source = {"sha256": digest, "matches_208_209": digest == BASELINE_SHA256}
        except OSError as error:
            source = {"error": type(error).__name__}
    nodes = {
        node.name: {name: read(node / name) for name in ("cpulist", "meminfo", "distance")}
        for node in sorted(NUMA_SYSFS.glob("node[0-9]*"))
    }
    print(json.dumps({
        "stage": "MEM_CHAR_BOOST_READ_ONLY_PREFLIGHT",
        "boot_id": read("/proc/sys/kernel/random/boot_id"),
        "kernel": os.uname().release,
        "page_size": os.sysconf("SC_PAGE_SIZE"),
        "thp": {name: read(Path("/sys/kernel/mm/transparent_hugepage") / name)
                for name in ("enabled", "defrag", "hpage_pmd_size")},
        "boost": read(CPU_SYSFS / "cpufreq/boost"),
        "cpb": read(CPU_SYSFS / "cpufreq/cpb"),
        "frequency_cpu0_and_traffic_samples_khz": {
            cpu: frequency(cpu) for cpu in (0, 2, 32, 64)},
        "test_cores": cores,
        "test_cores_match": all(row["node0"] and row["in_affinity"] and row["socket"] == "0"
                                and row["core"] is not None for row in cores)
                            and len({row["core"] for row in cores}) == 33,
        "nodes": nodes,
        "baseline_source": source,
        "gcc": capture(["gcc", "--version"]),
        "numactl": capture(["/usr/bin/numactl", "--hardware"]),
        "ub_topology": capture(["/usr/bin/ubsectl", "display", "topo", "-t", "cpu"]),
        "obmm": {path: Path(path).exists() for path in
                 ("/sys/module/obmm", "/dev/obmm", "/dev/obmm_pmem")},
        "ub_services": {service: capture(["systemctl", "is-active", service])
                        for service in ("ubse", "ubsmd")},
        "ub_sdk_library": capture(["gcc", "-print-file-name=libubsm_sdk.so"]),
        "ub_sdk_headers": [str(path) for root in ("/usr/include", "/usr/local/include")
                           for path in Path(root).glob("**/ubs_mem.h")],
        "tools": {name: shutil.which(name) for name in ("gcc", "numactl", "ubsectl")},
    }, sort_keys=True))


if __name__ == "__main__":
    main()
