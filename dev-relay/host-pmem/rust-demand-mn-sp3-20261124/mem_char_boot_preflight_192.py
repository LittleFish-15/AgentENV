"""Read-only readiness inventory for the M/N mem_char experiment."""
import json
import shutil
import subprocess
from pathlib import Path


def capture(argv):
    if not shutil.which(argv[0]):
        return {"available": False}
    result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    return {"exit": result.returncode, "stdout": result.stdout[:24000],
            "stderr": result.stderr[:2000]}


def read(path):
    try:
        return Path(path).read_text().strip()[:4000]
    except OSError:
        return None


def main():
    nodes = sorted(Path("/sys/devices/system/node").glob("node[0-9]*"))
    print(json.dumps({
        "stage": "MEM_CHAR_POST_REBOOT_PREFLIGHT",
        "boot_id": read("/proc/sys/kernel/random/boot_id"),
        "page_size": capture(["getconf", "PAGE_SIZE"]),
        "cpu_topology": capture(["lscpu", "-e=CPU,NODE,SOCKET,CORE,CACHE,ONLINE"]),
        "numa": capture(["numactl", "-H"]),
        "gcc": capture(["gcc", "--version"]),
        "thp_enabled": read("/sys/kernel/mm/transparent_hugepage/enabled"),
        "thp_pmd_size": read("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size"),
        "nodes": {p.name: {"cpus": read(p / "cpulist"),
                           "memory_blocks": len(list(p.glob("memory[0-9]*")))}
                  for p in nodes},
        "obmm_devices": {p: Path(p).exists() for p in ("/dev/obmm", "/dev/obmm_pmem")},
        "ub_service_state": capture(["systemctl", "is-active", "ubse", "ubsmd"]),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
