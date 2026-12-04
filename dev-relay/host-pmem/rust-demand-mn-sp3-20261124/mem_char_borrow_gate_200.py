"""Inspect both hosts for the supported UB remote-NUMA borrowing path."""
import json
import shutil
import subprocess
from pathlib import Path


def run(argv):
    if shutil.which(argv[0]) is None:
        return {"available": False}
    result = subprocess.run(argv, capture_output=True, text=True, timeout=20)
    return {"exit": result.returncode, "stdout": result.stdout[:16000],
            "stderr": result.stderr[:4000]}


def main():
    config = Path("/etc/ubse")
    print(json.dumps({
        "stage": "UB_REMOTE_NUMA_BORROW_GATE",
        "numa": run(["numactl", "--hardware"]),
        "obmm_module": run(["modinfo", "obmm"]),
        "obmm_load_preview": run(["modprobe", "--dry-run", "--verbose", "obmm"]),
        "services": run(["systemctl", "is-active", "ubse", "ubsmd"]),
        "sdk_package_files": run(["rpm", "-ql", "ubs-mem-shmem", "ubs-engine-client-libs"]),
        "sdk_libraries": sorted(str(p) for p in Path("/usr/lib64").glob("*ubs*so*")),
        "ub_config_paths": sorted(str(p) for p in config.glob("*")),
        "devices": {name: Path(name).exists() for name in ("/dev/obmm", "/dev/obmm_pmem")},
    }, sort_keys=True))


if __name__ == "__main__":
    main()
