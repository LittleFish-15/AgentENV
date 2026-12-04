"""Inspect current NUMA and UB borrowing support on N."""
import json
from pathlib import Path
import re
import subprocess


def run(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def main():
    packages = run(["rpm", "-qa", "--qf", "%{NAME}\n"])
    ub_packages = sorted({name for name in packages["stdout"].splitlines()
                          if re.search(r"(^ub|obmm|numactl)", name, re.I)})
    files = {}
    for name in ub_packages:
        result = run(["rpm", "-ql", name])
        files[name] = [line for line in result["stdout"].splitlines()
                       if re.search(r"/(s?bin)/|borrow|numa.*\.so|libubsmem", line, re.I)][:60]
    modules = [line.split()[0] for line in Path("/proc/modules").read_text().splitlines()]
    print(json.dumps({"stage": "UB_BORROW_READINESS", "numa": run(["numactl", "--hardware"]),
                      "ub_modules": [name for name in modules if re.search(r"ub|obmm", name, re.I)],
                      "devices": {name: Path(name).exists() for name in ("/dev/obmm", "/dev/obmm_pmem")},
                      "packages": files}, sort_keys=True))


if __name__ == "__main__":
    main()
