"""Verify installed numactl and locate the user's benchmark source on N."""
import hashlib
import json
import os
from pathlib import Path
import subprocess


def main():
    candidates = []
    for base in (Path("/root"), Path("/home/jwk")):
        if not base.is_dir():
            continue
        for root, dirs, files in os.walk(base, followlinks=False):
            depth = len(Path(root).relative_to(base).parts)
            dirs[:] = [name for name in dirs if depth < 3 and not name.startswith(".")
                       and name not in {"relay-sp3-20261124", "target", "node_modules"}]
            if "mem_char.c" in files:
                path = Path(root) / "mem_char.c"
                if not path.is_symlink() and path.stat().st_size <= 256 * 1024:
                    candidates.append({"path": str(path),
                                       "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    report = {"stage": "NUMACTL_AND_SOURCE_CHECK", "sources": candidates}
    for key, command in (("rpm", ["rpm", "-q", "numactl"]),
                         ("hardware", ["/usr/bin/numactl", "--hardware"])):
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        report[key] = {"exit": result.returncode, "stdout": result.stdout[:24000],
                       "stderr": result.stderr[:4000]}
    print(json.dumps(report, sort_keys=True))
    if any(report[key]["exit"] for key in ("rpm", "hardware")):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
