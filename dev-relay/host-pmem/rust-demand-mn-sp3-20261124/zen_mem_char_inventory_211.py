"""Return benchmark output and topology from the user-designated directory on N."""
import hashlib
import json
import os
from pathlib import Path
import re

ROOTS = tuple(Path("/home/jwk/agent") / key / "memtest" for key in ("zi", "zj"))
TYPES = {"idle_lat", "bw_scale", "loaded_lat"}
METADATA = re.compile(r"topo|hardware|lscpu|numa|command|\.seconds$|\.stderr$|page.size|thp|sha256|version", re.I)


def main():
    roots = []
    checks = []
    for candidate in ROOTS:
        actual = candidate.resolve()
        valid = actual in ROOTS and actual.is_dir()
        checks.append({"requested": str(candidate), "resolved": str(actual), "usable": valid})
        if valid and actual not in roots:
            roots.append(actual)
    datasets = [collect(root) for root in roots]
    report = json.dumps({"stage": "ZEN_MEM_CHAR_DATA_COLLECTED", "path_checks": checks,
                         "datasets": datasets}, ensure_ascii=True)
    if len(report.encode()) > 900 * 1024:
        raise RuntimeError("Dataset exceeds the bounded relay payload")
    print(report, flush=True)
    if not any(row["rows"] for data in datasets for row in data["files"]):
        raise SystemExit(1)


def collect(ROOT):
    manifest, results = [], []
    for directory, dirs, files in os.walk(ROOT, followlinks=False):
        base = Path(directory)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and len(base.relative_to(ROOT).parts) < 5)
        for name in sorted(files):
            path = base / name
            if name.startswith(".") or path.is_symlink() or not path.is_file():
                continue
            entry = {"path": str(path.relative_to(ROOT)), "bytes": path.stat().st_size}
            manifest.append(entry)
            if entry["bytes"] > 384 * 1024 or len(manifest) > 500:
                continue
            raw = path.read_bytes()
            entry["sha256"] = hashlib.sha256(raw).hexdigest()
            try:
                lines = raw.decode("utf-8-sig").splitlines()
            except UnicodeDecodeError:
                continue
            rows, commands = [], []
            for number, line in enumerate(lines, 1):
                if "numactl" in line and "--membind" in line and "mem_char" in line:
                    commands.append({"line": number, "text": line})
                if not line.lstrip().startswith("{"):
                    continue
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if isinstance(value, dict) and value.get("type") in TYPES:
                    rows.append({"line": number, "record": value})
            if rows or commands or METADATA.search(name):
                data = {**entry, "rows": rows, "commands": commands}
                if METADATA.search(name) and not rows and entry["bytes"] <= 32 * 1024:
                    data["text"] = "\n".join(lines)
                results.append(data)
    return {"root": str(ROOT), "manifest": manifest[:500], "files": results}


if __name__ == "__main__":
    main()

