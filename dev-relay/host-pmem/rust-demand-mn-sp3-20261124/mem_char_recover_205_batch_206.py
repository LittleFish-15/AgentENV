"""Recover the completed first UB batch and its mapping evidence without borrowing."""
import hashlib
import json
from pathlib import Path
import re


def main():
    root = Path("/home/jwk/mem-char-m-ub-203-2cuq9ogk")
    raw = (root / "run1.jsonl").read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]
    evidence = (root / "run1.numa.jsonl").read_bytes()
    samples = [json.loads(line) for line in evidence.splitlines()]
    aligned = []
    for sample in samples:
        for row in sample["numa"]:
            start = row.split()[0]
            counts = dict(re.findall(r"\bN(\d+)=(\d+)\b", row))
            fields = sample["pages"].get(start, [])
            if counts:
                aligned.append((counts, fields))
    node_sets = sorted({",".join(sorted(counts)) for counts, _ in aligned})
    representative = {}
    for counts, fields in aligned:
        key = (",".join(sorted(counts)), tuple(fields))
        representative.setdefault(str(key), {"nodes": counts, "fields": fields})
    node = Path("/sys/devices/system/node/node5/meminfo")
    print(json.dumps({
        "stage": "UB_FIRST_BATCH_RECOVERED", "rows": rows, "sha256": hashlib.sha256(raw).hexdigest(),
        "stderr": (root / "run1.stderr").read_text()[-4000:],
        "mapping_bytes": len(evidence), "mapping_sha256": hashlib.sha256(evidence).hexdigest(),
        "snapshots": len(samples), "snapshots_with_n5": sum(
            any(re.search(r"\bN5=\d+", row) for row in sample["numa"]) for sample in samples),
        "mapped_node_sets": node_sets, "mapping_examples": list(representative.values())[:30],
        "node5_memtotal": next((line for line in node.read_text().splitlines() if "MemTotal" in line),
                              None) if node.exists() else None,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
