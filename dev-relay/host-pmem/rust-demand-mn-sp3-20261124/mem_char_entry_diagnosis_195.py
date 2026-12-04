"""Read the M reconciliation identities without altering entry state."""
import hashlib
import json
from pathlib import Path
import shutil


def main():
    root = Path("/root/agentenv-mn-sp3/relay-sp3-20261124")
    old = "mn-sp3-benchmark55-direct-origin-172-node-m"
    current = json.loads((root / "current-boot.json").read_text())["identity"]
    marker = json.loads((root / "reconciliations" / (old + ".json")).read_text())
    raw = (root / "jobs" / old / "state.json").read_bytes()
    original = json.loads(raw)
    print(json.dumps({
        "stage": "M_RECONCILIATION_DIAGNOSIS",
        "marker_matches_original": marker["identity"] == original["identity"],
        "identity_keys_changed": sorted(key for key in current
                                        if current[key] != original["identity"].get(key)),
        "original_state_digest_matches": marker["originalStateSha256"] == hashlib.sha256(raw).hexdigest(),
        "evidence_matches": all(hashlib.sha256(Path(row["path"]).read_bytes()).hexdigest()
                                == row["sha256"] for row in marker["evidence"]),
        "no_retry": marker["noRetry"],
        "numactl": shutil.which("numactl"),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
