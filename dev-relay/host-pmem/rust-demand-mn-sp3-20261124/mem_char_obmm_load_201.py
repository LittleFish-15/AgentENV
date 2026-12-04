"""Load the distribution OBMM module and report device readiness."""
import json
import os
from pathlib import Path
import stat
import subprocess


def output(argv):
    return subprocess.check_output(argv, text=True, stderr=subprocess.STDOUT, timeout=30).strip()


def main():
    kernel = os.uname().release
    expected = Path("/lib/modules") / kernel / "kernel/drivers/ub/obmm/obmm.ko.xz"
    actual = Path(output(["modinfo", "-F", "filename", "obmm"]))
    vermagic = output(["modinfo", "-F", "vermagic", "obmm"])
    if os.geteuid() != 0 or actual != expected or vermagic.split()[0] != kernel:
        raise RuntimeError("OBMM module identity differs from the verified distribution module")
    preview = output(["modprobe", "--dry-run", "--verbose", "obmm"])
    loaded = Path("/sys/module/obmm")
    if not loaded.is_dir():
        if preview.split() != ["insmod", str(expected)]:
            raise RuntimeError("OBMM load preview differs: " + preview)
        output(["modprobe", "obmm"])
    devices = {}
    for name in ("/dev/obmm", "/dev/obmm_pmem"):
        path = Path(name)
        devices[name] = path.exists() and stat.S_ISCHR(path.stat().st_mode)
    online = loaded.is_dir()
    print(json.dumps({"stage": "OBMM_LOAD_CHECK", "loaded": online, "devices": devices,
                      "module": str(actual), "vermagic": vermagic}, sort_keys=True), flush=True)
    if not online or not devices["/dev/obmm"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
