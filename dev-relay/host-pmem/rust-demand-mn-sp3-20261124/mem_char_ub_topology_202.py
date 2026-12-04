"""Resolve the exact N provider location before M borrows memory."""
import json
from pathlib import Path
import subprocess


def capture(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=25)
    return {"exit": result.returncode, "stdout": result.stdout[:30000],
            "stderr": result.stderr[:4000]}


def main():
    print(json.dumps({
        "stage": "M_BORROWS_FROM_N_TOPOLOGY",
        "topology": capture(["/usr/bin/ubsectl", "display", "topo", "-t", "cpu"]),
        "socket_numa": capture(["lscpu", "-p=CPU,NODE,SOCKET"]),
        "nodes": capture(["numactl", "--hardware"]),
        "obmm": Path("/dev/obmm").exists(),
        "sdk_symbols": capture(["nm", "-D", "--defined-only", "/usr/lib64/libubsm_sdk.so"]),
        "headers": [str(p) for root in ("/usr/include", "/usr/local/include")
                    for p in Path(root).glob("**/ubs_mem.h")],
    }, sort_keys=True))


if __name__ == "__main__":
    main()
