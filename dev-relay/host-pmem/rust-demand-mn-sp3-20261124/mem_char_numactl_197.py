"""Install and verify the distribution's numactl package on one host."""
import json
from pathlib import Path
import shutil
import subprocess


def main():
    installed = json.loads(Path("/home/jwk/root/mem-char-entry-upgrade-196/installed.json").read_bytes())
    if installed["entrySha256"] != '4530891ac7aa587ae6f7d77e3546bc9772394a8c4340e03612985da2e4c9f7cd' or installed["old172StateUnchanged"] is not True:
        raise RuntimeError("M entry installation not confirmed")
    if shutil.which("numactl") is None:
        subprocess.run(["dnf", "-y", "--setopt=install_weak_deps=False",
                        "install", "numactl"], check=True, timeout=480)
    command = shutil.which("numactl")
    if command is None:
        raise RuntimeError("numactl remains unavailable in the task PATH")
    version = subprocess.check_output(["rpm", "-q", "numactl"], text=True,
                                      stderr=subprocess.STDOUT, timeout=15)
    topology = subprocess.check_output([command, "--hardware"], text=True,
                                       stderr=subprocess.STDOUT, timeout=15)
    print(json.dumps({"stage": "NUMACTL_VERIFIED", "command": command,
                      "version": version.strip(), "topology": topology}, sort_keys=True))


if __name__ == "__main__":
    main()
