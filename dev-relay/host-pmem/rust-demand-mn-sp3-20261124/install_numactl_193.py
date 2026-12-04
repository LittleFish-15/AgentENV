"""Install and verify the distribution's numactl package on one host."""
import json
import shutil
import subprocess


def main():
    if shutil.which("numactl") is None:
        subprocess.run(["dnf", "-y", "--setopt=install_weak_deps=False",
                        "install", "numactl"], check=True, timeout=480)
    command = shutil.which("numactl")
    if command is None:
        raise RuntimeError("numactl remains unavailable in the task PATH")
    version = subprocess.check_output([command, "--version"], text=True,
                                      stderr=subprocess.STDOUT, timeout=15)
    topology = subprocess.check_output([command, "--hardware"], text=True,
                                       stderr=subprocess.STDOUT, timeout=15)
    print(json.dumps({"stage": "NUMACTL_VERIFIED", "command": command,
                      "version": version.strip(), "topology": topology}, sort_keys=True))


if __name__ == "__main__":
    main()
