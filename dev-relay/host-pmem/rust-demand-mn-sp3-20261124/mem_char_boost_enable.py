"""Enable and verify the Linux CPUFreq boost switch for the 950 retest."""
import json
from pathlib import Path
import sys


CPU_SYSFS = Path("/sys/devices/system/cpu")
BOOST = CPU_SYSFS / "cpufreq/boost"
TEST_CPUS = range(0, 66, 2)
SAMPLE_CPUS = (0, 2, 32, 64)


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def snapshot():
    policies = {cpu: CPU_SYSFS / f"cpu{cpu}/cpufreq" for cpu in TEST_CPUS}
    return {
        "global_boost": read(BOOST),
        "test_core_boost": {str(cpu): read(policy / "boost") for cpu, policy in policies.items()},
        "sampled_policies": {
            str(cpu): {field: read(policies[cpu] / field) for field in (
                "scaling_driver", "scaling_governor", "scaling_max_freq", "cpuinfo_max_freq",
                "scaling_cur_freq", "cpuinfo_cur_freq",
            )} for cpu in SAMPLE_CPUS
        },
    }


def main():
    before = snapshot()
    error = None
    if before["global_boost"] == "0":
        try:
            BOOST.write_text("1\n")
        except OSError as exc:
            error = str(exc)
    elif before["global_boost"] != "1":
        error = "Unrecognized or unavailable global boost switch"

    after = snapshot()
    verified = (error is None and after["global_boost"] == "1"
                and set(after["test_core_boost"].values()) == {"1"})
    print(json.dumps({
        "stage": "MEM_CHAR_BOOST_RUNTIME_ENABLE",
        "before": before,
        "after": after,
        "verified": verified,
        "error": error,
    }, sort_keys=True))
    return 0 if verified else 1


if __name__ == "__main__":
    sys.exit(main())
