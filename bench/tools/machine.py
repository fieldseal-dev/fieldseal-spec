"""The machine block every results file carries (docs/30 §4).

Collected once per session by the orchestrator. What a harness alone can know
(the database's version and settings, the ORM's version) the harness records
in its own run output; this module records the machine, the repository state
and the Python runtime the orchestrator runs under.

Every reading that the OS does not expose is recorded as `None`, never
guessed: a missing reading is something the reader can see, a guessed one is
not.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import time
from typing import Any

REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

CLASSES = ("dedicated", "workstation", "shared")


def _run(cmd: list[str]) -> str | None:
    """A command's stripped stdout, or None if it is missing or fails."""
    try:
        done = subprocess.run(cmd, check=False, capture_output=True,
                              text=True, cwd=REPO, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def git_state() -> dict[str, Any]:
    """The commit, and whether the **whole repository** is dirty
    (docs/30 §2 principle 1: a change to a core or an adapter changes what a
    script measures as surely as a change to the script)."""
    porcelain = _run(["git", "status", "--porcelain"])
    return {"git_commit": _run(["git", "rev-parse", "HEAD"]),
            "git_dirty": None if porcelain is None else bool(porcelain)}


def _cpu_model() -> str:
    cpu = platform.processor()
    text = _read("/proc/cpuinfo")
    if text:
        for line in text.splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return _run(["sysctl", "-n", "machdep.cpu.brand_string"]) or cpu


def _physical_cores() -> int | None:
    text = _read("/proc/cpuinfo")
    if text:
        pairs = set()
        phys = core = None
        for line in text.splitlines():
            if line.startswith("physical id"):
                phys = line.split(":", 1)[1].strip()
            elif line.startswith("core id"):
                core = line.split(":", 1)[1].strip()
            elif not line.strip():
                if core is not None:
                    pairs.add((phys, core))
                phys = core = None
        if core is not None:
            pairs.add((phys, core))
        return len(pairs) or None
    got = _run(["sysctl", "-n", "hw.physicalcpu"])
    return int(got) if got and got.isdigit() else None


def _ram_gib() -> float | None:
    try:
        return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
                     / 2**30, 1)
    except (ValueError, OSError, AttributeError):
        mem = _run(["sysctl", "-n", "hw.memsize"])
        return round(int(mem) / 2**30, 1) if mem and mem.isdigit() else None


def _power_source() -> str | None:
    """'ac', 'battery', or None when the OS does not say. A desktop or a
    server with no battery reads as 'ac' on Linux only if a mains supply is
    listed; otherwise None, since absence of a battery is not proof."""
    base = "/sys/class/power_supply"
    if os.path.isdir(base):
        online = None
        for name in os.listdir(base):
            kind = _read(os.path.join(base, name, "type"))
            if kind == "Mains":
                state = _read(os.path.join(base, name, "online"))
                online = (online or False) or state == "1"
        if online is not None:
            return "ac" if online else "battery"
        return None
    batt = _run(["pmset", "-g", "batt"])
    if batt:
        if "AC Power" in batt:
            return "ac"
        if "Battery Power" in batt:
            return "battery"
    return None


def _virtualisation() -> str | None:
    """What systemd-detect-virt says, or a container marker, or None."""
    got = _run(["systemd-detect-virt"])
    if got:
        return got
    if os.path.exists("/.dockerenv"):
        return "docker"
    cgroup = _read("/proc/1/cgroup") or ""
    for marker in ("docker", "kubepods", "containerd", "lxc"):
        if marker in cgroup:
            return marker
    if _run(["sysctl", "-n", "kern.hv_vmm_present"]) == "1":
        return "vm"
    return None


def collect(machine_class: str, other_load: str | None = None) -> dict[str, Any]:
    if machine_class not in CLASSES:
        raise ValueError(f"machine class must be one of {CLASSES}")
    governor = _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    no_turbo = _read("/sys/devices/system/cpu/intel_pstate/no_turbo")
    boost = _read("/sys/devices/system/cpu/cpufreq/boost")
    return {
        "class": machine_class,
        "cpu": _cpu_model(),
        "arch": platform.machine(),
        "logical_cpus": os.cpu_count(),
        "physical_cores": _physical_cores(),
        "ram_gib": _ram_gib(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "power_source": _power_source(),
        "frequency_governor": governor,
        "turbo": (None if no_turbo is None and boost is None
                  else {"intel_pstate_no_turbo": no_turbo,
                        "cpufreq_boost": boost}),
        "virtualisation": _virtualisation(),
        "other_load": other_load,
        "orchestrator_python": platform.python_version(),
        "orchestrator_python_implementation": platform.python_implementation(),
        **git_state(),
        "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "invocation": [os.path.relpath(sys.argv[0], REPO), *sys.argv[1:]],
    }


if __name__ == "__main__":
    import json

    print(json.dumps(collect(sys.argv[1] if len(sys.argv) > 1 else "shared"),
                     indent=2))
