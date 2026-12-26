"""What to do on Linux when the agent's sandbox does not start: advice only, nothing is changed.

The sandbox there is bubblewrap, with socat for the way to its proxies. The checks run outside any
session, and only after a startup check that did not pass.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping

from .paths import find_executable

NEEDED_PROGRAMS: Mapping[str, str] = {"bwrap": "bubblewrap", "socat": "socat"}
APPARMOR_SWITCH = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
CONTAINER_MARKS = ("/.dockerenv", "/run/.containerenv")
BWRAP_PATH = "/usr/bin/bwrap"
# What the sandbox needs of bubblewrap: its own user, process and network namespaces and a /proc.
TRIAL_ARGS = (
    *("--ro-bind", "/", "/"),
    *("--dev", "/dev"),
    *("--proc", "/proc"),
    *("--unshare-user", "--unshare-pid", "--unshare-net"),
    "true",
)
APPARMOR_STEPS = f"""\
sudo tee /etc/apparmor.d/bwrap <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap {BWRAP_PATH} flags=(unconfined) {{
  userns,

  include if exists <local/bwrap>
}}
EOF
sudo systemctl reload apparmor"""


def _starts(bwrap: str, environ: Mapping[str, str]) -> bool:
    try:
        done = subprocess.run(
            [bwrap, *TRIAL_ARGS],
            env={"PATH": environ.get("PATH", "")},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def _switched_on(path: str) -> bool:
    try:
        with open(path, encoding="ascii") as handle:
            return handle.read(8).strip() == "1"
    except (OSError, ValueError):
        return False


def sandbox_advice(
    environ: Mapping[str, str],
    workspace: str,
    *,
    apparmor_switch: str = APPARMOR_SWITCH,
    container_marks: tuple[str, ...] = CONTAINER_MARKS,
) -> tuple[str, ...]:
    """Lines that say what is missing for the sandbox; empty when bubblewrap starts."""
    search = environ.get("PATH", "")
    found = {
        name: find_executable(name, path_env=search, workspace=workspace)
        for name in NEEDED_PROGRAMS
    }
    missing = [NEEDED_PROGRAMS[name] for name, path in found.items() if path is None]
    if missing:
        return (
            f"the sandbox needs bubblewrap and socat; not found: {', '.join(missing)}",
            "on Ubuntu or Debian: sudo apt-get install bubblewrap socat",
        )
    bwrap = found["bwrap"]
    if bwrap is None or _starts(bwrap, environ):
        return ()
    if any(os.path.exists(mark) for mark in container_marks):
        return (
            "bubblewrap cannot start in this container; the container must allow it, see "
            '"In a container" in harness/REFERENCE.md',
        )
    if _switched_on(apparmor_switch):
        if bwrap != BWRAP_PATH:
            return (
                f"AppArmor stops bubblewrap, and it is not at {BWRAP_PATH}; install the package "
                "of the distribution, so that a profile can allow that one program",
            )
        return (
            "AppArmor stops bubblewrap, as Ubuntu 24.04 and newer do by default. Allow this one "
            "program, then run init again:",
            *APPARMOR_STEPS.splitlines(),
            "do not switch the restriction off for the whole machine",
        )
    return (f"bubblewrap cannot start; to see why: {' '.join([bwrap, *TRIAL_ARGS])}",)
