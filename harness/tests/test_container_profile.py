"""The seccomp profile for a container is Docker's default plus the two rules we state."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

PROFILE = Path(__file__).parents[1] / "container" / "seccomp.json"
# moby/profiles, seccomp/default.json at 9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae, as sorted JSON.
DOCKER_DEFAULT = "c1bd9400804f56f2b1f5dabbc34a1c8cfec2c6ebb91f02f38ba3f26af39d9011"
NEW_CGROUP, NEW_UTS, NEW_IPC = 0x02000000, 0x04000000, 0x08000000


def test_the_profile_adds_exactly_two_rules_to_the_default_of_docker() -> None:
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))
    namespaces, view = profile["syscalls"][-2:]
    profile["syscalls"] = profile["syscalls"][:-2]
    text = json.dumps(profile, sort_keys=True)
    assert hashlib.sha256(text.encode()).hexdigest() == DOCKER_DEFAULT
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert namespaces["names"] == ["clone", "unshare"]
    assert namespaces["args"] == [
        {"index": 0, "value": NEW_CGROUP | NEW_UTS | NEW_IPC, "op": "SCMP_CMP_MASKED_EQ"}
    ]
    assert view["names"] == ["mount", "pivot_root", "umount2"]
