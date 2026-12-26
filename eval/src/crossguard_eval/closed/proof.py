"""Whether this process is inside a closed container, read from what the kernel says about it.

Nothing here can be turned off, and no option or variable is asked. A machine that is no such
container fails several of the checks at once: it has another file system at its root, and its
processes may gain rights.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Final

from ..errors import EvalError
from ..untrusted import shown

# File systems that live in memory or belong to the kernel. Nothing of the host is behind them.
_NOT_OF_THE_HOST: Final = frozenset(
    {"proc", "tmpfs", "devpts", "sysfs", "cgroup", "cgroup2", "mqueue", "devtmpfs"}
)
# Docker makes the first three itself, from the options of the container. The last is its own small
# program that starts the others. Where /sbin is a link, the kernel lists it under /usr/sbin.
_OF_DOCKER: Final = frozenset(
    {
        *("/etc/resolv.conf", "/etc/hostname", "/etc/hosts"),
        *("/sbin/docker-init", "/usr/sbin/docker-init"),
    }
)
_SOCKETS: Final = ("var/run/docker.sock", "run/docker.sock", "run/containerd/containerd.sock")
_LOOPBACK: Final = "lo"


class NotClosed(EvalError):
    """This process is not in a closed container, so nothing is started."""


def _mounts(root: Path) -> list[tuple[str, str]]:
    """Place and type of each mount."""
    found: list[tuple[str, str]] = []
    for line in (root / "proc/self/mountinfo").read_text("utf-8").splitlines():
        before, _, after = line.partition(" - ")
        found.append((before.split(" ")[4], after.split(" ")[0]))
    return found


def _status(root: Path) -> dict[str, str]:
    lines = (root / "proc/self/status").read_text("utf-8").splitlines()
    return {name: value.strip() for name, _, value in (line.partition(":") for line in lines)}


def _limited(path: Path) -> bool:
    return path.is_file() and path.read_text("ascii").strip().isdecimal()


def _ways_out(root: Path) -> bool:
    """Whether there is a route to a network that is not directly attached."""
    lines = (root / "proc/net/route").read_text("ascii").splitlines()[1:]
    routes = [line.split() for line in lines]
    if any(route[1] == "00000000" or route[2] != "00000000" for route in routes):
        return True
    ipv6 = root / "proc/net/ipv6_route"
    text = ipv6.read_text("ascii") if ipv6.is_file() else ""
    entries = [line.split() for line in text.splitlines()]
    # The kernel lists a route to nowhere on the loopback interface.
    return any(entry[-1] != _LOOPBACK and int(entry[4], 16) != 0 for entry in entries)


def problems(root: Path, uid: int, *, relay: bool) -> list[str]:
    """What is missing for a closed container. ``relay`` allows one network without a route."""
    found: list[str] = []
    if not (root / ".dockerenv").exists():
        found.append("this is no container")
    mounts = _mounts(root)
    if [kind for place, kind in mounts if place == "/"] != ["overlay"]:
        found.append("the root is not that of a container")
    of_the_host = [
        place
        for place, kind in mounts
        if place != "/" and kind not in _NOT_OF_THE_HOST and place not in _OF_DOCKER
    ]
    if of_the_host:
        found.append(f"something of the host is mounted at {shown(of_the_host[0])}")
    if any((root / path).exists() for path in _SOCKETS):
        found.append("the socket of Docker is there")
    status = _status(root)
    if uid == 0:
        found.append("the user is root")
    if any(int(status.get(name, "1"), 16) for name in ("CapEff", "CapPrm", "CapBnd")):
        found.append("there are capabilities")
    if status.get("NoNewPrivs") != "1":
        found.append("a program may gain rights")
    limits = root / "sys/fs/cgroup"
    if not _limited(limits / "memory.max") or not _limited(limits / "pids.max"):
        found.append("memory or processes have no limit")
    interfaces = {path.name for path in (root / "sys/class/net").iterdir()}
    if (not relay and interfaces != {_LOOPBACK}) or _ways_out(root):
        found.append("there is a way to a network")
    return found


def prove_closed(*, relay: bool) -> None:
    """Refuse unless this process is in a closed container."""
    if sys.platform != "linux":
        raise NotClosed("not in a closed container: this is no Linux")
    try:
        found = problems(Path("/"), os.getuid(), relay=relay)
    except (OSError, ValueError, IndexError):
        found = ["what the kernel says cannot be read"]
    if found:
        raise NotClosed(f"not in a closed container: {', '.join(found)}")
