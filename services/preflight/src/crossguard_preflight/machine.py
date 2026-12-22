"""Free disk and memory: the limits, and how the numbers are read.

GB is 10**9 bytes and GiB is 2**30. The limits are chosen from the sizes named beside them, not
measured. Reading ``/proc/meminfo`` and cgroup v2 was tested with recorded text only, never in a
container; the older cgroup v1 is not read.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

from .core import Check, Finding, fail, ok, warn
from .probes import SYSTEM, CommandResult, Probes, run_command

GB: Final = 10**9
GIB: Final = 2**30

HOST_DISK_FAIL: Final = 10 * GB
"""The images, their build cache and the volumes do not fit in less."""
HOST_DISK_WARN: Final = 20 * GB
"""Room for one rebuild of the images next to the old ones."""
HOST_MEMORY_FAIL: Final = 2 * GB
"""One scan alone can use this much."""
HOST_MEMORY_WARN: Final = 6 * GB
"""The memory limits of all containers with one scan worker add up to at most this."""
CHECKOUTS_FAIL: Final = 2 * GB
"""One try keeps three trees of up to 500 MB each."""
CHECKOUTS_WARN: Final = 6 * GB
"""Trees are kept for up to an hour, so several tries lie side by side."""
DOCKER_MEMORY_FAIL: Final = int(5.5 * GIB)
"""6 GB are needed, and a limit set to 6 GB reports a little less."""

DISK_FIX: Final = (
    "look first with `docker system df`; then `docker builder prune` removes the build cache, "
    "and `docker image prune` removes images without a name"
)
MEMORY_FIX: Final = (
    "close programs that are not needed, or raise the limit in Docker Desktop: Settings, "
    "Resources, Memory; fewer scan workers need less"
)


def gigabytes(size: int) -> str:
    return f"{size / GB:.1f} GB"


def disk_check(
    name: str, path: Path, *, fail_below: int, warn_below: int, probes: Probes = SYSTEM
) -> Check:
    def run() -> Finding:
        try:
            # a directory that is made later lies on the disk of its nearest parent
            existing = next((p for p in (path, *path.parents) if p.exists()), path)
            free = probes.disk_free(existing)
        except OSError as exc:
            return warn(
                f"the free space at {path} cannot be read ({type(exc).__name__})",
                f"look with `df -h`; {gigabytes(warn_below)} should be free",
            )
        what = f"{gigabytes(free)} free at {path}"
        if free < fail_below:
            return fail(f"{what}, at least {gigabytes(fail_below)} are needed", DISK_FIX)
        if free < warn_below:
            return warn(f"{what}, {gigabytes(warn_below)} are better", DISK_FIX)
        return ok(what)

    return Check(name, run)


def memory_check(name: str, *, probes: Probes = SYSTEM) -> Check:
    def run() -> Finding:
        free = probes.available_memory()
        if free is None:
            return warn(
                "the available memory cannot be read",
                f"look at it by hand; {gigabytes(HOST_MEMORY_WARN)} should be available",
            )
        what = f"{gigabytes(free)} available"
        if free < HOST_MEMORY_FAIL:
            return fail(f"{what}, at least {gigabytes(HOST_MEMORY_FAIL)} are needed", MEMORY_FIX)
        if free < HOST_MEMORY_WARN:
            return warn(f"{what}, {gigabytes(HOST_MEMORY_WARN)} are better", MEMORY_FIX)
        return ok(what)

    return Check(name, run)


def _read(path: str) -> str | None:
    """The file's text, or None when there is no such file."""
    try:
        return Path(path).read_text(encoding="ascii")
    except FileNotFoundError:
        return None


def _linux(read: Callable[[str], str | None]) -> int | None:
    found = re.search(r"^MemAvailable:\s+(\d+) kB$", read("/proc/meminfo") or "", re.MULTILINE)
    if found is None:
        return None
    available = int(found[1]) * 1024
    limit = read("/sys/fs/cgroup/memory.max")
    if limit is None or limit.strip() == "max":
        return available
    used = read("/sys/fs/cgroup/memory.current")
    if used is None:
        return None
    return min(available, max(0, int(limit) - int(used)))


def _macos(run: Callable[[Sequence[str], float], CommandResult]) -> int | None:
    answer = run(("vm_stat",), 5.0)
    if answer.code != 0:
        return None
    first, _, rest = answer.stdout.partition("\n")
    size = re.search(r"page size of (\d+) bytes", first)
    pages = [
        re.search(rf"^Pages {kind}:\s+(\d+)\.$", rest, re.MULTILINE)
        for kind in ("free", "inactive", "speculative")
    ]
    if size is None:
        return None
    total = 0
    for page in pages:
        if page is None:
            return None
        total += int(page[1])
    return total * int(size[1])


def available_memory(
    *,
    platform: str = sys.platform,
    read: Callable[[str], str | None] = _read,
    run: Callable[[Sequence[str], float], CommandResult] = run_command,
) -> int | None:
    """Bytes a new process could use, or None when that cannot be read."""
    try:
        if platform == "linux":
            return _linux(read)
        if platform == "darwin":
            return _macos(run)
    except (OSError, ValueError):
        return None
    return None
