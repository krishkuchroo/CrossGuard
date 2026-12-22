"""Probes for tests: a machine on which everything is fine, and single answers replaced."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from .machine import GB, GIB
from .probes import CommandResult, Probes


def fake_probes(
    *,
    run: Callable[[Sequence[str], float], CommandResult] | None = None,
    versions: Mapping[str, str] | None = None,
    docker_memory: int = 8 * GIB,
    connect: Callable[[str, int, float], bool] | None = None,
    get_json: Callable[[str, float], object] | None = None,
    disk_free: Callable[[Path], int] | None = None,
    available_memory: Callable[[], int | None] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Probes:
    """``versions`` maps a command to the version it answers; every other one answers 99.0.0."""

    def answer(argv: Sequence[str], seconds: float) -> CommandResult:
        if argv[1:2] == ("info",):
            return CommandResult(0, f"{docker_memory}\n")
        if argv[1:3] == ("image", "inspect"):
            return CommandResult(0, "sha256:" + "ab" * 32 + "\n")
        return CommandResult(0, f"{argv[0]} version {(versions or {}).get(argv[0], '99.0.0')}\n")

    def listens(host: str, port: int, seconds: float) -> bool:
        return True

    def no_models(url: str, seconds: float) -> object:
        return {"models": []}

    return Probes(
        run=run or answer,
        connect=connect or listens,
        get_json=get_json or no_models,
        disk_free=disk_free or (lambda path: 100 * GB),
        available_memory=available_memory or (lambda: 16 * GB),
        environ={} if environ is None else environ,
    )
