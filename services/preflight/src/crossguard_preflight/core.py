"""What a check answers, and how checks are run and shown.

A finding names paths, versions, sizes and hosts. It never holds the content of a file or the raw
output of a tool. A warning or a failure cannot be made without a fix.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final, Literal, TextIO

Status = Literal["ok", "warn", "fail", "skipped"]

DEFAULT_SECONDS: Final = 75.0
"""How long one check may take before it counts as failed. More than any program it starts gets."""

_LABELS: Final[dict[Status, str]] = {
    "ok": "[ok]",
    "warn": "[warn]",
    "fail": "[FAIL]",
    "skipped": "[skipped]",
}


@dataclass(frozen=True)
class Finding:
    status: Status
    what: str
    fix: str = ""

    def __post_init__(self) -> None:
        if self.status in ("warn", "fail") and not self.fix.strip():
            raise ValueError(f"a {self.status} finding needs a fix")


def ok(what: str) -> Finding:
    return Finding("ok", what)


def warn(what: str, fix: str) -> Finding:
    return Finding("warn", what, fix)


def fail(what: str, fix: str) -> Finding:
    return Finding("fail", what, fix)


def skipped(what: str) -> Finding:
    return Finding("skipped", what)


@dataclass(frozen=True)
class Check:
    name: str
    run: Callable[[], Finding]


@dataclass(frozen=True)
class Result:
    name: str
    finding: Finding


def as_warning(check: Check) -> Check:
    """``check`` with a failure turned into a warning."""

    def run() -> Finding:
        found = check.run()
        return warn(found.what, found.fix) if found.status == "fail" else found

    return Check(check.name, run)


def run_checks(checks: Sequence[Check], *, seconds: float = DEFAULT_SECONDS) -> tuple[Result, ...]:
    """Run every check, all at once, each in a daemon thread; results in the order given.

    Never raises. A check that raises is a failure that names the exception's class only. One
    that has not answered in time is a failure too; its thread is left behind and ends with the
    process.
    """
    answers: dict[int, Finding] = {}

    def work(index: int, check: Check) -> None:
        try:
            answers[index] = check.run()
        except BaseException as exc:
            answers[index] = fail(
                f"the check itself failed ({type(exc).__name__})",
                "run `crossguard doctor` again; if it stays, look at what this check asks for "
                "by hand",
            )

    threads: list[threading.Thread | None] = []
    deadline = time.monotonic() + seconds
    for index, check in enumerate(checks):
        thread = threading.Thread(target=work, args=(index, check), daemon=True)
        try:
            thread.start()
        except RuntimeError:
            threads.append(None)
        else:
            threads.append(thread)
    results: list[Result] = []
    for index, (check, thread) in enumerate(zip(checks, threads, strict=True)):
        if thread is None:
            finding = fail(
                "the check could not be started: no more threads",
                "raise the limit on processes, or end programs that are not needed",
            )
        else:
            thread.join(max(0.0, deadline - time.monotonic()))
            finding = answers.get(index) or fail(
                f"no answer within {seconds:g} s",
                "what this check asks hangs: restart it, then run `crossguard doctor` again",
            )
        results.append(Result(check.name, finding))
    return tuple(results)


def _plain(text: str) -> str:
    """``text`` with every character that is not printable shown as an escape."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text
    )


def render(results: Sequence[Result]) -> str:
    lines: list[str] = []
    for result in results:
        found = result.finding
        lines.append(f"{_LABELS[found.status]} {_plain(result.name)}: {_plain(found.what)}")
        if found.fix:
            lines.append(f"    fix: {_plain(found.fix)}")
    return "\n".join(lines)


def as_json(results: Sequence[Result]) -> str:
    return json.dumps(
        [
            {
                "name": result.name,
                "status": result.finding.status,
                "what": result.finding.what,
                "fix": result.finding.fix,
            }
            for result in results
        ],
        indent=2,
    )


def failed(results: Sequence[Result]) -> bool:
    return any(result.finding.status == "fail" for result in results)


def at_start(command: str, checks: Sequence[Check], *, stderr: TextIO | None = None) -> bool:
    """Run a service's checks before it does anything; may the process go on?

    Prints warnings and failures, with their fixes, to stderr. There is no switch to skip this.
    """
    out = sys.stderr if stderr is None else stderr
    results = run_checks(checks)
    shown = [r for r in results if r.finding.status in ("warn", "fail")]
    if shown:
        print(render(shown), file=out)
    if failed(results):
        print(f"{command}: not started: a check failed (see above)", file=out)
        return False
    return True
