"""``crossguard-eval``: fetch third-party suites at pinned commits and adapt them.

Only ``fetch``, ``pin`` and ``cve-select`` use the network. What they download stays in the cache
directory.

Exit codes: 0 done, 1 refused (one line on standard error says why), 2 usage error. ``fetch all``
goes on after a refusal, has one such line per refused suite, and then also ends with 1.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from .cache import CACHE_VARIABLE, CacheLayout, resolve_cache_root
from .cve.cases import adapt_cve
from .cve.fetching import SUITE as CVE_SUITE
from .cve.fetching import count_cve, fetch_cve
from .cve.lock import CveLock, load_lock, write_lock
from .cve.select import build_lock
from .errors import EvalError
from .fetching import EvalContext, adapt_suite, count_suite, fetch_suite, pin_suite
from .git import GitClient, exit_on_signals
from .pinfile import LicenceRef, SuitePin, default_pins_dir, flat_counts, load_pin
from .suites import SUITES
from .untrusted import shown

EXIT_OK: Final = 0
EXIT_REFUSED: Final = 1

# In the order of their rank: what matters most is fetched and listed first.
SUITE_ORDER: Final = ("owasp-benchmark-python", "cve", "redcode-exec", "baxbench", "agentdojo")
ALL: Final = "all"


def _suite_to_pin(name: str) -> str:
    if name == CVE_SUITE:
        raise argparse.ArgumentTypeError(
            "the CVE lock comes from a selection: use crossguard-eval cve-select"
        )
    return name


def _add_cache_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help=f"where downloads are kept (default: ${CACHE_VARIABLE}, else eval/.cache)",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard-eval",
        description="Fetch third-party evaluation suites at pinned commits and adapt them.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    choices: dict[str, Sequence[str]] = {
        "fetch": (*SUITE_ORDER, ALL),
        "count": SUITE_ORDER,
        "adapt": SUITE_ORDER,
        "pin": tuple(SUITES),
    }
    text = "list the suites with their pins, licences and recorded counts"
    commands.add_parser("suites", help=text, description=text)
    for name, text in (
        ("fetch", "download a suite at its pin, check it and count its cases again (network)"),
        ("count", "count the cases of a fetched suite again and compare them with the pin"),
        ("adapt", "write the golden cases of a fetched suite to the cache"),
        ("pin", "measure a commit of a suite and record it as the pin (network, maintainers)"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument(
            "suite",
            type=_suite_to_pin if name == "pin" else str,
            choices=choices[name],
            help=f"the suite, or {ALL}" if name == "fetch" else "the suite",
        )
        _add_cache_option(command)
        if name == "pin":
            command.add_argument("--commit", required=True, metavar="SHA", help="40 hex characters")
    text = "choose the CVE cases by rule and record them in the lock (network, maintainers)"
    command = commands.add_parser("cve-select", help=text, description=text)
    _add_cache_option(command)
    command.add_argument(
        "--advisory-db-commit",
        required=True,
        metavar="SHA",
        help="commit of github/advisory-database, 40 hex characters",
    )
    return parser


def _recorded_counts(pin: SuitePin) -> str:
    return "not measured" if pin.measured is None else pin.measured.counts.headline()


def _cve_line(lock: CveLock) -> str:
    licences = ", ".join(licence.spdx for licence in lock.licences)
    if lock.selection is None:
        counts = "not measured"
    else:
        counts = f"{lock.selection.counts.accepted} accepted advisories"
    return f"{lock.suite}  {lock.repo}@{lock.commit}  {licences}  {counts}"


def _suite_line(pin: SuitePin) -> str:
    licences = ", ".join(licence.spdx for licence in pin.licences)
    line = f"{pin.suite}  {pin.repo}@{pin.commit}  {licences}  {_recorded_counts(pin)}"
    return line if SUITES[pin.suite].gap is None else f"{line}  adapter: contract gap"


def _print_suites(pins_dir: Path) -> None:
    lines = [
        _cve_line(load_lock(pins_dir))
        if suite == CVE_SUITE
        else _suite_line(load_pin(suite, pins_dir))
        for suite in SUITE_ORDER
    ]
    print("\n".join(lines))


def _report_licences(
    licences: Sequence[LicenceRef], before: Mapping[str, str], after: Mapping[str, str]
) -> None:
    """Only the digest of a licence is measured. Its name in the pin is what a person wrote."""
    for licence in licences:
        if before.get(licence.path) != after.get(licence.path):
            print(f"{licence.path} has another text: check that it still is {licence.spdx}")


def _pin(ctx: EvalContext, suite: str, commit: str) -> None:
    old = load_pin(suite, ctx.pins_dir)
    new = pin_suite(ctx, suite, commit)
    if old.measured is not None:
        print(f"{suite} was: {old.commit}  {_recorded_counts(old)}")
    print(f"{suite} now: {new.commit}  {_recorded_counts(new)}")
    if old.measured is not None and new.measured is not None:
        before, after = old.measured.licence_sha256, new.measured.licence_sha256
        _report_licences(new.licences, before, after)


def _select_cves(ctx: EvalContext, commit: str) -> None:
    old = load_lock(ctx.pins_dir).selection
    lock = build_lock(ctx, commit)
    write_lock(lock, ctx.pins_dir)
    print(_cve_line(lock))
    if old is not None and lock.selection is not None:
        _report_licences(lock.licences, old.licence_sha256, lock.selection.licence_sha256)


def _fetch(ctx: EvalContext, suite: str) -> None:
    record = fetch_cve(ctx) if suite == CVE_SUITE else fetch_suite(ctx, suite)
    # At once, so that a long run shows where it is.
    print(f"{suite}  {record.commit}  {record.counts.headline()}", flush=True)


def _refused(message: str) -> int:
    # Escaped as a whole: one line, whatever a path or a message holds.
    print(f"crossguard-eval: {ascii(message)[1:-1]}", file=sys.stderr)
    return EXIT_REFUSED


def _fetch_all(ctx: EvalContext) -> int:
    status = EXIT_OK
    for suite in SUITE_ORDER:
        try:
            _fetch(ctx, suite)
        except (EvalError, OSError) as error:
            status = _refused(f"{suite}: {error}")
    return status


def _run(args: argparse.Namespace, git: GitClient | None, pins_dir: Path) -> int:
    if args.command == "suites":
        _print_suites(pins_dir)
        return EXIT_OK
    layout = CacheLayout(resolve_cache_root(args.cache_dir, os.environ))
    ctx = EvalContext(
        layout=layout,
        git=GitClient(layout.git_home) if git is None else git,
        pins_dir=pins_dir,
    )
    if args.command == "cve-select":
        _select_cves(ctx, args.advisory_db_commit)
        return EXIT_OK
    suite: str = args.suite
    if args.command == "fetch":
        if suite == ALL:
            return _fetch_all(ctx)
        _fetch(ctx, suite)
    elif args.command == "count":
        counts = count_cve(ctx) if suite == CVE_SUITE else count_suite(ctx, suite)
        for key, value in sorted(flat_counts(counts).items()):
            print(shown(f"{key}: {value}"))
    elif args.command == "pin":
        _pin(ctx, suite, args.commit)
    else:
        print(adapt_cve(ctx) if suite == CVE_SUITE else adapt_suite(ctx, suite))
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    git: GitClient | None = None,
    pins_dir: Path | None = None,
) -> int:
    """Run one command. ``git`` and ``pins_dir`` are for the tests; no option sets them."""
    args = _parser().parse_args(argv)
    try:
        with exit_on_signals():
            return _run(args, git, default_pins_dir() if pins_dir is None else pins_dir)
    except (EvalError, OSError) as error:
        # The cache can be unreadable, or the disk full, at almost any step.
        return _refused(str(error))
