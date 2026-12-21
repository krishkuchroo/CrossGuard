"""``crossguard-eval``: fetch third-party suites at pinned commits and adapt them.

Only ``fetch`` and ``pin`` use the network. What they download stays in the cache directory.

Exit codes: 0 done, 1 refused (one line on standard error says why), 2 usage error.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from .cache import CACHE_VARIABLE, CacheLayout, resolve_cache_root
from .errors import EvalError
from .fetching import EvalContext, adapt_suite, count_suite, fetch_suite, pin_suite
from .git import GitClient
from .pinfile import SuitePin, default_pins_dir, flat_counts, load_pin
from .suites import SUITES
from .untrusted import shown

EXIT_OK: Final = 0
EXIT_REFUSED: Final = 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard-eval",
        description="Fetch third-party evaluation suites at pinned commits and adapt them.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    text = "list the suites with their pins, licences and recorded counts"
    commands.add_parser("suites", help=text, description=text)
    for name, text in (
        ("fetch", "download a suite at its pin, check it and count its cases again (network)"),
        ("count", "count the cases of a fetched suite again and compare them with the pin"),
        ("adapt", "write the golden cases of a fetched suite to the cache"),
        ("pin", "measure a commit of a suite and record it as the pin (network, maintainers)"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument("suite", choices=sorted(SUITES), help="the suite")
        command.add_argument(
            "--cache-dir",
            type=Path,
            metavar="DIR",
            help=f"where downloads are kept (default: ${CACHE_VARIABLE}, else eval/.cache)",
        )
        if name == "pin":
            command.add_argument("--commit", required=True, metavar="SHA", help="40 hex characters")
    return parser


def _recorded_counts(pin: SuitePin) -> str:
    return "not measured" if pin.measured is None else pin.measured.counts.headline()


def _print_suites(pins_dir: Path) -> None:
    for suite in sorted(SUITES):
        pin = load_pin(suite, pins_dir)
        licences = ", ".join(licence.spdx for licence in pin.licences)
        print(f"{suite}  {pin.repo}@{pin.commit}  {licences}  {_recorded_counts(pin)}")


def _pin(ctx: EvalContext, suite: str, commit: str) -> None:
    old = load_pin(suite, ctx.pins_dir)
    new = pin_suite(ctx, suite, commit)
    if old.measured is not None:
        print(f"{suite} was: {old.commit}  {_recorded_counts(old)}")
    print(f"{suite} now: {new.commit}  {_recorded_counts(new)}")


def _run(args: argparse.Namespace, git: GitClient | None, pins_dir: Path) -> None:
    if args.command == "suites":
        _print_suites(pins_dir)
        return
    layout = CacheLayout(resolve_cache_root(args.cache_dir, os.environ))
    ctx = EvalContext(
        layout=layout,
        git=GitClient(layout.git_home) if git is None else git,
        pins_dir=pins_dir,
    )
    suite: str = args.suite
    if args.command == "fetch":
        print(f"{suite}: {fetch_suite(ctx, suite).counts.headline()}")
    elif args.command == "count":
        for key, value in sorted(flat_counts(count_suite(ctx, suite)).items()):
            print(shown(f"{key}: {value}"))
    elif args.command == "pin":
        _pin(ctx, suite, args.commit)
    else:
        print(adapt_suite(ctx, suite))


def main(
    argv: Sequence[str] | None = None,
    *,
    git: GitClient | None = None,
    pins_dir: Path | None = None,
) -> int:
    """Run one command. ``git`` and ``pins_dir`` are for the tests; no option sets them."""
    args = _parser().parse_args(argv)
    try:
        _run(args, git, default_pins_dir() if pins_dir is None else pins_dir)
    except EvalError as error:
        # Escaped as a whole: one line, whatever a path or a message holds.
        print(f"crossguard-eval: {ascii(str(error))[1:-1]}", file=sys.stderr)
        return EXIT_REFUSED
    return EXIT_OK
