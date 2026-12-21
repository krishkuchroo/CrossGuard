"""``crossguard-eval``: fetch third-party suites at pinned commits and adapt them.

Only ``fetch`` uses the network. Everything it downloads stays in the cache directory.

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
from .fetching import EvalContext, adapt_suite, fetch_suite
from .git import GitClient
from .pinfile import default_pins_dir
from .suites import SUITES

EXIT_OK: Final = 0
EXIT_REFUSED: Final = 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard-eval",
        description="Fetch third-party evaluation suites at pinned commits and adapt them.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name, text in (
        ("fetch", "download a suite at its pin, check it and count its cases again (network)"),
        ("adapt", "write the golden cases of a fetched suite to the cache"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument("suite", choices=sorted(SUITES), help="the suite")
        command.add_argument(
            "--cache-dir",
            type=Path,
            metavar="DIR",
            help=f"where downloads are kept (default: ${CACHE_VARIABLE}, else eval/.cache)",
        )
    return parser


def _run(args: argparse.Namespace, git: GitClient | None, pins_dir: Path | None) -> None:
    layout = CacheLayout(resolve_cache_root(args.cache_dir, os.environ))
    ctx = EvalContext(
        layout=layout,
        git=GitClient(layout.git_home) if git is None else git,
        pins_dir=default_pins_dir() if pins_dir is None else pins_dir,
    )
    suite: str = args.suite
    if args.command == "fetch":
        print(f"{suite}: {fetch_suite(ctx, suite).counts.headline()}")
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
        _run(args, git, pins_dir)
    except EvalError as error:
        # Escaped as a whole: one line, whatever a path or a message holds.
        print(f"crossguard-eval: {ascii(str(error))[1:-1]}", file=sys.stderr)
        return EXIT_REFUSED
    return EXIT_OK
