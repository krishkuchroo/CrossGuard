"""Thin dispatcher whose subcommands come from ``registry.SUBCOMMANDS``.

Each subcommand lives in its owner's package. ``review`` runs on the testkit fakes, with the
ledger sink when an audit store is configured.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from .registry import SUBCOMMANDS, Subcommand, load

Run = Callable[[argparse.Namespace], int]


def _not_available(name: str, missing: str) -> Run:
    def run(args: argparse.Namespace) -> int:
        print(
            f"crossguard {name}: not available: module {missing} is not installed", file=sys.stderr
        )
        return 2

    return run


def build_parser(subcommands: Sequence[Subcommand] = SUBCOMMANDS) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard",
        description="CrossGuard: security checks for coding agents. "
        "See `crossguard <command> --help`.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for subcommand in subcommands:
        sub_parser = commands.add_parser(subcommand.name, help=subcommand.help)
        loaded = load(subcommand)
        if isinstance(loaded, str):
            sub_parser.add_argument("rest", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
            sub_parser.set_defaults(crossguard_run=_not_available(subcommand.name, loaded))
        else:
            loaded.add_arguments(sub_parser)
            sub_parser.set_defaults(crossguard_run=loaded.run)
    return parser


def main(argv: list[str] | None = None, subcommands: Sequence[Subcommand] = SUBCOMMANDS) -> int:
    args = build_parser(subcommands).parse_args(argv)
    run: Run = args.crossguard_run
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
