"""Thin dispatcher. Each subcommand lives in its owner's package.

``review`` currently runs on the testkit fakes: there is no real GitHub client,
model provider, patch sandbox or audit sink yet. The dependency on the testkit
goes away as those are built.
"""

from __future__ import annotations

import argparse
import sys

from crossguard_pipeline import review
from crossguard_testkit import skeleton_ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crossguard",
        description="CrossGuard. Early development: every pipeline stage is a stub.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    review_parser = subcommands.add_parser(
        "review",
        help="run the verifier stages once for a recorded pull_request webhook (skeleton)",
    )
    review.add_arguments(review_parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "review":
        return review.run(args, skeleton_ports)
    return 2


if __name__ == "__main__":
    sys.exit(main())
