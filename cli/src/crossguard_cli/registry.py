"""The subcommand registry: each subcommand lives in its owner's package; this file names them.

A subcommand module exposes ``add_arguments(parser)`` and ``run(args) -> int``. ``SUBCOMMANDS``
lists them; ``main.build_parser`` builds the command line from it. A module that is not
installed becomes a stub subcommand that names the missing module and exits 2, so a partial
install still works. Other lanes add their subcommands in the marked block below, one line
each.
"""

from __future__ import annotations

import argparse
import importlib
from dataclasses import dataclass
from typing import Protocol, cast


@dataclass(frozen=True)
class Subcommand:
    """One ``crossguard <name>`` subcommand and the dotted module path that implements it."""

    name: str
    help: str
    module: str


class SubcommandModule(Protocol):
    def add_arguments(self, parser: argparse.ArgumentParser) -> None: ...

    def run(self, args: argparse.Namespace) -> int: ...


SUBCOMMANDS: tuple[Subcommand, ...] = (
    Subcommand(
        "review",
        "run the verifier stages once for a recorded pull_request webhook (skeleton)",
        "crossguard_cli.review_cmd",
    ),
    Subcommand("audit", "verify, anchor or show the audit ledger", "crossguard_audit.cli"),
    Subcommand(
        "serve",
        "run the GitHub App webhook API and the in-process review driver",
        "crossguard_api.cli",
    ),
    # --- other lanes: add subcommands below, one line each (lane H: why, harness) ---
    Subcommand(
        "harness",
        "set up and launch a coding-agent session under the harness",
        "crossguard_harness.cli",
    ),
    Subcommand(
        "advisory",
        "run the deterministic stages for a pull_request event (GitHub Action)",
        "crossguard_action.cli",
    ),
    Subcommand(
        "sandbox-launcher",
        "run the sandbox launcher (holds the Docker socket)",
        "crossguard_sandbox.cli",
    ),
    Subcommand("worker", "run Temporal workers for the review workflow", "crossguard_worker.cli"),
    Subcommand(
        "why",
        "print a recorded decision from a harness session's audit chains",
        "crossguard_harness.why",
    ),
    Subcommand("doctor", "say what is missing here and how to fix it", "crossguard_cli.doctor"),
    Subcommand("loadtest", "load-test the service on a fake GitHub", "crossguard_loadtest.cli"),
    # --- end of other lanes' subcommands ---
)


def load(subcommand: Subcommand) -> SubcommandModule | str:
    """The subcommand's module, or the name of the module that is not installed.

    Only ``ModuleNotFoundError`` is treated as a missing install. A module without the two
    entry points is a programming error and raises ``TypeError``; any other import error
    propagates.
    """
    try:
        module = importlib.import_module(subcommand.module)
    except ModuleNotFoundError as exc:
        return exc.name or subcommand.module
    if not callable(getattr(module, "add_arguments", None)) or not callable(
        getattr(module, "run", None)
    ):
        raise TypeError(f"{subcommand.module} must define add_arguments(parser) and run(args)")
    # A module cannot be typed as a protocol; the two entry points were checked above.
    return cast("SubcommandModule", module)
