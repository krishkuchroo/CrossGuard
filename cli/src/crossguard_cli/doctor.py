"""``crossguard doctor``: say what is missing here and what to type to fix it.

It only looks: it deletes nothing, starts nothing and installs nothing, and it never prints the
content of a file. The one thing it writes is a small file of its own in a checkouts directory,
to see that the directory can be written to; it removes that file again.

Exit codes: 0 nothing failed (there may be warnings), 1 a check failed, 2 usage or configuration
error.

The checks themselves live with what they check; heavy imports happen inside ``run``.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence

    from crossguard_preflight.core import Check
    from crossguard_preflight.probes import Probes

ROLES: Final = ("host",)
OLLAMA_URL_ENV: Final = "CROSSGUARD_OLLAMA_URL"
OLLAMA_MODEL_ENV: Final = "CROSSGUARD_OLLAMA_MODEL"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--role",
        choices=ROLES,
        default="host",
        help="what to check (default: host, this machine)",
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="print JSON")
    parser.add_argument(
        "--ollama-url",
        default=None,
        help=f"address of a local Ollama (default: ${OLLAMA_URL_ENV}; without one it is not asked)",
    )
    parser.add_argument(
        "--ollama-model",
        default=None,
        help=f"the local model to look for (default: ${OLLAMA_MODEL_ENV})",
    )


def _host(args: argparse.Namespace, probes: Probes) -> Sequence[Check]:
    from crossguard_preflight.host import host_checks, secrets_dir

    return host_checks(
        secrets_dir(os.environ, Path.home()),
        ollama_url=args.ollama_url or os.environ.get(OLLAMA_URL_ENV),
        ollama_model=args.ollama_model or os.environ.get(OLLAMA_MODEL_ENV),
        probes=probes,
    )


def _checks(role: str, args: argparse.Namespace, probes: Probes) -> Sequence[Check]:
    match role:
        case "host":
            return _host(args, probes)
        case _:
            raise ValueError("unknown role")


def run(args: argparse.Namespace) -> int:
    from crossguard_preflight import probes as system
    from crossguard_preflight.core import as_json, failed, render, run_checks

    results = run_checks(_checks(args.role, args, system.SYSTEM))
    print(as_json(results) if args.as_json else render(results), file=sys.stdout)
    return 1 if failed(results) else 0
