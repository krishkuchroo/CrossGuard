"""``crossguard review``: the one-shot driver as a subcommand.

The dispatcher in ``cli/`` owns the process; this module owns the subcommand.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path

from crossguard_contracts import Manifest

from .oneshot import run_review
from .ports import Ports
from .stages import REAL_STAGES, STUB_STAGES
from .types import PullRequestRef, ReviewContext, WebhookError

EXIT_OK = 0
EXIT_USAGE = 2


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--event",
        type=Path,
        required=True,
        metavar="WEBHOOK_JSON",
        help="a recorded pull_request webhook payload",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        metavar="SECURITY_ARCH_YAML",
        help="the default branch's security-arch.yaml (optional in the skeleton)",
    )


def run(args: argparse.Namespace, make_ports: Callable[[], Ports]) -> int:
    event_path: Path = args.event
    manifest_path: Path | None = args.manifest
    try:
        payload: object = json.loads(event_path.read_text(encoding="utf-8"))
        pr = PullRequestRef.from_pull_request_event(payload)
    except (OSError, json.JSONDecodeError, WebhookError) as exc:
        print(f"crossguard review: cannot read event: {exc}", file=sys.stderr)
        return EXIT_USAGE
    manifest: Manifest | None = None
    if manifest_path is not None:
        try:
            manifest = Manifest.from_yaml(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"crossguard review: cannot read manifest: {exc}", file=sys.stderr)
            return EXIT_USAGE

    outcome = run_review(ReviewContext(pr=pr, manifest=manifest), make_ports())
    record = outcome.record
    print(
        "CrossGuard review — skeleton run: "
        f"real stages: {', '.join(REAL_STAGES)}; "
        f"stub stages: {', '.join(STUB_STAGES)}; "
        "GitHub and the model are fakes"
    )
    print(f"run:        {record.run_id}")
    print(f"stages:     {len(outcome.stages_run)} run ({', '.join(outcome.stages_run)})")
    print(f"findings:   {len(record.findings)}")
    print(f"gate mode:  {record.gate_mode.value}")
    print(f"would conclude: {record.would_conclude.value}")
    print(f"conclusion: {record.published_conclusion.value}")
    return EXIT_OK
