"""``crossguard review``: the one-shot driver as a subcommand.

The dispatcher in ``cli/`` owns the process; this module owns the subcommand.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections.abc import Callable
from pathlib import Path

from crossguard_contracts import Conclusion, Manifest

from .local_clone import CloneError, local_clone
from .oneshot import run_review
from .ports import EligibilityFacts, GitHubPort, Ports
from .scanning.model import ScanConfig
from .stages import REAL_STAGES, STUB_STAGES
from .types import PullRequestLocator, PullRequestRef, ReviewContext, WebhookError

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
        help="the default branch's security-arch.yaml, for a run without --repo-dir",
    )
    parser.add_argument(
        "--repo-dir",
        type=Path,
        metavar="CLONE",
        help="a local git clone that holds the pull request's commits; the stages "
        "then run on those commits and the manifest is the default branch's",
    )
    parser.add_argument(
        "--default-branch",
        metavar="BRANCH",
        help="the clone's default branch, as a branch name or a full ref name "
        "(default: what refs/remotes/origin/HEAD points to)",
    )


class _KeepsSummary:
    """A GitHub port that forwards every call and keeps the summary it published."""

    def __init__(self, inner: GitHubPort) -> None:
        self._inner = inner
        self.summary: str | None = None

    def create_check_run(self, pr: PullRequestRef, name: str) -> int:
        return self._inner.create_check_run(pr, name)

    def conclude_check_run(self, check_run_id: int, conclusion: Conclusion, summary: str) -> None:
        self._inner.conclude_check_run(check_run_id, conclusion, summary)
        self.summary = summary

    def eligibility_facts(self, pr: PullRequestRef) -> EligibilityFacts:
        return self._inner.eligibility_facts(pr)

    def pull_request(self, locator: PullRequestLocator, *, attempt: int = 1) -> PullRequestRef:
        return self._inner.pull_request(locator, attempt=attempt)


def _usage(message: str) -> int:
    print(f"crossguard review: {message}", file=sys.stderr)
    return EXIT_USAGE


def run(
    args: argparse.Namespace,
    make_ports: Callable[[], Ports],
    *,
    scan_config: ScanConfig | None = None,
) -> int:
    """Run one review and print its result; 0 for a completed run, 2 for a usage error.

    With ``--repo-dir`` the context comes from ``local_clone`` and the run
    happens while its trees exist. The manifest is then the default branch's,
    so ``--manifest`` is refused there. ``scan_config`` goes to the scan stage.
    """
    event_path: Path = args.event
    manifest_path: Path | None = args.manifest
    repo_dir: Path | None = args.repo_dir
    default_branch: str | None = args.default_branch
    if repo_dir is not None and manifest_path is not None:
        return _usage("--manifest cannot be used with --repo-dir: the default branch's is read")
    if repo_dir is None and default_branch is not None:
        return _usage("--default-branch needs --repo-dir")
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

    ports = make_ports()
    summary: str | None = None
    if repo_dir is None:
        ctx = ReviewContext(pr=pr, manifest=manifest)
        outcome = run_review(ctx, ports, scan_config=scan_config)
    else:
        github = _KeepsSummary(ports.github)
        ports = dataclasses.replace(ports, github=github)
        try:
            with local_clone(repo_dir, pr, default_branch=default_branch) as ctx:
                outcome = run_review(ctx, ports, scan_config=scan_config)
        except CloneError as exc:
            return _usage(str(exc))
        summary = github.summary
    record = outcome.record
    print(
        "CrossGuard review — skeleton run: "
        f"real stages: {', '.join(REAL_STAGES)}; "
        f"stub stages: {', '.join(STUB_STAGES)}; "
        "GitHub and the model are fakes"
    )
    if summary is not None:
        print(summary)
    print(f"run:        {record.run_id}")
    print(f"stages:     {len(outcome.stages_run)} run ({', '.join(outcome.stages_run)})")
    print(f"findings:   {len(record.findings)}")
    print(f"gate mode:  {record.gate_mode.value}")
    print(f"would conclude: {record.would_conclude.value}")
    print(f"conclusion: {record.published_conclusion.value}")
    return EXIT_OK
