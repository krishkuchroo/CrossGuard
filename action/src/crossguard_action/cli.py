"""``crossguard advisory``: the deterministic stages for a pull_request event, advisory only.

Meant to run inside a GitHub Action on the ``pull_request`` trigger. It makes no model call,
runs no patch sandbox and reads no configured secret. The result is labelled advisory and goes
to a Check Run named ``CrossGuard (advisory)`` when the pull request is from the same
repository and the workflow's automatic token allows it, otherwise to the step summary only.

Exit codes: 0 done (or ``--fail-on never``), 1 the conclusion is ``failure`` or
``action_required`` (or a model or sandbox call was attempted), 2 usage error or a refused
event.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from uuid import uuid4

import httpx

from crossguard_audit import AuditError, LedgerAuditSink, SqliteChainStore, verify_store
from crossguard_contracts import Conclusion, Manifest
from crossguard_pipeline import (
    Ports,
    PullRequestRef,
    ReviewContext,
    ServiceAllowlist,
    WebhookError,
    run_review,
)

from .ports import AdvisoryGitHub, CheckRunReporter, NeverCalledLLM, NeverCalledSandbox
from .report import CheckRunClient, render_summary, untrusted, write_step_summary

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_USAGE: Final = 2

FAIL_ON_CHOICES: Final = ("failure", "never")
PULL_REQUEST: Final = "pull_request"
BASE_TRIGGER: Final = "pull_request_target"
DEFAULT_API_URL: Final = "https://api.github.com"
_BLOCKING: Final = frozenset({Conclusion.FAILURE, Conclusion.ACTION_REQUIRED})


@dataclass(frozen=True)
class AdvisoryResult:
    conclusion: Conclusion
    llm_calls: int
    sandbox_calls: int
    summary: str
    reporting: str
    audit_ok: bool


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--event",
        type=Path,
        metavar="EVENT_JSON",
        help="the pull_request event payload (default: $GITHUB_EVENT_PATH)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        metavar="SECURITY_ARCH_YAML",
        help="a security-arch.yaml to check against (optional)",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="failure",
        help="exit 1 when the conclusion is failure or action_required (default), or never",
    )


def exit_code(conclusion: Conclusion, fail_on: str, *, unexpected_calls: int) -> int:
    """1 when a model or sandbox call happened, or ``fail_on`` is ``failure`` and it blocks."""
    if unexpected_calls > 0:
        return EXIT_FAILED
    if fail_on == "failure" and conclusion in _BLOCKING:
        return EXIT_FAILED
    return EXIT_OK


def choose_reporting(
    pr: PullRequestRef, environ: Mapping[str, str], transport: httpx.BaseTransport | None
) -> tuple[CheckRunReporter | None, str]:
    """The Check Run client when one may be used, and the reason when none is."""
    if pr.head_repo_id != pr.repo_id:
        return None, "fork pull request: the workflow's token cannot write checks"
    token = environ.get("GITHUB_TOKEN", "")
    if not token:
        return None, "no GITHUB_TOKEN"
    api_url = environ.get("GITHUB_API_URL") or DEFAULT_API_URL
    if not api_url.startswith("https://"):
        return None, "GITHUB_API_URL is not an https URL"
    return CheckRunClient(api_url.rstrip("/"), token, transport), ""


def _audit_path(environ: Mapping[str, str]) -> Path:
    runner_temp = environ.get("RUNNER_TEMP")
    directory = Path(runner_temp) if runner_temp else Path(tempfile.mkdtemp(prefix="crossguard-"))
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"crossguard-advisory-{uuid4().hex}.db"


def advise(
    pr: PullRequestRef,
    manifest: Manifest | None,
    environ: Mapping[str, str],
    transport: httpx.BaseTransport | None = None,
) -> AdvisoryResult:
    """Run the pipeline once with the advisory ports and check the audit chain afterwards."""
    workspace = environ.get("GITHUB_WORKSPACE")
    head_dir = Path(workspace) if workspace and Path(workspace).is_dir() else None
    ctx = ReviewContext(pr=pr, manifest=manifest, head_dir=head_dir, allowlist=ServiceAllowlist())

    client, reason = choose_reporting(pr, environ, transport)
    llm = NeverCalledLLM()
    sandbox = NeverCalledSandbox()
    github = AdvisoryGitHub(client, reason)
    store = SqliteChainStore(_audit_path(environ))
    sink = LedgerAuditSink(store)

    try:
        outcome = run_review(ctx, Ports(llm=llm, github=github, sandbox=sandbox, audit=sink))
    except Exception:
        # never leave the advisory Check Run in progress
        github.fail_open_check()
        raise
    finally:
        github.close()
    sink.finish_open_chains()
    report = verify_store(store)

    extra = [
        "",
        f"Repository: {untrusted(pr.repo)}, pull request {pr.pr_number}, "
        f"head `{untrusted(pr.head_sha)}`",
        f"Reporting: {github.reporting}",
    ]
    audit_ok = report.ok and not report.unfinished_chains
    if not report.ok:
        kinds = ", ".join(sorted({p.kind.value for p in report.problems}))
        extra.append(
            f"Audit ledger: verification reported {len(report.problems)} problem(s): {kinds}"
        )
    if report.unfinished_chains:
        extra.append(f"Audit ledger: {len(report.unfinished_chains)} chain(s) not finished")
    conclusion = outcome.conclusion
    summary = render_summary(conclusion, github.pipeline_summary, extra)
    return AdvisoryResult(
        conclusion=conclusion,
        llm_calls=llm.calls,
        sandbox_calls=sandbox.calls,
        summary=summary,
        reporting=github.reporting,
        audit_ok=audit_ok,
    )


def _refuse_event(name: str) -> int:
    if name == BASE_TRIGGER:
        print(
            f"crossguard advisory: refusing {BASE_TRIGGER}: it would run pull request code with "
            "the base repository's token and secrets; use `on: pull_request`",
            file=sys.stderr,
        )
    else:
        shown = name[:40] if name else "(unset)"
        print(
            f"crossguard advisory: event {shown!r} is not handled: only {PULL_REQUEST} is; "
            "the scheduled full scan is not built",
            file=sys.stderr,
        )
    return EXIT_USAGE


def run(
    args: argparse.Namespace,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> int:
    env: Mapping[str, str] = os.environ if environ is None else environ
    event_name = env.get("GITHUB_EVENT_NAME", "")
    if event_name != PULL_REQUEST:
        return _refuse_event(event_name)

    event_path: Path | None = args.event
    if event_path is None and env.get("GITHUB_EVENT_PATH"):
        event_path = Path(env["GITHUB_EVENT_PATH"])
    if event_path is None:
        print("crossguard advisory: no --event and GITHUB_EVENT_PATH is not set", file=sys.stderr)
        return EXIT_USAGE
    manifest_path: Path | None = args.manifest
    fail_on: str = args.fail_on

    try:
        payload: object = json.loads(event_path.read_text(encoding="utf-8"))
        pr = PullRequestRef.from_pull_request_event(payload)
    except (OSError, json.JSONDecodeError, WebhookError) as exc:
        print(f"crossguard advisory: cannot read event: {exc}", file=sys.stderr)
        return EXIT_USAGE
    manifest: Manifest | None = None
    if manifest_path is not None:
        try:
            manifest = Manifest.from_yaml(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"crossguard advisory: cannot read manifest: {exc}", file=sys.stderr)
            return EXIT_USAGE

    try:
        result = advise(pr, manifest, env, transport)
    except (AuditError, OSError, sqlite3.Error) as exc:
        print(f"crossguard advisory: audit store: {exc}", file=sys.stderr)
        return EXIT_USAGE

    write_step_summary(result.summary, env)
    print(result.summary)
    print(f"reporting: {result.reporting}")
    unexpected = result.llm_calls + result.sandbox_calls
    if unexpected:
        print(
            f"crossguard advisory: the model or sandbox was called ({unexpected} call(s)); "
            "the advisory action must never call either",
            file=sys.stderr,
        )
    print(f"conclusion: {result.conclusion.value}")
    return exit_code(result.conclusion, fail_on, unexpected_calls=unexpected)
