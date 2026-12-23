"""``crossguard review``: the one-shot driver as a subcommand.

The dispatcher in ``cli/`` owns the process; this module owns the subcommand:
its arguments (``add_arguments``) and one run (``run``).

A run has one of two entries:

* ``--event FILE`` reads a recorded ``pull_request`` webhook payload. It needs
  nothing else.
* ``--pr NUMBER --repo OWNER/NAME --repo-dir CLONE`` asks the GitHub port of
  the caller for the pull request. This module has no GitHub client, so the
  entry needs a driver whose port knows the pull request; a port that does not
  know it is a usage error.

With ``--repo-dir CLONE`` the stages read the pull request's own commits from a
local git clone (``local_clone``) and the manifest is the default branch's.
Without it no checkout exists: the scan and the tree checks have nothing to
read, and the manifest is the file given with ``--manifest`` or missing, which
is a blocking finding.

The stages that run for real are ``stages.REAL_STAGES``, which is every
stage; none is a stub. ``verify`` is one of them: a model is called only
through the provider among the caller's ports, and only for an eligible pull
request with a trigger fired. ``corroborate`` is another: it checks each
verdict's citation against the head commit and a dismissal's reason against
the code, and, where a verdict would change the gate, asks the same provider
twice more, also only for an eligible pull request. The three patch stages
ask the same provider for a proof test and for a patch, hold each proposal
to the acceptance checks by code, and run a patch only through the sandbox
port among the caller's ports; all of that only for an eligible pull
request. A call of that port that raises refuses the one proposal and the run
goes on to its conclusion. The context this command builds carries no service
allowlist, so its own runs are not eligible and reach neither a model nor the
sandbox port; a driver whose context is eligible does. The banner names the
stages on every run.

A completed run exits 0 whatever it concludes. Everything that stops a run
before it starts is one line on standard error and exit status 2. Text that
did not come from this package's own constants (the run id with the
repository's name, the text of an exception) is printed through
``summary.visible``; the Check Run summary is printed as it was published.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from crossguard_contracts import Conclusion, Manifest, RunAttempt, RunRecord

from .conformance import load_manifest
from .local_clone import CloneError, local_clone
from .oneshot import run_review
from .ports import EligibilityFacts, GitHubPort, Ports
from .scanning.model import ScanConfig
from .stages import REAL_STAGES, STUB_STAGES
from .summary import visible
from .types import PullRequestLocator, PullRequestRef, ReviewContext, WebhookError

EXIT_OK = 0
EXIT_USAGE = 2

_REPO_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_NOT_RECORDABLE = (
    "the repository name, the pull request number or the head commit is not one a run can record"
)


def _pr_number(text: str) -> int:
    """A pull request number from the command line: decimal digits, at least 1."""
    if not (text.isascii() and text.isdigit()) or int(text) < 1:
        raise argparse.ArgumentTypeError("a pull request number is a whole number of at least 1")
    return int(text)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Declare every argument of the subcommand. Rules between them are checked by ``run``."""
    entry = parser.add_mutually_exclusive_group(required=True)
    entry.add_argument(
        "--event",
        type=Path,
        metavar="WEBHOOK_JSON",
        help="a recorded pull_request webhook payload",
    )
    entry.add_argument(
        "--pr",
        type=_pr_number,
        metavar="NUMBER",
        help="a pull request number; needs --repo and --repo-dir, and a driver with a "
        "GitHub port that knows the pull request (the fake port of this command knows none)",
    )
    parser.add_argument(
        "--repo",
        metavar="OWNER/NAME",
        help="the repository of --pr",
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
    parser.add_argument(
        "--manifest",
        type=Path,
        metavar="SECURITY_ARCH_YAML",
        help="the default branch's security-arch.yaml, for a run without --repo-dir",
    )
    parser.add_argument(
        "--json",
        type=Path,
        metavar="PATH",
        help="write the run record to this file as JSON",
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
    """One line on standard error and the usage status. ``message`` is already printable."""
    print(f"crossguard review: {message}", file=sys.stderr)
    return EXIT_USAGE


def _flag_error(args: argparse.Namespace) -> str | None:
    """The first rule between flags that ``args`` breaks, as a message, or ``None``."""
    repo: str | None = args.repo
    repo_dir: Path | None = args.repo_dir
    json_path: Path | None = args.json
    if args.pr is not None:
        if repo is None:
            return "--pr needs --repo"
        if repo_dir is None:
            return "--pr needs --repo-dir"
        if _REPO_NAME_RE.fullmatch(repo) is None:
            return "--repo must be given as owner/name"
    elif repo is not None:
        return "--repo is only used with --pr"
    if repo_dir is not None and args.manifest is not None:
        return "--manifest cannot be used with --repo-dir: the default branch's manifest is read"
    if repo_dir is None and args.default_branch is not None:
        return "--default-branch needs --repo-dir"
    if json_path is not None:
        try:
            if not json_path.parent.is_dir():
                return "--json: the directory of the file does not exist"
            if json_path.is_dir():
                return "--json: the path is a directory"
        except (OSError, ValueError):
            return "--json: the path cannot be used"
    return None


def _require_recordable(pr: PullRequestRef) -> None:
    """Raise ``WebhookError`` when a run of ``pr`` could not be recorded.

    The check builds the run's ``RunAttempt``. A repository name and a head
    commit that are not empty and hold no lone surrogate, and a number of at
    least 1, are also what the run's first audit event needs, so a value the
    contracts refuse ends here and not inside the run, after a Check Run was
    created.
    """
    try:
        RunAttempt(repo=pr.repo, pr_number=pr.pr_number, head_sha=pr.head_sha, attempt=pr.attempt)
    except ValueError:
        raise WebhookError(_NOT_RECORDABLE) from None


def _read_event(path: Path) -> PullRequestRef:
    """The pull request of a webhook file; ``OSError``, ``ValueError`` or
    ``RecursionError`` when there is none a run can use.

    ``ValueError`` covers text that is not UTF-8, text that is not JSON, a
    payload of another kind (``WebhookError``) and a contract's refusal.
    """
    payload: object = json.loads(path.read_bytes().decode("utf-8"))
    pr = PullRequestRef.from_pull_request_event(payload)
    _require_recordable(pr)
    return pr


def _write_json(path: Path, record: RunRecord) -> None:
    """Write ``record`` to a new file beside ``path`` and move it over ``path``,
    so a reader never sees half a record."""
    data = record.model_dump_json(indent=2).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _banner(*, from_clone: bool) -> tuple[str, str]:
    stages = (
        f"CrossGuard review: real stages: {', '.join(REAL_STAGES)}; "
        f"stub stages: {', '.join(STUB_STAGES) or 'none'}; "
        "a model is called only through the caller's provider and a patch is run only "
        "through the caller's sandbox port"
    )
    if from_clone:
        trees = (
            "trees:      head, merge base and default branch, read from the clone given "
            "with --repo-dir"
        )
    else:
        trees = (
            "trees:      no checkout was given, so the scan and the tree checks had nothing to read"
        )
    return stages, trees


def run(
    args: argparse.Namespace,
    make_ports: Callable[[], Ports],
    *,
    scan_config: ScanConfig | None = None,
) -> int:
    """Run one review and print its result; 0 for a completed run, 2 for a usage error.

    The order is: the rules between flags, the event file, the manifest file,
    the ports, the pull request of ``--pr``, the run, the ``--json`` file, the
    printed result. ``make_ports`` is therefore not called for a command line
    or a file that cannot be used, and nothing is printed on standard output
    unless the run completed and its record, when asked for, was written.

    An exception of a port other than ``LookupError`` from ``pull_request`` is
    the caller's, as it is for every stage, with one exception: a call of the
    sandbox port that raises is caught inside ``verify_patch``, which refuses
    that proposal, so the run still completes. ``scan_config`` goes to the
    scan stage and to the re-scan of a patched tree.
    """
    flag_error = _flag_error(args)
    if flag_error is not None:
        return _usage(flag_error)
    event_path: Path | None = args.event
    pr_number: int | None = args.pr
    repo: str | None = args.repo
    repo_dir: Path | None = args.repo_dir
    default_branch: str | None = args.default_branch
    manifest_path: Path | None = args.manifest
    json_path: Path | None = args.json

    pr: PullRequestRef | None = None
    if event_path is not None:
        try:
            pr = _read_event(event_path)
        except (OSError, ValueError, RecursionError) as exc:
            return _usage(f"cannot read event: {visible(str(exc))}")
    manifest: Manifest | None = None
    if manifest_path is not None:
        try:
            manifest = load_manifest(manifest_path.read_bytes())
        except Exception as exc:
            # Whatever the file or the YAML reader raised, it is a file that
            # cannot be used; only the type's name and the text are shown.
            return _usage(f"cannot read manifest: {type(exc).__name__}: {visible(str(exc))}")

    ports = make_ports()
    if pr is None:
        if pr_number is None or repo is None:  # the parser and _flag_error rule this out
            return _usage("one of --event and --pr is needed")
        locator = PullRequestLocator.for_one_shot(repo=repo, pr_number=pr_number)
        try:
            pr = ports.github.pull_request(locator)
        except LookupError:
            return _usage(
                f"the GitHub port does not know pull request {pr_number} of {visible(repo)}; "
                "--pr needs a driver with a GitHub port that knows it"
            )
        try:
            _require_recordable(pr)
        except WebhookError as exc:
            return _usage(f"cannot use the pull request the GitHub port gave: {exc}")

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
    if json_path is not None:
        try:
            _write_json(json_path, record)
        except (OSError, ValueError) as exc:
            return _usage(f"--json: the record could not be written: {type(exc).__name__}")

    for line in _banner(from_clone=repo_dir is not None):
        print(line)
    if summary is not None:
        print(summary)
    print(f"run:        {visible(record.run_id, limit=600)}")
    print(f"stages:     {len(outcome.stages_run)} run ({', '.join(outcome.stages_run)})")
    print(f"findings:   {len(record.findings)}")
    print(f"gate mode:  {record.gate_mode.value}")
    print(f"would conclude: {record.would_conclude.value}")
    print(f"conclusion: {record.published_conclusion.value}")
    return EXIT_OK
