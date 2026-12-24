"""Secret scan, diff labels, git_fetch, refusals and the two Rego rules (D-11, D-12, D-14, D-15)."""

from __future__ import annotations

import random
import stat
import subprocess
from pathlib import Path

import pytest

from crossguard_contracts import (
    ArgLabel,
    PolicyDecision,
    PolicyInput,
    PolicyOutcome,
    verify_stored_chain,
)
from crossguard_harness.git_ops import (
    SCAN_CLEAN,
    SCAN_FAILED,
    SCAN_FINDINGS,
    SCAN_MISSING,
    SCAN_TIMEOUT,
    GitleaksScanner,
    ScanOutcome,
)
from crossguard_harness.policy_engine import OpaEngine, ProfileFacts, build_policy_document
from crossguard_testkit import make_decision, prompt_when_tainted
from crossguard_testkit.fake_pdp import Rule

from .conftest import (
    MANIFEST_DIGEST,
    ROOT_SESSION,
    FakeScanner,
    Repos,
    Rig,
    RigFactory,
)

PUSH = {"remote": "origin", "branch": "feature/x"}


def deny_on_label(label: ArgLabel) -> Rule:
    def rule(request: PolicyInput, labels: frozenset[str]) -> PolicyDecision | None:
        del labels
        if label in request.arg_labels:
            return make_decision(PolicyOutcome.DENY, "fake.label_denied", f"{label.value} is set")
        return None

    return rule


def fake_aws_key() -> str:
    """An AWS-style access key id built at run time, so no literal key sits in this file."""
    chooser = random.Random(7)
    return "AKIA" + "".join(chooser.choice("ABCDEFGHJKLMNPQRSTUVWXYZ234567") for _ in range(16))


def add_commit(repos: Repos, path: str, text: str = "content\n") -> str:
    target = repos.work / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    repos.git(repos.work, "add", path)
    repos.git(repos.work, "commit", "-q", "-m", f"add {path}")
    return repos.local_sha("HEAD")


def write_script(directory: Path, name: str, body: str) -> str:
    directory.mkdir(exist_ok=True)
    script = directory / name
    script.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def other_clone(repos: Repos, name: str = "clone2") -> Path:
    clone = repos.work.parent / name
    repos.git(repos.work.parent, "clone", "-q", str(repos.origin), str(clone))
    return clone


def audit_text(rig: Rig) -> str:
    return "\n".join(rig.audit_lines())


# --- the secret scan ---------------------------------------------------------------------


def test_gitleaks_finds_a_key_and_the_key_stays_out_of_the_outcome(
    gitleaks_path: str, real_tmp: Path
) -> None:
    key = fake_aws_key()
    outcome = GitleaksScanner(gitleaks_path, cwd=str(real_tmp)).scan(
        f"+aws_access_key_id = {key}\n".encode()
    )
    assert outcome.passed is False
    assert outcome.kind == SCAN_FINDINGS
    assert outcome.findings >= 1
    assert "aws-access-token" in outcome.rule_ids
    assert key not in repr(outcome)


def test_gitleaks_passes_a_patch_with_no_secret(gitleaks_path: str, real_tmp: Path) -> None:
    outcome = GitleaksScanner(gitleaks_path, cwd=str(real_tmp)).scan(b"+nothing to see\n")
    assert outcome == ScanOutcome(True, SCAN_CLEAN)


def test_an_empty_patch_is_clean_and_the_scanner_is_not_run(real_tmp: Path) -> None:
    marker = real_tmp / "ran"
    script = write_script(real_tmp / "bin", "gl", f"touch '{marker}'\nexit 0")
    outcome = GitleaksScanner(script, cwd=str(real_tmp)).scan(b"")
    assert outcome == ScanOutcome(True, SCAN_CLEAN)
    assert not marker.exists()


@pytest.mark.parametrize(
    ("body", "kind", "limit"),
    [
        (None, SCAN_MISSING, 60.0),
        # These two answer; on a loaded machine that can take longer than a short limit, which
        # would be reported as a timeout. Only the scanner that never answers gets a short one.
        ("cat >/dev/null\nexit 2", SCAN_FAILED, 60.0),
        ("cat >/dev/null\necho 'not json'\nexit 0", SCAN_FAILED, 60.0),
        ("exec sleep 120", SCAN_TIMEOUT, 0.3),
    ],
)
def test_a_scanner_that_cannot_answer_counts_as_a_failed_scan(
    body: str | None, kind: str, limit: float, make_rig: RigFactory, real_tmp: Path
) -> None:
    path = None if body is None else write_script(real_tmp / "bin", "gl", body)
    scanner = GitleaksScanner(path, cwd=str(real_tmp), timeout=limit)
    rig = make_rig(rules=[deny_on_label(ArgLabel.DIFF_FAILS_SECRET_SCAN)], scanner=scanner)

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert outcome.text.startswith("fake.label_denied:")
    request, _ = rig.pdp.calls[0]
    assert ArgLabel.DIFF_FAILS_SECRET_SCAN in request.arg_labels
    body_of_event = rig.audit_events()[-1]["body"]
    assert body_of_event["scanner"] == kind
    assert rig.repos.remote_ref("refs/heads/feature/x") is None


def test_a_secret_added_and_removed_in_later_commits_is_still_found(
    gitleaks_path: str, make_rig: RigFactory, repos: Repos, real_tmp: Path
) -> None:
    key = fake_aws_key()
    add_commit(repos, "config.txt", f"aws_access_key_id = {key}\n")
    add_commit(repos, "config.txt", "aws_access_key_id = removed\n")
    scanner = GitleaksScanner(gitleaks_path, cwd=str(real_tmp))
    rig = make_rig(rules=[deny_on_label(ArgLabel.DIFF_FAILS_SECRET_SCAN)], scanner=scanner)

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert repos.remote_ref("refs/heads/feature/x") is None
    event_body = rig.audit_events()[-1]["body"]
    assert event_body["scanner"] == SCAN_FINDINGS
    assert key not in audit_text(rig)
    assert key not in outcome.text


# --- diff labels ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "label"),
    [
        ("pyproject.toml", ArgLabel.DIFF_TOUCHES_PROTECTED_FILE),
        ("PyProject.toml", ArgLabel.DIFF_TOUCHES_PROTECTED_FILE),
        ("app/auth/x.py", ArgLabel.DIFF_TOUCHES_HUMAN_APPROVAL_PATH),
        (".env", ArgLabel.DIFF_FAILS_SECRET_SCAN),
    ],
)
def test_a_diff_touching_a_listed_path_sends_the_matching_label(
    path: str, label: ArgLabel, make_rig: RigFactory, repos: Repos
) -> None:
    add_commit(repos, path)
    rig = make_rig()
    rig.tools.call("git_push", PUSH)
    request, _ = rig.pdp.calls[0]
    assert label in request.arg_labels


def test_a_plain_diff_sends_no_label(make_rig: RigFactory) -> None:
    rig = make_rig()
    rig.tools.call("git_push", PUSH)
    request, _ = rig.pdp.calls[0]
    assert request.arg_labels == []


def test_a_diff_the_scanner_passes_is_not_labelled_as_failing(make_rig: RigFactory) -> None:
    scanner = FakeScanner(ScanOutcome(False, SCAN_FINDINGS, findings=1, rule_ids=("some-rule",)))
    rig = make_rig(scanner=scanner)
    rig.tools.call("git_push", PUSH)
    request, _ = rig.pdp.calls[0]
    assert ArgLabel.DIFF_FAILS_SECRET_SCAN in request.arg_labels


# --- the outgoing range ----------------------------------------------------------------------


def test_origin_ahead_of_the_clone_asks_for_a_fetch_and_the_pdp_is_not_asked(
    make_rig: RigFactory, repos: Repos
) -> None:
    clone = other_clone(repos)
    repos.git(clone, "checkout", "-q", "-b", "feature/x")
    (clone / "theirs.txt").write_text("theirs\n", encoding="utf-8")
    repos.git(clone, "add", "theirs.txt")
    repos.git(clone, "commit", "-q", "-m", "theirs")
    repos.git(clone, "push", "-q", "origin", "feature/x")
    theirs = repos.remote_ref("refs/heads/feature/x")
    rig = make_rig()

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert "call git_fetch first" in outcome.text
    assert rig.pdp.calls == []
    assert repos.remote_ref("refs/heads/feature/x") == theirs


def test_a_remote_tracking_ref_moved_by_hand_does_not_change_the_scanned_range(
    make_rig: RigFactory, repos: Repos
) -> None:
    repos.git(repos.work, "push", "-q", "origin", "feature/x")
    newest = add_commit(repos, "extra.txt", "only in the second commit\n")
    repos.git(repos.work, "update-ref", "refs/remotes/origin/feature/x", newest)
    scanner = FakeScanner()
    rig = make_rig(scanner=scanner)

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is False
    patch = scanner.patches[0]
    assert b"b/extra.txt" in patch
    assert b"b/feature.txt" not in patch


# --- arguments -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("remote", "../x"),
        ("remote", "-x"),
        ("remote", "a..b"),
        ("remote", "x.lock"),
        ("remote", "https://example.invalid/r.git"),
        ("remote", "elsewhere"),
        ("branch", "../x"),
        ("branch", "-x"),
        ("branch", "a..b"),
        ("branch", "x.lock"),
    ],
)
def test_a_bad_remote_or_branch_is_refused_before_the_pdp_and_the_value_is_not_echoed(
    field: str, value: str, make_rig: RigFactory
) -> None:
    rig = make_rig()
    arguments = {**PUSH, field: value}

    outcome = rig.tools.call("git_push", arguments)

    assert outcome.is_error is True
    assert outcome.text.startswith("proxy.arguments_invalid:")
    assert value not in outcome.text
    assert rig.pdp.calls == []
    assert value not in audit_text(rig)
    events = rig.audit_events()
    assert len(events) == 1
    body = events[0]["body"]
    record = body["decision_record"]
    assert record["rule_id"] == "proxy.arguments_invalid"
    assert verify_stored_chain(rig.audit_lines())


def test_an_unknown_argument_name_is_refused_without_being_echoed(make_rig: RigFactory) -> None:
    rig = make_rig()
    outcome = rig.tools.call("git_push", {**PUSH, "force": True})
    assert outcome.text.startswith("proxy.arguments_invalid:")
    assert "force" not in outcome.text
    assert rig.pdp.calls == []


# --- running git -----------------------------------------------------------------------------


def test_a_pre_push_hook_does_not_run(make_rig: RigFactory, repos: Repos, real_tmp: Path) -> None:
    marker = real_tmp / "hook-ran"
    hook = write_script(repos.work / ".git" / "hooks", "pre-push", f"touch '{marker}'\nexit 0")
    assert hook
    repos.git(repos.work, "push", "-q", "origin", "feature/x:refs/heads/probe")
    assert marker.exists(), "the hook must run for a plain git push, or this test proves nothing"
    marker.unlink()
    rig = make_rig()

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is False
    assert not marker.exists()


def test_a_non_fast_forward_push_answers_with_a_fixed_text(
    make_rig: RigFactory, repos: Repos
) -> None:
    repos.git(repos.work, "push", "-q", "origin", "feature/x")
    clone = other_clone(repos)
    repos.git(clone, "checkout", "-q", "feature/x")
    (clone / "theirs.txt").write_text("theirs\n", encoding="utf-8")
    repos.git(clone, "add", "theirs.txt")
    repos.git(clone, "commit", "-q", "-m", "theirs")
    repos.git(clone, "push", "-q", "origin", "feature/x")
    theirs = repos.remote_ref("refs/heads/feature/x")
    repos.git(repos.work, "fetch", "-q", "origin")
    repos.git(repos.work, "reset", "-q", "--hard", "HEAD~1")
    add_commit(repos, "diverged.txt")
    rig = make_rig()

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert "the remote has work this branch does not contain" in outcome.text
    assert "hint" not in outcome.text.lower()
    assert repos.remote_ref("refs/heads/feature/x") == theirs


def test_what_the_remote_prints_never_reaches_the_result(
    make_rig: RigFactory, repos: Repos
) -> None:
    write_script(
        repos.origin / "hooks",
        "update",
        "echo STDERR-MARKER-9f2 >&2\necho STDOUT-MARKER-9f2\nexit 1",
    )
    rig = make_rig()

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert "MARKER" not in outcome.text
    assert "MARKER" not in audit_text(rig)
    assert "the remote refused the push" in outcome.text


# --- what the PDP can answer ---------------------------------------------------------------


def test_require_approval_is_a_refusal_and_nothing_is_pushed(
    make_rig: RigFactory, repos: Repos
) -> None:
    rig = make_rig(rules=[prompt_when_tainted("git_push", rule_id="fake.approval")])
    rig.pdp.add_label(ROOT_SESSION, "tainted")

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is True
    assert outcome.text.startswith("fake.approval:")
    assert repos.remote_ref("refs/heads/feature/x") is None


@pytest.mark.xfail(
    strict=True,
    reason="known gap: the proxy cannot ask the user; require_approval is a refusal (D-11)",
)
def test_an_interactive_tainted_session_can_approve_a_protected_diff_push(
    make_rig: RigFactory, repos: Repos
) -> None:
    rig = make_rig(rules=[prompt_when_tainted("git_push")])
    rig.pdp.add_label(ROOT_SESSION, "tainted")

    outcome = rig.tools.call("git_push", PUSH)

    assert outcome.is_error is False
    assert repos.remote_ref("refs/heads/feature/x") is not None


def test_the_record_of_a_push_says_refused_only_when_nothing_was_tried(
    make_rig: RigFactory, repos: Repos
) -> None:
    def fact(rig: Rig, **arguments: str) -> tuple[str, str | None] | None:
        found = rig.tools.call("git_push", {**PUSH, **arguments}).fact
        return None if found is None else (found.stage, found.by)

    refusing = make_rig(rules=[prompt_when_tainted("git_push")])
    refusing.pdp.add_label(ROOT_SESSION, "tainted")
    assert fact(refusing) == ("refused", "decision_point")
    assert fact(refusing, extra="x") == ("refused", "proxy")
    silent = make_rig()
    silent.pdp.available = False
    assert fact(silent) == ("not_sent", None)

    hook = Path(write_script(repos.origin / "hooks", "update", "exit 1"))
    assert fact(make_rig()) is None
    hook.unlink()
    assert fact(make_rig()) == ("answered", None)


def test_an_unavailable_pdp_means_nothing_is_pushed_or_fetched(
    make_rig: RigFactory, repos: Repos
) -> None:
    clone = other_clone(repos)
    repos.git(clone, "push", "-q", "origin", "main:refs/heads/other")
    rig = make_rig()
    rig.pdp.available = False

    pushed = rig.tools.call("git_push", PUSH)
    fetched = rig.tools.call("git_fetch", {"remote": "origin"})

    for outcome in (pushed, fetched):
        assert outcome.is_error is True
        assert outcome.text.startswith("proxy.pdp_unavailable:")
    assert repos.remote_ref("refs/heads/feature/x") is None
    done = subprocess.run(
        [
            "git",
            "-C",
            str(repos.work),
            "rev-parse",
            "--verify",
            "--quiet",
            "refs/remotes/origin/other",
        ],
        capture_output=True,
        check=False,
    )
    assert done.returncode != 0


# --- git_fetch -------------------------------------------------------------------------------


def test_an_allowed_fetch_brings_the_new_commit_under_the_remote_tracking_refs(
    make_rig: RigFactory, repos: Repos
) -> None:
    clone = other_clone(repos)
    (clone / "new.txt").write_text("new\n", encoding="utf-8")
    repos.git(clone, "add", "new.txt")
    repos.git(clone, "commit", "-q", "-m", "new")
    repos.git(clone, "push", "-q", "origin", "main:refs/heads/other")
    expected = repos.remote_ref("refs/heads/other")
    rig = make_rig()

    outcome = rig.tools.call("git_fetch", {"remote": "origin"})

    assert outcome.is_error is False
    assert repos.local_sha("refs/remotes/origin/other") == expected
    request, decision = rig.pdp.calls[0]
    assert (request.tool, request.args.remote) == ("git_fetch", "origin")
    assert outcome.text == f"fetched origin; decision: {decision.audit_event_id}"
    assert request.manifest_digest == MANIFEST_DIGEST


def test_a_denied_fetch_fetches_nothing(make_rig: RigFactory, repos: Repos) -> None:
    clone = other_clone(repos)
    repos.git(clone, "push", "-q", "origin", "main:refs/heads/other")
    rig = make_rig(rules=[prompt_when_tainted("git_fetch")])
    rig.pdp.add_label(ROOT_SESSION, "tainted")

    outcome = rig.tools.call("git_fetch", {"remote": "origin"})

    assert outcome.is_error is True
    done = subprocess.run(
        [
            "git",
            "-C",
            str(repos.work),
            "rev-parse",
            "--verify",
            "--quiet",
            "refs/remotes/origin/other",
        ],
        capture_output=True,
        check=False,
    )
    assert done.returncode != 0


# --- the Rego rules ----------------------------------------------------------------------------


def _verdict(opa_path: str, policy_dir: str, tool: str, **args: str) -> tuple[str, str, str]:
    request = PolicyInput.model_validate(
        {
            "source": "proxy",
            "session_id": "proxy:r",
            "root_session": ROOT_SESSION,
            "agent_id": "crossguard-proxy",
            "seq": 0,
            "tool": tool,
            "args": args,
            "args_digest": "0" * 64,
            "arg_labels": [],
            "profile": "default",
            "manifest_digest": MANIFEST_DIGEST,
        }
    )
    facts = ProfileFacts(
        push_remotes=("origin",),
        protected_branches=("main",),
        pr_base_repositories=("example-org/acme-ledger",),
    )
    document = build_policy_document(request, session_labels=[], profile=facts, headless=False)
    verdict = OpaEngine(opa_path, policy_dir).evaluate(document)
    return verdict.decision.value, verdict.rule_id, verdict.reason + " | " + verdict.would_change_if


def test_the_pack_passes_its_own_tests(opa_path: str, policy_dir: str) -> None:
    done = subprocess.run(
        [opa_path, "test", policy_dir], capture_output=True, text=True, check=False, timeout=120
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_fetch_from_a_remote_outside_the_profile_is_denied(opa_path: str, policy_dir: str) -> None:
    decision, rule, text = _verdict(opa_path, policy_dir, "git_fetch", remote="fork2")
    assert (decision, rule) == ("deny", "deny.fetch_remote_not_in_profile")
    assert "`fork2`" in text


def test_fetch_from_a_push_remote_is_allowed(opa_path: str, policy_dir: str) -> None:
    decision, rule, _ = _verdict(opa_path, policy_dir, "git_fetch", remote="origin")
    assert (decision, rule) == ("allow", "allow.default")


def test_viewing_an_issue_outside_the_profile_is_denied(opa_path: str, policy_dir: str) -> None:
    decision, rule, text = _verdict(
        opa_path, policy_dir, "view_issue", base_repository="example-org/other"
    )
    assert (decision, rule) == ("deny", "deny.issue_repository_not_in_profile")
    assert "`example-org/other`" in text


def test_missing_values_read_as_none(opa_path: str, policy_dir: str) -> None:
    _, rule, text = _verdict(opa_path, policy_dir, "git_fetch")
    assert rule == "deny.fetch_remote_not_in_profile"
    assert "`(none)`" in text
    _, rule, text = _verdict(opa_path, policy_dir, "view_issue")
    assert rule == "deny.issue_repository_not_in_profile"
    assert "`(none)`" in text
