"""What a decision record and its audit event hold, and what the gate leaves out."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import replace

import pytest
from pydantic import JsonValue

from crossguard_contracts import (
    AuditEvent,
    Check,
    Conclusion,
    DecisionRecord,
    Disposition,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    IneligibleReason,
    LineRange,
    Manifest,
    Novelty,
    PatchProposal,
    PatchRelease,
    ProofTest,
    ReasonCode,
    Resolution,
    ScaAdvisory,
    Severity,
    Surface,
    VerdictEnvelope,
)
from crossguard_pipeline import (
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    GateResult,
    PatchVerification,
    PullRequestRef,
    ReviewContext,
    RunAudit,
    TriageResult,
    VerifyResult,
)
from crossguard_pipeline.gating import patch_paths, patch_release
from crossguard_pipeline.stages import gate
from crossguard_testkit import RecordingAuditSink, examples
from crossguard_testkit.fixtures import load_webhook

ID = "3f2a9c:0"
OTHER = "other-1"
SECRET_ID = "secret-1"
MARKER = "zz-marker-text-zz"
MANIFEST = Manifest(human_approval_paths=["auth/**"])
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])

# Copied from packages/audit/src/crossguard_audit/redaction.py, SENSITIVE_KEY_NAMES: the audit
# sink blanks the value of a key that ends in one of these words, or in one of them plus "s".
REDACTED_KEY_WORDS = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "privatekey",
    "credential",
    "clientsecret",
    "dsn",
)


def _finding(finding_id: str = ID, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _secret(file: str = "app/config.py", novelty: Novelty = Novelty.NEW) -> Finding:
    return _finding(SECRET_ID, finding_class=FindingClass.SECRET, file=file, novelty=novelty)


def _verdict(finding_id: str = ID, **update: object) -> CorroboratedVerdict:
    verdict = examples.verdict().verdicts[0].model_copy(update={"finding_id": finding_id, **update})
    checks = tuple(Check(name=f"c{n}", passed=True) for n in (1, 2, 3))
    return CorroboratedVerdict(verdict=verdict, checks=checks)


def _envelope(model_id: str, *verdicts: CorroboratedVerdict) -> VerdictEnvelope:
    envelope = examples.verdict_envelope()
    inner = envelope.verdict.model_copy(update={"verdicts": [v.verdict for v in verdicts]})
    return envelope.model_copy(
        update={"model_id": model_id, "prompt_version": f"{model_id}-prompt", "verdict": inner}
    )


def _diff(path: str = "src/x.py") -> str:
    return f"--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n"


def _patch(
    *targets: str,
    diff: str | None = None,
    accepted: bool = True,
    suggestion: bool = False,
    proof_for: str | None = None,
    holds: bool | None = None,
) -> PatchVerification:
    proof = None
    if proof_for is not None:
        proof = ProofTest(
            target_finding_id=proof_for, test_file="tests/test_proof.py", test_source="assert True"
        )
    return PatchVerification(
        proposal=PatchProposal(
            target_finding_ids=list(targets or (ID,)), unified_diff=diff or _diff()
        ),
        accepted=accepted,
        proof=proof,
        proof_holds=holds,
        unverified_suggestion=suggestion,
    )


def _pr() -> PullRequestRef:
    return PullRequestRef.from_pull_request_event(load_webhook())


class _Run:
    """One gate call on a recording sink."""

    def __init__(
        self,
        *findings: Finding,
        manifest: Manifest | None = MANIFEST,
        pr: PullRequestRef | None = None,
        eligibility: Eligibility = ELIGIBLE,
        verdicts: Sequence[CorroboratedVerdict] = (),
        net_new: Sequence[CorroboratedNetNew] = (),
        envelopes: Sequence[VerdictEnvelope] = (),
        patches: Sequence[PatchVerification] = (),
        suppressed: Sequence[str] = (),
    ) -> None:
        ctx = ReviewContext(pr=pr or _pr(), manifest=manifest)
        sink = RecordingAuditSink()
        self.result: GateResult = gate(
            ctx,
            TriageResult(findings=findings, suppressed_by_path=tuple(suppressed)),
            eligibility,
            VerifyResult(envelopes=tuple(envelopes), obtained=True, not_obtained_reason=None),
            CorroborationResult(verdicts=tuple(verdicts), net_new=tuple(net_new)),
            tuple(patches),
            audit=RunAudit(ctx, sink, component="test"),
        )
        self.events: list[AuditEvent] = sink.events

    @property
    def records(self) -> tuple[DecisionRecord, ...]:
        """The records of the findings, without the run's."""
        return self.result.decisions[:-1]

    @property
    def run_record(self) -> DecisionRecord:
        return self.result.decisions[-1]

    @property
    def ignored(self) -> dict[tuple[JsonValue, JsonValue], JsonValue]:
        bodies = [e.body for e in self.events if e.surface is Surface.OPERATIONAL]
        assert all(set(b) == {"stage", "ignored", "reason", "count"} for b in bodies)
        assert all(b["stage"] == "gate" for b in bodies)
        found = {(b["ignored"], b["reason"]): b["count"] for b in bodies}
        assert len(found) == len(bodies), "one event for each kind and reason"
        return found


# ------------------------------------------------------------------ the model call behind it


def test_a_dismissal_names_the_call_that_carried_its_verdict() -> None:
    used = _verdict()
    against = _verdict(disposition=Disposition.TRUE_POSITIVE)
    envelopes = [
        _envelope("model-a", against),
        _envelope("model-b", _verdict(OTHER)),
        _envelope("model-c", used),
    ]
    run = _Run(_finding(), _finding(OTHER), _secret(), verdicts=[used], envelopes=envelopes)
    dismissed, without_verdict, secret = run.records
    assert dismissed.rule_id == "gate.dismissed"
    assert (dismissed.model_id, dismissed.prompt_version) == ("model-c", "model-c-prompt")
    for record in (without_verdict, secret, run.run_record):
        assert (record.model_id, record.prompt_version) == (None, None)


def test_a_net_new_finding_names_its_call_only_when_all_calls_agree() -> None:
    claim = CorroboratedNetNew(
        finding=_finding(kind=FindingKind.LLM_NET_NEW, source=FindingSource.LLM)
    )
    agree = _Run(net_new=[claim], envelopes=[_envelope("model-a"), _envelope("model-a")])
    assert (agree.records[0].model_id, agree.records[0].prompt_version) == (
        "model-a",
        "model-a-prompt",
    )
    differ = _Run(net_new=[claim], envelopes=[_envelope("model-a"), _envelope("model-b")])
    assert (differ.records[0].model_id, differ.records[0].prompt_version) == (None, None)


# ------------------------------------------------------------------ patches on a record


def test_an_accepted_patch_is_released_to_an_agent_and_resolves_nothing() -> None:
    patch = _patch()
    run = _Run(_finding(), patches=[patch])
    (record,) = run.records
    assert record.accepted_patch == patch.proposal
    assert record.patch_release is PatchRelease.AGENT
    assert record.suggested_patch is None
    assert record.agent_copy().accepted_patch == patch.proposal
    assert run.result.findings[0].resolution is Resolution.BLOCKING


@pytest.mark.parametrize(
    ("diff", "manifest"),
    [
        (_diff("auth/deps.py"), MANIFEST),
        (
            "diff --git a/auth/deps.py b/src/deps.py\nsimilarity index 100%\n"
            "rename from auth/deps.py\nrename to src/deps.py\n",
            MANIFEST,
        ),
        (_diff(), None),
        ("--- a/src/x.py \n+++ b/src/x.py \n@@ -1 +1 @@\n-a\n+b\n", MANIFEST),
    ],
    ids=["approval-path", "renamed-away-from-one", "no-manifest", "unreadable"],
)
def test_a_patch_a_person_must_apply_is_withheld_from_the_agent(
    diff: str, manifest: Manifest | None
) -> None:
    patch = _patch(diff=diff)
    (record,) = _Run(_finding(), manifest=manifest, patches=[patch]).records
    assert record.accepted_patch == patch.proposal
    assert record.patch_release is PatchRelease.PERSON_ONLY
    assert record.decision is Resolution.BLOCKING
    copy = record.agent_copy()
    assert copy.accepted_patch is None
    assert copy.requires_person


@pytest.mark.parametrize("accepted", [True, False])
def test_an_unverified_suggestion_is_never_an_accepted_patch(accepted: bool) -> None:
    patch = _patch(accepted=accepted, suggestion=True)
    (record,) = _Run(_finding(), patches=[patch]).records
    assert record.suggested_patch == patch.proposal
    assert (record.accepted_patch, record.patch_release) == (None, None)


def test_the_first_accepted_patch_wins_over_every_suggestion() -> None:
    first, second = _patch(diff=_diff("src/a.py")), _patch(diff=_diff("src/b.py"))
    suggestion = _patch(diff=_diff("src/c.py"), suggestion=True)
    (record,) = _Run(_finding(), patches=[suggestion, first, second]).records
    assert record.accepted_patch == first.proposal
    assert record.suggested_patch is None


def test_a_rejected_patch_is_attached_to_nothing() -> None:
    (record,) = _Run(_finding(), patches=[_patch(accepted=False)]).records
    assert (record.accepted_patch, record.suggested_patch) == (None, None)


# ------------------------------------------------------------------ the files a diff names

HUNK = "@@ -1 +1 @@\n-a\n+b\n"
X_DIFF = _diff("src/x.py")
STAMP = "2026-12-21 10:00:00"


@pytest.mark.parametrize(
    "diff",
    [
        f"--- a/auth/deps.py\n+++ b/auth/deps.py\n{HUNK}",
        f"--- i/auth/deps.py\n+++ w/auth/deps.py\n{HUNK}",
        f"--- old/auth/deps.py\n+++ new/auth/deps.py\n{HUNK}",
        f"--- auth/deps.py\n+++ auth/deps.py\n{HUNK}",
        f"--- a/src/x.py\n+++ b/auth/deps.py\n{HUNK}",
        f"--- a/auth/deps.py\t{STAMP}\n+++ b/auth/deps.py\t{STAMP}.123 +0100\n{HUNK}",
        "diff --git a/auth/deps.py b/src/x.py\nrename from auth/deps.py\nrename to src/x.py\n",
        "diff --git a/src/x.py b/auth/deps.py\nrename from src/x.py\nrename to auth/deps.py\n",
        "diff --git a/auth/deps.py b/src/x.py\ncopy from auth/deps.py\ncopy to src/x.py\n",
        "diff --git a/src/x.py b/auth/deps.py\ncopy from src/x.py\ncopy to auth/deps.py\n",
        "diff --git a/src/y.py b/src/z.py\nrename from src/y.py\nrename new auth/deps.py\n",
        f"diff --git a/auth/deps.py b/auth/deps.py\nold mode 100644\nnew mode 100755\n{X_DIFF}",
        "diff --git a/auth/deps.py b/auth/deps.py\nnew file mode 100644\n"
        f"index 0000000..e69de29\n{X_DIFF}",
        "diff --git a/auth/deps.py b/auth/deps.py\nindex 1111111..2222222 100644\n"
        f"GIT binary patch\nliteral 1\nIcmZPo000310RR91\n\n{X_DIFF}",
    ],
    ids=[
        "a-b",
        "i-w",
        "old-new",
        "no-prefix",
        "only-the-new-name",
        "timestamp-after-a-tab",
        "rename-from",
        "rename-to",
        "copy-from",
        "copy-to",
        "rename-new",
        "mode-change-then-a-plain-diff",
        "empty-file-then-a-plain-diff",
        "binary-then-a-plain-diff",
    ],
)
def test_every_header_form_that_names_an_approval_path_needs_a_person(diff: str) -> None:
    paths = patch_paths(diff)
    assert paths is not None
    assert "auth/deps.py" in paths
    assert patch_release(diff, MANIFEST) is PatchRelease.PERSON_ONLY


def _named(old: str, new: str | None = None) -> str:
    return f"--- {old}\n+++ {new or old}\n{HUNK}"


@pytest.mark.parametrize(
    "diff",
    [
        _named(f"a/src/x.py {STAMP}"),
        _named(" a/src/x.py"),
        _named("a/src/x.py\r"),
        _named("a/auth//deps.py"),
        _named('"a/src/x.py"'),
        _named('"a/\\141uth/deps.py"'),
        _named("a/src/\x0cx.py"),
        _named("a/src/\u00a0x.py"),
        "rename from src/x.py\nrename to src/y.py\t\n",
        "copy from src/x.py\ncopy to src/y.py\tz\n",
        f"diff --git a/src/x.py\tz b/src/x.py\n{X_DIFF}",
        _named("a/src/x.py", "b/a\tb/Dockerfile"),
        _named("a/src/x.py", f"b/a\tb/Dockerfile\t{STAMP}"),
        _named("a/src/x.py", f"b/a\tb/Dockerfile {STAMP}"),
        _named("/etc/passwd"),
        _named("a/../auth/deps.py"),
        "diff --git a/src/x.py b/src/x.py\nold mode 100644\nnew mode 100755\n",
        "diff --git a/x.png b/x.png\nGIT binary patch\nliteral 1\nIcmZPo000310RR91\n",
        f"diff --git a/src/x.py\n{X_DIFF}",
        f"diff --git a/src/x.py b/src/x.py c/src/x.py\n{X_DIFF}",
        f"diff --git a/src/x.py  b/src/x.py\n{X_DIFF}",
        "",
        "--- /dev/null\n+++ /dev/null\n",
    ],
    ids=[
        "timestamp-after-a-blank",
        "two-blanks",
        "carriage-return",
        "doubled-slash",
        "quoted",
        "octal-quoted",
        "form-feed",
        "no-break-space",
        "tab-in-rename-to",
        "tab-in-copy-to",
        "tab-in-diff-git",
        "tab-in-a-name",
        "tab-in-a-name-then-tab-and-timestamp",
        "tab-in-a-name-then-blank-and-timestamp",
        "absolute",
        "dot-dot",
        "mode-only",
        "binary-only",
        "one-name",
        "three-names",
        "two-blanks-between-names",
        "empty",
        "no-file",
    ],
)
def test_a_diff_that_cannot_be_read_needs_a_person(diff: str) -> None:
    assert patch_paths(diff) is None
    assert patch_release(diff, MANIFEST) is PatchRelease.PERSON_ONLY


def test_a_plain_diff_outside_the_approval_paths_goes_to_an_agent() -> None:
    paths = patch_paths(X_DIFF)
    assert paths is not None
    assert "src/x.py" in paths
    assert patch_release(X_DIFF, MANIFEST) is PatchRelease.AGENT
    assert patch_release(X_DIFF, None) is PatchRelease.PERSON_ONLY

    created = f"--- /dev/null\n+++ b/src/new.py\n{HUNK}"
    assert patch_paths(created) == {"b/src/new.py", "src/new.py"}

    header_like = "--- a/src/x.py\n+++ b/src/x.py\n@@ -1 +1 @@\n--- a/auth/deps.py\n+b\n"
    read = patch_paths(header_like)
    assert read is not None
    assert read > paths


# ------------------------------------------------------------------ patches near a secret


@pytest.mark.parametrize("novelty", list(Novelty))
@pytest.mark.parametrize(
    ("patch", "reason"),
    [
        (_patch(ID, SECRET_ID), "names_secret_finding"),
        (_patch(diff=_diff("app/config.py")), "touches_file_with_secret_finding"),
        (_patch(diff=_diff("app/config.py"), suggestion=True), "touches_file_with_secret_finding"),
        (_patch(diff="unreadable\n"), "touches_file_with_secret_finding"),
    ],
    ids=["names-it", "touches-its-file", "suggestion", "unreadable"],
)
def test_a_patch_near_a_secret_is_attached_to_nothing(
    novelty: Novelty, patch: PatchVerification, reason: str
) -> None:
    run = _Run(_finding(), _secret(novelty=novelty), patches=[patch])
    for record in run.result.decisions:
        assert (record.accepted_patch, record.suggested_patch) == (None, None)
    assert run.ignored == {("patch", reason): 1}


# ------------------------------------------------------------------ proofs


def test_a_proof_that_holds_adds_c4_to_its_own_finding() -> None:
    patch = _patch(ID, OTHER, proof_for=OTHER, holds=True)
    run = _Run(_finding(), _finding(OTHER), patches=[patch])
    plain = _Run(_finding(), _finding(OTHER))
    names = [[(c.name, c.passed) for c in r.checks] for r in run.records]
    before = [[(c.name, c.passed) for c in r.checks] for r in plain.records]
    assert names == [before[0], [*before[1], ("c4", True)]]
    for holds in (False, None):
        other = _Run(
            _finding(),
            _finding(OTHER),
            patches=[_patch(ID, OTHER, proof_for=OTHER, holds=holds)],
        )
        assert [[(c.name, c.passed) for c in r.checks] for r in other.records] == before


def test_patches_and_proofs_change_no_resolution() -> None:
    findings = (
        _finding(),
        _finding(OTHER, severity=Severity.LOW),
        _secret(),
        _finding("dismissed-1"),
    )
    verdicts = [_verdict("dismissed-1")]
    ids = (ID, OTHER, "dismissed-1")
    patches = [
        _patch(*ids, proof_for=ID, holds=True),
        _patch(*ids, suggestion=True, proof_for=SECRET_ID, holds=True),
        _patch(SECRET_ID),
    ]
    with_patches = _Run(*findings, verdicts=verdicts, patches=patches).result
    without = _Run(*findings, verdicts=verdicts).result
    assert with_patches.findings == without.findings
    assert with_patches.would_conclude is without.would_conclude
    assert with_patches.published_conclusion is without.published_conclusion
    assert [r.rule_id for r in with_patches.decisions] == [r.rule_id for r in without.decisions]


# ------------------------------------------------------------------ inputs that do not count


def test_inputs_about_findings_the_gate_does_not_resolve_are_counted_and_ignored() -> None:
    old = _finding("old-1", novelty=Novelty.PRE_EXISTING)
    run = _Run(
        _finding(),
        old,
        verdicts=[_verdict("nobody-1"), _verdict("nobody-2"), _verdict("old-1")],
        patches=[
            _patch("nobody-1", "old-1", proof_for="nobody-1", holds=True),
            _patch(ID, proof_for="old-1", holds=True),
        ],
    )
    assert run.ignored == {
        ("verdict", "unknown_finding"): 2,
        ("verdict", "not_new"): 1,
        ("patch", "unknown_finding"): 1,
        ("patch", "not_new"): 1,
        ("proof", "unknown_finding"): 1,
        ("proof", "not_new"): 1,
    }
    assert run.result.findings[1] == old
    assert len(run.records) == 1
    surfaces = [e.surface for e in run.events]
    assert surfaces.index(Surface.DECISION) == 6, "ignored inputs come before the decisions"
    assert run.events[-1].event_id == run.run_record.audit_event_id


def test_every_verdict_of_an_ineligible_run_is_ignored() -> None:
    run = _Run(_finding(), eligibility=INELIGIBLE, verdicts=[_verdict(), _verdict("nobody-1")])
    assert run.ignored == {("verdict", "ineligible"): 2}
    assert run.records[0].decision is Resolution.BLOCKING


# ------------------------------------------------------------------ the run's record


def test_the_run_record_counts_the_rows_that_occurred() -> None:
    sca = {
        "finding_class": FindingClass.SCA,
        "sca": ScaAdvisory(package="demo", advisory_id="GHSA-demo", fix_available=False),
    }
    protected = {
        "finding_class": FindingClass.POLICY,
        "kind": FindingKind.PROTECTED_FILE_CHANGED,
        "source": FindingSource.MANIFEST_CHECK,
    }
    run = _Run(
        _finding("suppressed-1"),
        _finding("sca-1", **sca),
        _finding("open-1"),
        _finding("sca-2", **sca),
        _finding("protected-1", **protected),
        _secret(),
        suppressed=["suppressed-1"],
    )
    assert [(c.name, c.passed, c.detail) for c in run.run_record.checks] == [
        ("gate.secret", False, "1"),
        ("gate.sast-high-open", False, "1"),
        ("gate.protected-change", False, "1"),
        ("gate.sca-other", False, "2"),
        ("gate.suppressed-path", True, "1"),
    ]
    assert run.run_record.decision is Conclusion.FAILURE


def test_the_run_record_of_a_run_without_new_findings() -> None:
    run = _Run(_finding(novelty=Novelty.PRE_EXISTING))
    assert [(c.name, c.passed) for c in run.run_record.checks] == [("no-new-findings", True)]
    assert run.run_record.decision is Conclusion.SUCCESS


# ------------------------------------------------------------------ ids the contract refuses


def test_an_id_the_contract_refuses_becomes_a_digest() -> None:
    odd_run = replace(_pr(), repo="example org/acme-ledger")
    odd_id = "id-\ud800"
    run = _Run(_finding(odd_id), _finding(OTHER, file="app/\ud800.py"), pr=odd_run)
    assert run.result.would_conclude is Conclusion.FAILURE
    assert re.fullmatch(r"run-sha256:[0-9a-f]{64}", run.run_record.subject.id)
    odd, unbuildable = run.records
    assert re.fullmatch(r"finding-sha256:[0-9a-f]{64}", odd.subject.id)
    assert odd.rule_id == "gate.sast-high-open"
    assert unbuildable.subject.id == OTHER
    assert unbuildable.rule_id == "gate.error"
    assert [c.name for c in unbuildable.checks] == ["exception.ValidationError"]
    assert run.result.findings[1].resolution is Resolution.BLOCKING


# ------------------------------------------------------------------ what an event holds


def _everything() -> _Run:
    """A run whose findings, verdicts and patches carry a marker wherever text can stand."""
    marked = {
        "file": f"app/{MARKER}.py",
        "enclosing_function": MARKER,
        "tool_severity": MARKER,
    }
    verdict = _verdict("dismissed-1", rationale=MARKER, evidence_quote=MARKER)
    verdict = replace(
        verdict, checks=tuple(c.model_copy(update={"detail": MARKER}) for c in verdict.checks)
    )
    against = _verdict(
        ID, disposition=Disposition.NEEDS_HUMAN, reason_code=ReasonCode.OTHER, rationale=MARKER
    )
    claim = CorroboratedNetNew(
        finding=_finding("llm-1", kind=FindingKind.LLM_NET_NEW, source=FindingSource.LLM, **marked),
        checks=(Check(name="c1", passed=True, detail=MARKER),),
        manifest_rule=MARKER,
    )
    return _Run(
        _finding(**marked),
        _finding("dismissed-1", **marked),
        _secret(file=f"app/{MARKER}-key.py"),
        verdicts=[verdict, against, _verdict("nobody-1", rationale=MARKER)],
        net_new=[claim],
        envelopes=[_envelope(MARKER, verdict)],
        patches=[
            _patch(ID, diff=f"{_diff()}+# {MARKER}\n", proof_for="llm-1", holds=True),
            _patch(SECRET_ID, diff=_diff(MARKER)),
        ],
    )


def _keys(value: JsonValue) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _keys(item)


def test_no_text_of_a_finding_a_verdict_or_a_patch_reaches_an_event() -> None:
    run = _everything()
    assert len(run.events) > len(run.result.decisions) == 5
    assert all(MARKER not in event.to_stored_json() for event in run.events)
    for event in run.events:
        for key in _keys(event.body):
            plain = key.lower().replace("-", "").replace("_", "")
            assert not plain.endswith(REDACTED_KEY_WORDS)
            assert not plain.endswith(tuple(f"{word}s" for word in REDACTED_KEY_WORDS))


def test_a_check_detail_reaches_the_record_a_person_reads() -> None:
    dismissed = _everything().records[1]
    assert dismissed.rule_id == "gate.dismissed"
    assert {c.detail for c in dismissed.checks} == {MARKER}


def test_no_record_holds_a_quote() -> None:
    run = _everything()
    located = [e for record in run.records for e in record.evidence]
    assert len(located) == len(run.records)
    assert all(e.quote is None for e in located)
    assert located[0].lines == LineRange(start=41, end=41)
