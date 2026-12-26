"""What a change takes away, as the model is shown it: the text and the place of
each removed line, when none is shown, and what a claim about one may cite."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from crossguard_contracts import (
    Disposition,
    Eligibility,
    EscalationTrigger,
    FindingVerdict,
    LineRange,
    Manifest,
    NetNewFinding,
    ReasonCode,
    Verdict,
)
from crossguard_pipeline import PullRequestRef, ReviewContext, TriageResult
from crossguard_pipeline.stages import corroborate, triage, verify
from crossguard_pipeline.types import ChangedFile, NotSent, NotSentReason
from crossguard_pipeline.verifier import PROMPT_VERSION, SYSTEM_PROMPT
from crossguard_pipeline.verifier.chunks import plan_chunks
from crossguard_pipeline.verifier.material import REMOVED_MAX_BYTES, build_material
from crossguard_pipeline.verifier.prompt import (
    DIGEST_DELIMITER,
    InputParts,
    render,
    rendered_bytes,
)
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

PATH = "app/admin.py"
ELIGIBLE = Eligibility(eligible=True)
CHECK = "    require_admin(user)"
BASE = (
    "def remove(user, name):\n"
    f"{CHECK}\n"
    "    store.delete(name)\n"
    "\n"
    "\n"
    "def show(user, name):\n"
    "    return store.get(name, limit=10)\n"
)
HEAD = BASE.replace(f"{CHECK}\n", "").replace("limit=10", "limit=None")


def _ctx(
    tmp_path: Path,
    head: str | bytes = HEAD,
    base: str | bytes | None = BASE,
    *,
    change: ChangedFile | None = None,
    base_path: str = PATH,
    manifest: Manifest | None = None,
) -> ReviewContext:
    for side, path, text in (("head", PATH, head), ("base", base_path, base)):
        target = tmp_path / side / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if text is not None:
            target.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest or Manifest(),
        head_dir=tmp_path / "head",
        merge_base_dir=tmp_path / "base",
        changed_files=(change or ChangedFile(path=PATH, status="modified"),),
    )


def _triaged(base_secret_files: tuple[str, ...] | None = ()) -> TriageResult:
    return TriageResult(
        triggers=(EscalationTrigger.SENSITIVE_PATH,), base_secret_files=base_secret_files
    )


def _shown(ctx: ReviewContext, triaged: TriageResult | None = None) -> list[str]:
    """The lines of the file's block after its path."""
    material = build_material(ctx, _triaged() if triaged is None else triaged)
    text = render(InputParts(material.fixed, (), material.files), DIGEST_DELIMITER)
    lines = text.splitlines()
    start = lines.index(f"{DIGEST_DELIMITER} BEGIN file")
    return lines[start + 2 : lines.index(f"{DIGEST_DELIMITER} END file")]


def _listed(ctx: ReviewContext, triaged: TriageResult | None = None) -> tuple[NotSent, ...]:
    return build_material(ctx, _triaged() if triaged is None else triaged).not_sent


HELD_BACK = NotSent(None, NotSentReason.REMOVED_LINES, PATH)


# ------------------------------------------------------------------ what is shown


def test_a_removed_line_and_a_loosened_line_stand_where_they_were(tmp_path: Path) -> None:
    assert _shown(_ctx(tmp_path)) == [
        "1\tdef remove(user, name):",
        f"-\t{CHECK}",
        "2\t    store.delete(name)",
        "3\t",
        "4\t",
        "5\tdef show(user, name):",
        "-\t    return store.get(name, limit=10)",
        "6\t    return store.get(name, limit=None)",
    ]
    assert _listed(_ctx(tmp_path)) == ()


def test_lines_removed_at_the_end_of_a_file_stand_after_its_last_line(tmp_path: Path) -> None:
    assert _shown(_ctx(tmp_path, "a = 1\n", "a = 1\ncheck(a)\n")) == ["1\ta = 1", "-\tcheck(a)"]


def test_removed_blank_lines_are_left_out(tmp_path: Path) -> None:
    assert _shown(_ctx(tmp_path, "a = 1\nb = 2\n", "a = 1\n\n  \nb = 2\n")) == [
        "1\ta = 1",
        "2\tb = 2",
    ]


def test_a_renamed_file_shows_what_its_old_version_had(tmp_path: Path) -> None:
    change = ChangedFile(path=PATH, status="renamed", previous_path="app/old.py")
    ctx = _ctx(tmp_path, change=change, base_path="app/old.py")
    assert f"-\t{CHECK}" in _shown(ctx)


def test_an_added_file_shows_no_removed_line(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, change=ChangedFile(path=PATH, status="added"))
    assert not [line for line in _shown(ctx) if line.startswith("-")]


def test_a_head_line_cannot_pass_for_a_removed_one(tmp_path: Path) -> None:
    """Every head line starts with its number, whatever it holds."""
    head = f"a = 1\n-\t{CHECK}\n"
    assert _shown(_ctx(tmp_path, head, "a = 1\n")) == ["1\ta = 1", f"2\t-\t{CHECK}"]


def test_the_measured_size_counts_the_removed_lines(tmp_path: Path) -> None:
    material = build_material(_ctx(tmp_path), _triaged())
    parts = InputParts(material.fixed, (), material.files)
    assert rendered_bytes(parts) == len(render(parts, DIGEST_DELIMITER).encode("utf-8"))


# ------------------------------------------------------------------ what is held back


@pytest.mark.parametrize("secrets", [None, (PATH,)], ids=["not-known", "a-secret-in-the-base"])
def test_no_removed_text_is_shown_when_the_old_version_may_hold_a_secret(
    tmp_path: Path, secrets: tuple[str, ...] | None
) -> None:
    """The head is clean here, because the pull request removes the secret."""
    planted = "token_of_the_base_version"
    ctx = _ctx(tmp_path, "a = 1\n", f"a = 1\nb = '{planted}'\n")
    triaged = _triaged(secrets)

    assert _shown(ctx, triaged) == ["1\ta = 1", "[1 removed lines not shown]"]
    assert _listed(ctx, triaged) == (HELD_BACK,)
    llm = FakeLLM([Verdict()])
    result = verify(ctx, triaged, ELIGIBLE, llm)
    assert planted not in llm.requests[0].input_text
    assert planted not in repr(result)
    assert result.obtained, "the head lines were shown, so the run has its analysis"
    assert result.not_sent == (HELD_BACK,)


def test_a_triage_that_was_not_told_about_the_base_holds_removed_lines_back(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    assert triage(ctx, ()).base_secret_files is None
    assert triage(ctx, (), base_secret_files=()).base_secret_files == ()
    assert TriageResult().base_secret_files is None


def test_a_file_on_a_secret_path_shows_neither_its_lines_nor_its_removed_ones(
    tmp_path: Path,
) -> None:
    manifest = Manifest.model_validate({"secret_paths": ["app/old.py"]})
    change = ChangedFile(path=PATH, status="renamed", previous_path="app/old.py")
    ctx = _ctx(tmp_path, change=change, base_path="app/old.py", manifest=manifest)
    material = build_material(ctx, _triaged())
    assert material.files == ()
    assert material.not_sent == (NotSent(None, NotSentReason.SECRET_PATH, PATH),)


@pytest.mark.parametrize("extra", [b"\xff\xfe", b"\x00"], ids=["not-utf-8", "a-null-byte"])
def test_an_old_version_that_is_not_text_is_held_back(tmp_path: Path, extra: bytes) -> None:
    ctx = _ctx(tmp_path, "a = 1\n", b"a = 1\nb = '" + extra + b"'\n")
    assert _shown(ctx) == ["1\ta = 1", "[1 removed lines not shown]"]
    assert _listed(ctx) == (HELD_BACK,)


def test_over_the_limit_the_small_removals_are_shown_and_the_large_one_is_named(
    tmp_path: Path,
) -> None:
    """A guard that goes is a line or two; a moved block is many."""
    block = "".join(f"    old_{n} = '{'x' * 80}'\n" for n in range(REMOVED_MAX_BYTES // 80))
    ctx = _ctx(tmp_path, HEAD, block + BASE)
    shown = _shown(ctx)
    assert shown[0] == f"[{REMOVED_MAX_BYTES // 80} removed lines not shown]"
    assert f"-\t{CHECK}" in shown
    assert _listed(ctx) == (HELD_BACK,)


def test_a_file_that_fits_a_request_only_without_its_removed_lines_is_still_sent(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path, HEAD, BASE.replace(CHECK, "\n".join([CHECK] * 40)))
    material = build_material(ctx, _triaged())
    whole = rendered_bytes(InputParts(material.fixed, (), material.files))
    plan = plan_chunks(material, whole - 1)
    assert plan.left_out == ()
    assert plan.cut == (PATH,)
    (chunk,) = plan.chunks
    assert chunk.size <= whole - 1
    assert "[40 removed lines not shown]" in render(chunk.parts, DIGEST_DELIMITER)
    assert plan_chunks(material, whole).cut == ()


# ------------------------------------------------------------------ what a claim may cite


def _claim(lines: tuple[int, int], quote: str, symbol: str = "remove") -> Verdict:
    return Verdict(
        net_new_findings=[
            NetNewFinding(
                cwe="CWE-862",
                cited_file=PATH,
                cited_lines=LineRange(start=lines[0], end=lines[1]),
                cited_symbol=symbol,
                evidence_quote=quote,
                rationale="The admin check before this call was removed.",
            )
        ]
    )


@pytest.mark.parametrize(
    ("claim", "dropped"),
    [
        (_claim((2, 2), "store.delete(name)"), None),
        (_claim((6, 6), "limit=None", "show"), None),
        (_claim((2, 2), CHECK.strip()), "quote-not-found"),
        (_claim((1, 2), CHECK.strip()), "quote-not-found"),
        (_claim((6, 6), "limit=10", "show"), "quote-not-found"),
        (_claim((2, 2), "store.delete(name)", "require_admin"), "symbol-not-found"),
        (_claim((2, 2), "store.delete(name)", "show"), "symbol-not-found"),
        (_claim((2, 9), "store.delete(name)"), "outside-given-material"),
    ],
    ids=[
        "the-line-that-runs-without-it",
        "the-loosened-line",
        "the-removed-line",
        "the-removed-line-over-two",
        "the-old-form-of-a-loosened-line",
        "the-removed-name-as-symbol",
        "another-function",
        "lines-the-head-does-not-have",
    ],
)
def test_a_claim_about_a_removal_is_grounded_on_head_lines_alone(
    tmp_path: Path, claim: Verdict, dropped: str | None
) -> None:
    ctx, triaged = _ctx(tmp_path), _triaged()
    llm = FakeLLM([claim])
    verified = verify(ctx, triaged, ELIGIBLE, llm)
    assert f"-\t{CHECK}" in llm.requests[0].input_text
    result = corroborate(ctx, triaged, verified, FakeLLM([]), eligibility=ELIGIBLE)
    if dropped is None:
        (entry,) = result.net_new
        assert entry.finding.cwe == "CWE-862"
        assert result.dropped_net_new == ()
    else:
        assert result.net_new == ()
        assert [(d.reason, d.count) for d in result.dropped_net_new] == [(dropped, 1)]


def test_the_prompt_asks_for_removed_protections_and_says_what_to_cite() -> None:
    assert PROMPT_VERSION == "verifier-3"
    assert "a minus sign and a tab" in SYSTEM_PROMPT
    assert "never a removed line" in SYSTEM_PROMPT


def test_a_dismissal_cannot_rest_on_a_removed_line(tmp_path: Path) -> None:
    """A quote of the old, safe form does not ground a verdict on the new one."""
    ctx = _ctx(tmp_path)
    finding = examples.finding().model_copy(
        update={
            "finding_id": "aaa111:0",
            "file": PATH,
            "lines": LineRange(start=6, end=6),
            "resolution": None,
            "resolution_reason": None,
        }
    )
    triaged = replace(_triaged(), findings=(finding,), escalated_finding_ids=("aaa111:0",))
    verdict = FindingVerdict(
        finding_id="aaa111:0",
        disposition=Disposition.FALSE_POSITIVE,
        reason_code=ReasonCode.CONSTANT_INPUT,
        cited_file=PATH,
        cited_lines=LineRange(start=6, end=6),
        cited_symbol="show",
        evidence_quote="limit=10",
    )
    verified = verify(ctx, triaged, ELIGIBLE, FakeLLM([Verdict(verdicts=[verdict])]))
    result = corroborate(ctx, triaged, verified, FakeLLM([]), eligibility=ELIGIBLE)
    (entry,) = result.verdicts
    (check,) = [check for check in entry.checks if check.name == "c1"]
    assert (check.passed, check.detail) == (False, "quote-not-found")
