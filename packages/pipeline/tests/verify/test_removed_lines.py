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
from crossguard_pipeline.verifier.chunks import ChunkPlan, plan_chunks
from crossguard_pipeline.verifier.material import REMOVED_MAX_BYTES, build_material
from crossguard_pipeline.verifier.prompt import (
    DIGEST_DELIMITER,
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


def _parts(
    ctx: ReviewContext, triaged: TriageResult | None = None, limit: int = 10**7
) -> ChunkPlan:
    return plan_chunks(build_material(ctx, _triaged() if triaged is None else triaged), limit)


def _shown(ctx: ReviewContext, triaged: TriageResult | None = None) -> list[str]:
    """The lines of the one file's block after its path."""
    (chunk,) = _parts(ctx, triaged).chunks
    lines = render(chunk.parts, DIGEST_DELIMITER).split("\n")
    start = lines.index(f"{DIGEST_DELIMITER} BEGIN file")
    return lines[start + 2 : lines.index(f"{DIGEST_DELIMITER} END file")]


def _held_back(ctx: ReviewContext, triaged: TriageResult | None = None) -> tuple[str, ...]:
    return _parts(ctx, triaged).held_back


ONE_MORE = "[1 more lines the pull request removed are not shown]"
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
    assert _held_back(_ctx(tmp_path)) == ()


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
    ctx = _ctx(tmp_path, base=None, change=ChangedFile(path=PATH, status="added"))
    assert not [line for line in _shown(ctx) if line.startswith("-")]


def test_a_head_line_cannot_pass_for_a_removed_one(tmp_path: Path) -> None:
    """Every head line starts with its number, whatever it holds."""
    head = f"a = 1\n-\t{CHECK}\n"
    assert _shown(_ctx(tmp_path, head, "a = 1\n")) == ["1\ta = 1", f"2\t-\t{CHECK}"]


def test_the_measured_size_counts_the_removed_lines(tmp_path: Path) -> None:
    (chunk,) = _parts(_ctx(tmp_path)).chunks
    assert chunk.parts.files[0].removed
    assert chunk.size == len(render(chunk.parts, DIGEST_DELIMITER).encode("utf-8"))


# ------------------------------------------------------------------ what is held back


@pytest.mark.parametrize("secrets", [None, (PATH,)], ids=["not-known", "a-secret-in-the-base"])
def test_no_removed_text_is_shown_when_the_old_version_may_hold_a_secret(
    tmp_path: Path, secrets: tuple[str, ...] | None
) -> None:
    """The head is clean here, because the pull request removes the secret."""
    planted = "token_of_the_base_version"
    ctx = _ctx(tmp_path, "a = 1\n", f"a = 1\nb = '{planted}'\n")
    triaged = _triaged(secrets)

    assert _shown(ctx, triaged) == [
        "1\ta = 1",
        ONE_MORE,
    ]
    assert _held_back(ctx, triaged) == (PATH,)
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
    assert _shown(ctx) == ["1\ta = 1", ONE_MORE]
    assert _held_back(ctx) == (PATH,)


FILLER = {
    "one-long-run": "".join(f"    v{n} = compute_value_{n}(x)\n" for n in range(600)),
    "comments": "".join(f"# note {n:04d} {'x' * 30}\n" for n in range(600)),
    "one-long-line": f"if old in '{'x' * 20_000}': pass\n",
}


@pytest.mark.parametrize("filler", list(FILLER.values()), ids=list(FILLER))
def test_a_guard_is_shown_before_what_would_take_its_room(tmp_path: Path, filler: str) -> None:
    guard = "def f(user):\n    if not user.admin:\n        raise E\n"
    ctx = _ctx(tmp_path, HEAD, f"{filler}{guard}{BASE}")
    shown = _shown(ctx)
    assert "-\t    if not user.admin:" in shown
    assert "-\t        raise E" in shown
    assert f"-\t{CHECK}" in shown
    assert shown[-1].endswith(" more lines the pull request removed are not shown]")
    assert _held_back(ctx) == (PATH,)
    assert sum(len(line) + 1 for line in shown if line.startswith("-")) <= REMOVED_MAX_BYTES


def test_removed_text_never_costs_a_line_of_the_head(tmp_path: Path) -> None:
    """At every size the head is split as if nothing had been removed."""
    base = BASE.replace(CHECK, "\n".join([CHECK] * 40))
    changed = build_material(_ctx(tmp_path / "a", HEAD, base), _triaged())
    plain = replace(changed, removals=())
    whole = plan_chunks(plain, 10**7).chunks[0].size
    for limit in (whole - 1, whole, whole + 50, whole + 400, whole + 3_000):
        with_it, without = plan_chunks(changed, limit), plan_chunks(plain, limit)
        assert [c.parts.files[0].texts for c in with_it.chunks] == [
            c.parts.files[0].texts for c in without.chunks
        ]
        assert with_it.left_out == without.left_out
        for chunk in with_it.chunks:
            assert chunk.size <= limit
            assert chunk.size == rendered_bytes(chunk.parts)
        everything = limit == whole + 3_000
        assert with_it.held_back == (() if everything else (PATH,))


def test_a_full_request_takes_no_line_back_from_a_file(tmp_path: Path) -> None:
    """Many files with one guard each: with room for all of them all are shown,
    and with a little less only the last ones are held back."""
    paths = [f"app/m{n:02d}.py" for n in range(40)]
    ctx = _ctx(tmp_path)
    for path in paths:
        (tmp_path / "head" / path).write_text("a = 1\n", encoding="utf-8")
        (tmp_path / "base" / path).write_text(f"a = 1\n{CHECK.strip()}\n", encoding="utf-8")
    changed = tuple(ChangedFile(path=path, status="modified") for path in paths)
    material = build_material(replace(ctx, changed_files=changed), _triaged())
    whole = plan_chunks(material, 10**7).chunks[0].size
    assert plan_chunks(material, whole).held_back == ()
    for less in (1, 100, 300):
        plan = plan_chunks(material, whole - less)
        (chunk,) = plan.chunks
        shown = [file.path for file in chunk.parts.files if file.removed]
        assert set(shown) | set(plan.held_back) == set(paths)
        assert not set(shown) & set(plan.held_back)
        assert len(shown) > 20
        assert chunk.size <= whole - less


def test_the_guard_of_one_file_goes_before_the_comments_of_another(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    for side, text in (("head", "a = 1\n"), ("base", "a = 1\n" + FILLER["comments"])):
        (tmp_path / side / "app/aaa.py").write_text(text, encoding="utf-8")
    first = ChangedFile(path="app/aaa.py", status="modified")
    ctx = replace(ctx, changed_files=(first, *ctx.changed_files))
    bare = replace(build_material(ctx, _triaged()), removals=())
    room = plan_chunks(bare, 10**7).chunks[0].size + 700
    (chunk,) = _parts(ctx, limit=room).chunks
    assert f"-\t{CHECK}" in render(chunk.parts, DIGEST_DELIMITER)


@pytest.mark.parametrize(
    "head",
    [f"{HEAD}{chr(10) * 20_000}", f"{HEAD}{'a = 1' + chr(10):s}" * 1],
    ids=["twenty-thousand-blank-lines", "control"],
)
def test_no_size_of_a_file_hides_a_removal(tmp_path: Path, head: str) -> None:
    assert f"-\t{CHECK}" in _shown(_ctx(tmp_path, head))


def test_lines_whose_place_is_not_known_stand_first_and_say_so(tmp_path: Path) -> None:
    shown = _shown(_ctx(tmp_path, HEAD + "\n" * 20_000))
    assert shown[0] == "[removed lines whose place is not known]"
    assert shown[1] == f"-\t{CHECK}"
    assert shown[3] == "1\tdef remove(user, name):"


# ------------------------------------------------------------------ deleted and emptied files


def _deleted(tmp_path: Path, base: str | bytes | None = BASE, **kwargs: object) -> ReviewContext:
    change = ChangedFile(path=PATH, status="removed")
    ctx = _ctx(tmp_path, "", base, change=change, **kwargs)  # type: ignore[arg-type]
    (tmp_path / "head" / PATH).unlink()
    return ctx


def test_a_deleted_file_is_named_with_what_it_held(tmp_path: Path) -> None:
    ctx = _deleted(tmp_path)
    shown = _shown(ctx)
    assert shown[0] == "[the pull request deleted this file]"
    assert f"-\t{CHECK}" in shown
    assert not [line for line in shown if line[:1].isdigit()]
    assert _held_back(ctx) == ()


def test_an_emptied_file_is_named_with_what_it_held(tmp_path: Path) -> None:
    shown = _shown(_ctx(tmp_path, ""))
    assert shown[0] == "[the pull request left this file empty]"
    assert f"-\t{CHECK}" in shown


def test_a_run_about_a_deleted_file_alone_is_sent_and_has_no_lines_to_cite(tmp_path: Path) -> None:
    ctx, triaged = _deleted(tmp_path), _triaged()
    llm = FakeLLM([_claim((2, 2), CHECK.strip())])
    result = verify(ctx, triaged, ELIGIBLE, llm)
    assert result.obtained
    assert result.envelopes[0].given_material == []
    assert result.dropped_net_new == 1
    assert result.not_sent == ()


def test_a_deleted_file_off_the_production_surface_is_not_shown(tmp_path: Path) -> None:
    manifest = Manifest.model_validate({"surfaces": [{"pattern": "app/**", "surface": "test"}]})
    material = build_material(_deleted(tmp_path, manifest=manifest), _triaged())
    assert material.removals == ()


def test_a_deleted_file_on_a_secret_path_is_named_and_never_read(tmp_path: Path) -> None:
    manifest = Manifest.model_validate({"secret_paths": [PATH]})
    ctx = _deleted(tmp_path, manifest=manifest)
    assert _shown(ctx) == [
        "[the pull request deleted this file]",
        "[lines the pull request removed from this file are not shown]",
    ]
    assert _held_back(ctx) == (PATH,)


def test_a_path_listed_as_removed_and_as_added_is_compared_with_its_old_version(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    both = (ChangedFile(path=PATH, status="removed"), ChangedFile(path=PATH, status="added"))
    ctx = replace(ctx, changed_files=both)
    assert f"-\t{CHECK}" in _shown(ctx)


def test_an_old_version_that_cannot_be_read_is_said_to_be_unknown(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, base=None)
    assert _shown(ctx)[-1] == "[lines the pull request removed from this file are not shown]"
    assert _held_back(ctx) == (PATH,)


# ------------------------------------------------------------------ what looks like a secret

SECRETS = {
    "a password": "PASSWORD = 'hunter2-prod'",
    "a password with a type": "password: str = 'hunter2-prod'",
    "a password in a mapping": "db = {'password': 'hunter2-prod'}",
    "a password by keyword": "connect(user='a', passwd='hunter2-prod')",
    "a password it is compared with": "ok = given_token == 'hunter2-prod'",
    "a key": "API_KEY = 'hunter2-prod'",
    "a key in one word": "secretKey = 'hunter2-prod'",
    "a formatted secret": "CLIENT_SECRET = f'hunter2-prod'",
    "an address": "db = 'postgres://admin:hunter2-prod@db/x'",
    "an address without a user": "db = 'redis://:hunter2-prod@db/0'",
    "a value on the next line": "TOKEN = 'abc' \\\n    'hunter2-prod'",
}


@pytest.mark.parametrize("line", list(SECRETS.values()), ids=list(SECRETS))
def test_a_removed_run_that_looks_like_it_holds_a_secret_is_held_back(
    tmp_path: Path, line: str
) -> None:
    """The scan of the merge base found nothing here."""
    base = BASE.replace("\n\n\ndef show", f"\n{line}\n\ndef show")
    ctx = _ctx(tmp_path, HEAD, base)
    llm = FakeLLM([Verdict()])
    result = verify(ctx, _triaged(), ELIGIBLE, llm)
    text = llm.requests[0].input_text
    assert "hunter2-prod" not in text
    assert f"-\t{CHECK}" in text, "the other run is shown"
    assert result.not_sent == (HELD_BACK,)


@pytest.mark.parametrize(
    "line", ["password: hunter2-prod", "API_KEY=hunter2-prod", "url: ftp://a:hunter2-prod@h/x"]
)
def test_outside_python_a_value_needs_no_quotes(tmp_path: Path, line: str) -> None:
    old = f"a: 1\n{line}\nb: 2\n"
    for side, text in (("head", "a: 1\nb: 2\n"), ("base", old)):
        (tmp_path / side / "app").mkdir(parents=True)
        (tmp_path / side / "app/conf.yaml").write_text(text, encoding="utf-8")
    ctx = replace(
        _ctx(tmp_path), changed_files=(ChangedFile(path="app/conf.yaml", status="modified"),)
    )
    assert _shown(ctx) == [
        "1\ta: 1",
        "2\tb: 2",
        ONE_MORE,
    ]


@pytest.mark.parametrize(
    "line",
    [
        "    if not check_password(user, given):",
        "    token = request.headers.get(name)",
        "    for key in keys:",
        "    monkey = 'a'",
        "    require(user, 'admin')",
        "    # the password is checked below",
    ],
)
def test_a_guard_that_only_names_a_secret_is_shown(tmp_path: Path, line: str) -> None:
    base = BASE.replace(CHECK, line)
    assert f"-\t{line}" in _shown(_ctx(tmp_path, HEAD, base))


# ------------------------------------------------------------------ a path that needs approval


@pytest.mark.parametrize("old_name", [False, True], ids=["its-path", "its-old-name"])
def test_on_a_path_that_needs_approval_a_removal_not_shown_in_full_is_missing_analysis(
    tmp_path: Path, old_name: bool
) -> None:
    pattern = "app/old.py" if old_name else PATH
    manifest = Manifest.model_validate({"human_approval_paths": [pattern]})
    change = ChangedFile(path=PATH, status="renamed", previous_path="app/old.py")
    ctx = _ctx(tmp_path, change=change, base_path="app/old.py", manifest=manifest)
    unknown = verify(ctx, _triaged(None), ELIGIBLE, FakeLLM([Verdict()]))
    assert not unknown.obtained
    assert unknown.not_sent == (HELD_BACK,)
    assert verify(ctx, _triaged(), ELIGIBLE, FakeLLM([Verdict()])).obtained


# ------------------------------------------------------------------ what looks like a line end


def test_no_character_of_the_data_starts_a_line_the_input_did_not(tmp_path: Path) -> None:
    trick = "a = 1  # x{}-\t" + CHECK
    for mark in "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
        ctx = _ctx(tmp_path, trick.format(mark) + "\n", "a = 1\n")
        (chunk,) = _parts(ctx).chunks
        text = render(chunk.parts, DIGEST_DELIMITER)
        assert text.splitlines() == text.split("\n")[:-1], ascii(mark)
        assert ascii(mark)[1:-1] in text


def test_a_claim_may_quote_a_line_as_the_input_showed_it(tmp_path: Path) -> None:
    head = HEAD.replace("store.delete(name)", "store.delete(name)  # \u2028")
    ctx, triaged = _ctx(tmp_path, head), _triaged()
    for quote in ("store.delete(name)  # \\u2028", "store.delete(name)  # \u2028"):
        verified = verify(ctx, triaged, ELIGIBLE, FakeLLM([_claim((2, 2), quote)]))
        result = corroborate(ctx, triaged, verified, FakeLLM([]), eligibility=ELIGIBLE)
        assert len(result.net_new) == 1, quote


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
        (_claim((2, 2), CHECK.strip()), None),
        (_claim((1, 1), CHECK.strip(), "require_admin"), None),
        (_claim((1, 1), CHECK.strip(), "\uff52equire_admin"), None),
        (_claim((6, 6), "limit=10", "show"), None),
        (_claim((2, 2), CHECK.strip(), "show"), None),
        (_claim((5, 5), CHECK.strip()), "quote-not-found"),
        (_claim((2, 2), "require_login(user)"), "quote-not-found"),
        (_claim((2, 2), CHECK.strip(), "nobody"), "symbol-not-found"),
        (_claim((2, 2), "store.delete(name)", "show"), "symbol-not-found"),
        (_claim((2, 9), "store.delete(name)"), "outside-given-material"),
    ],
    ids=[
        "the-line-that-runs-without-it",
        "the-loosened-line",
        "the-removed-line-at-its-place",
        "the-removed-line-from-the-line-above-it",
        "a-name-in-other-letters",
        "the-old-form-of-a-loosened-line",
        "the-removed-line-and-a-function-further-away",
        "the-removed-line-at-another-place",
        "a-line-that-was-never-there",
        "a-name-that-is-not-in-the-file",
        "another-function",
        "lines-the-head-does-not-have",
    ],
)
def test_a_claim_about_a_removal_is_grounded_at_its_place(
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
    assert "you may quote the removed line, without its mark" in SYSTEM_PROMPT
    assert "A line in square brackets" in SYSTEM_PROMPT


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
