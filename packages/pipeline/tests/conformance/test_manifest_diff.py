"""The closed-table comparator for a changed security-arch.yaml."""

from __future__ import annotations

import copy
import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from crossguard_contracts import (
    Agent,
    AgentProfile,
    ArchRule,
    AutoDismiss,
    Finding,
    FindingKind,
    Gate,
    Manifest,
    McpServer,
    Proof,
    Routes,
    SizeLimits,
    TrustAnchors,
)
from crossguard_pipeline.conformance import (
    HANDLED_FIELDS,
    MANIFEST_PATH,
    ManifestChange,
    ManifestDirection,
    compare_manifest_sources,
    compare_manifests,
    load_manifest,
    parse_manifest,
)
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST, FIXTURE_DIR, load_webhook

T = ManifestDirection.TIGHTENED
L = ManifestDirection.LOOSENED

Doc = dict[str, Any]


def _base_doc() -> Doc:
    return cast("Doc", yaml.safe_load(EXAMPLE_MANIFEST.read_text(encoding="utf-8")))


def _yaml(doc: Doc) -> bytes:
    return yaml.safe_dump(doc, sort_keys=False).encode("utf-8")


def _variant(mutate: Callable[[Doc], None]) -> bytes:
    doc = copy.deepcopy(_base_doc())
    mutate(doc)
    return _yaml(doc)


def _changes(mutate: Callable[[Doc], None]) -> list[tuple[str, ManifestDirection, str]]:
    found = compare_manifest_sources(_yaml(_base_doc()), _variant(mutate))
    return [(c.field_path, c.direction, c.key) for c in found]


def _profile(doc: Doc) -> Doc:
    return cast("Doc", doc["agent"]["profiles"]["default"])


def _server(doc: Doc) -> Doc:
    return cast("Doc", _profile(doc)["mcp_servers"][0])


def _rule(doc: Doc, rule_id: str) -> Doc:
    return next(r for r in doc["rules"] if r["id"] == rule_id)


CASES: list[tuple[str, Callable[[Doc], None], list[tuple[str, ManifestDirection, str]]]] = [
    (
        "add sensitive path",
        lambda d: d["sensitive_paths"].append("app/billing/**"),
        [("sensitive_paths", T, "")],
    ),
    (
        "remove sensitive path",
        lambda d: d["sensitive_paths"].pop(),
        [("sensitive_paths", L, "")],
    ),
    (
        "reorder sensitive paths",
        lambda d: d["sensitive_paths"].reverse(),
        [],
    ),
    (
        "remove an allowed tool",
        lambda d: _profile(d)["allowed_tools"].remove("Bash"),
        [("agent.profiles.*.allowed_tools", T, "default")],
    ),
    (
        "add an allowed tool",
        lambda d: _profile(d)["allowed_tools"].append("WebFetch"),
        [("agent.profiles.*.allowed_tools", L, "default")],
    ),
    (
        "add a protected branch",
        lambda d: _profile(d)["protected_branches"].append("release"),
        [("agent.profiles.*.protected_branches", T, "default")],
    ),
    (
        "shadow to enforce",
        lambda d: d["gate"].update(mode="enforce"),
        [("gate.mode", T, "")],
    ),
    (
        "rule advise to block",
        lambda d: _rule(d, "no-raw-sql").update(enforce="block"),
        [("rules.*.enforce", T, "no-raw-sql")],
    ),
    (
        "rule block to advise",
        lambda d: _rule(d, "tenant-isolation").update(enforce="advise"),
        [("rules.*.enforce", L, "tenant-isolation")],
    ),
    (
        "rule description",
        lambda d: _rule(d, "tenant-isolation").update(description="Anything."),
        [("rules.*.description", L, "tenant-isolation")],
    ),
    (
        "rule removed",
        lambda d: d["rules"].pop(),
        [("rules.*", L, "no-raw-sql")],
    ),
    (
        "raise max_file_bytes",
        lambda d: d["gate"].update(limits={"max_file_bytes": 2_000_000}),
        [("gate.limits.max_file_bytes", L, "")],
    ),
    (
        "lower max_file_bytes",
        lambda d: d["gate"].update(limits={"max_file_bytes": 10}),
        [("gate.limits.max_file_bytes", T, "")],
    ),
    (
        "route rule changed",
        lambda d: d["routes"]["rules"].pop(),
        [("routes.rules", L, "")],
    ),
    (
        "escalation triggers narrowed",
        lambda d: d["gate"].update(escalation_triggers=["sensitive_path"]),
        [("gate.escalation_triggers", L, "")],
    ),
    (
        "add auto_dismiss check",
        lambda d: d["gate"]["auto_dismiss"].update(low=["c1", "c3"]),
        [("gate.auto_dismiss.low", T, "")],
    ),
    (
        "add waiver approver",
        lambda d: d["gate"]["waiver_approvers"].append(2002),
        [("gate.waiver_approvers", L, "")],
    ),
    (
        "remove trusted sanitizer",
        lambda d: d["trust_anchors"].update(trusted_sanitizers=[]),
        [("trust_anchors.trusted_sanitizers", T, "")],
    ),
    (
        "remove auth dependency",
        lambda d: d["trust_anchors"]["auth_dependencies"].pop(),
        [("trust_anchors.auth_dependencies", L, "")],
    ),
    (
        "remove a profile",
        lambda d: d["agent"].update(profiles={}),
        [("agent.profiles.*", T, "default")],
    ),
    (
        "remove an MCP server",
        lambda d: _profile(d).update(mcp_servers=[]),
        [("agent.profiles.*.mcp_servers.*", T, "default/issues")],
    ),
    (
        "duplicate MCP server names",
        lambda d: _profile(d)["mcp_servers"].append(copy.deepcopy(_server(d))),
        [("agent.profiles.*.mcp_servers", L, "default")],
    ),
    (
        "drop an MCP tool",
        lambda d: _server(d).update(tools={}),
        [("agent.profiles.*.mcp_servers.*.tools", T, "default/issues")],
    ),
    (
        "repin an MCP tool",
        lambda d: _server(d).update(tools={"view_issue": "2" * 64}),
        [("agent.profiles.*.mcp_servers.*.tools", L, "default/issues")],
    ),
    (
        "change an MCP image digest",
        lambda d: _server(d).update(image_digest="sha256:" + "f" * 64),
        [("agent.profiles.*.mcp_servers.*.image_digest", L, "default/issues")],
    ),
    (
        "make a mount writable",
        lambda d: _server(d)["mounts"][0].update(read_only=False),
        [("agent.profiles.*.mcp_servers.*.mounts", L, "default/issues")],
    ),
    (
        "remove MCP egress",
        lambda d: _server(d).update(egress=[]),
        [("agent.profiles.*.mcp_servers.*.egress", T, "default/issues")],
    ),
    (
        "mark an MCP tool as one that asks first",
        lambda d: _server(d).update(asks_first=["view_issue"]),
        [("agent.profiles.*.mcp_servers.*.asks_first", T, "default/issues")],
    ),
    (
        "add a production surface rule",
        lambda d: d["surfaces"].append({"pattern": "tests/fixtures/**", "surface": "production"}),
        [("surfaces", T, "")],
    ),
    (
        "remove a non-production surface rule",
        lambda d: d["surfaces"].pop(0),
        [("surfaces", T, "")],
    ),
    (
        "add a non-production surface rule",
        lambda d: d["surfaces"].append({"pattern": "app/**", "surface": "test"}),
        [("surfaces", L, "")],
    ),
    (
        "reorder surface rules",
        lambda d: d["surfaces"].reverse(),
        [("surfaces", L, "")],
    ),
]


@pytest.mark.parametrize(("mutate", "expected"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_each_field_is_classed(
    mutate: Callable[[Doc], None], expected: list[tuple[str, ManifestDirection, str]]
) -> None:
    assert _changes(mutate) == expected


def test_unparsable_or_removed_head_is_loosening() -> None:
    base = _yaml(_base_doc())
    document = (ManifestChange("document", L),)
    assert compare_manifest_sources(base, b"gate: [\n") == document
    assert compare_manifest_sources(base, None) == document
    assert compare_manifest_sources(base, b"\xff\xfe") == document
    assert compare_manifest_sources(base, b"gate: {mode: sometimes}\n") == document


def test_a_missing_base_compares_against_the_defaults() -> None:
    head = b"sensitive_paths: [app/**]\n"
    assert compare_manifest_sources(None, head) == (ManifestChange("sensitive_paths", T),)
    assert compare_manifest_sources(b"{}\n", head) == (ManifestChange("sensitive_paths", T),)


NOT_A_MANIFEST = {
    "not yaml": b"gate: [\n",
    "not utf-8": b"\xff\xfe",
    "empty": b"",
    "a comment": b"# nothing yet\n",
    "a misspelt key": b"protected_flies: []\nsensitive_paths: [app/**]\n",
    "a wrong value": b"gate: {mode: sometimes}\n",
}


@pytest.mark.parametrize("name", list(NOT_A_MANIFEST))
def test_a_base_that_is_there_and_is_no_manifest_is_one_loosening(name: str) -> None:
    """What the base meant cannot be told, so neither can what the head takes away."""
    base = NOT_A_MANIFEST[name]
    for head in (b"sensitive_paths: [app/**]\n", b"{}\n", base, None):
        assert compare_manifest_sources(base, head) == (ManifestChange("document", L),)


def test_a_repair_of_an_invalid_base_that_also_loosens_is_for_a_person(tmp_path: Path) -> None:
    """The default branch has repaired the misspelt key already. The pull request
    repairs it in the same way and drops a protected path, which merges cleanly."""
    text = _yaml(_base_doc())
    base, head = _checkouts(tmp_path, _variant(lambda d: d.update(protected_files=[])))
    (base / MANIFEST_PATH).write_bytes(text + b"protected_flies: []\n")
    changed = (ChangedFile(path=MANIFEST_PATH, status="modified"),)
    findings = manifest_checks(_ctx(base, head, changed))
    assert _manifest_findings(findings) == [(FindingKind.MANIFEST_LOOSENED, "manifest.document")]


def test_changes_are_sorted_and_unique() -> None:
    def mutate(d: Doc) -> None:
        d["gate"].update(mode="enforce")
        d["sensitive_paths"].pop()
        _profile(d)["allowed_tools"].remove("Bash")

    found = compare_manifest_sources(_yaml(_base_doc()), _variant(mutate))
    keys = [(c.field_path, c.key) for c in found]
    assert keys == sorted(keys)
    assert len(set(keys)) == len(keys)


def test_handled_fields_cover_every_model_field() -> None:
    models = {
        "Manifest": Manifest,
        "Gate": Gate,
        "Agent": Agent,
        "AgentProfile": AgentProfile,
        "McpServer": McpServer,
        "ArchRule": ArchRule,
        "AutoDismiss": AutoDismiss,
        "TrustAnchors": TrustAnchors,
        "SizeLimits": SizeLimits,
        "Proof": Proof,
        "Routes": Routes,
    }
    assert set(HANDLED_FIELDS) == set(models)
    for name, model in models.items():
        assert HANDLED_FIELDS[name] == frozenset(model.model_fields), name


def test_compare_manifests_on_models() -> None:
    base = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    assert compare_manifests(base, base) == ()
    assert compare_manifests(Manifest(), Manifest()) == ()


_MANIFEST_KINDS = frozenset({FindingKind.MANIFEST_LOOSENED, FindingKind.MANIFEST_TIGHTENED})


def _manifest_findings(findings: tuple[Finding, ...]) -> list[tuple[FindingKind, str]]:
    """The manifest-comparison findings only; other checks may add their own."""
    return [(f.kind, f.rule_id) for f in findings if f.kind in _MANIFEST_KINDS]


def _checkouts(tmp_path: Path, head_text: bytes) -> tuple[Path, Path]:
    base = tmp_path / "base"
    head = tmp_path / "head"
    for root in (base, head):
        root.mkdir(parents=True)
        (root / "pyproject.toml").write_text("[project]\nname = 'x'\n", encoding="utf-8")
    (base / MANIFEST_PATH).write_bytes(_yaml(_base_doc()))
    (head / MANIFEST_PATH).write_bytes(head_text)
    return base, head


def _ctx(base: Path, head: Path, changed: tuple[ChangedFile, ...]) -> ReviewContext:
    judging = Manifest.from_yaml(EXAMPLE_MANIFEST.read_text(encoding="utf-8"))
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=judging,
        head_dir=head,
        merge_base_dir=base,
        default_branch_dir=base,
        changed_files=changed,
    )


def test_manifest_checks_on_a_loosening_and_a_tightening_pull_request(tmp_path: Path) -> None:
    def loosen(d: Doc) -> None:
        d["protected_files"] = []
        d["agent"]["profiles"]["EVILPROFILE"] = {"allowed_tools": ["Bash"]}

    base, head = _checkouts(tmp_path / "loose", _variant(loosen))
    changed = (
        ChangedFile(path=MANIFEST_PATH, status="modified"),
        ChangedFile(path="pyproject.toml", status="modified"),
    )
    findings = manifest_checks(_ctx(base, head, changed))
    by_kind = {(f.kind, f.rule_id) for f in findings}
    assert (FindingKind.MANIFEST_LOOSENED, "manifest.protected_files") in by_kind
    assert (FindingKind.MANIFEST_LOOSENED, "manifest.agent.profiles.*") in by_kind
    assert (
        FindingKind.PROTECTED_FILE_CHANGED,
        "protected-file:pyproject.toml",
    ) in by_kind, "the default-branch manifest judges, not the pull request's"
    for finding in findings:
        assert "EVILPROFILE" not in finding.model_dump_json()
    loosened = [f for f in findings if f.kind is FindingKind.MANIFEST_LOOSENED]
    assert all(f.file == MANIFEST_PATH for f in loosened)

    base, head = _checkouts(
        tmp_path / "tight", _variant(lambda d: d["sensitive_paths"].append("app/x/**"))
    )
    findings = manifest_checks(_ctx(base, head, changed[:1]))
    assert _manifest_findings(findings) == [
        (FindingKind.MANIFEST_TIGHTENED, "manifest.sensitive_paths")
    ]


def test_manifest_checks_on_a_removed_or_unreadable_manifest(tmp_path: Path) -> None:
    base, head = _checkouts(tmp_path / "removed", b"")
    (head / MANIFEST_PATH).unlink()
    removed = (ChangedFile(path=MANIFEST_PATH, status="removed"),)
    findings = manifest_checks(_ctx(base, head, removed))
    assert _manifest_findings(findings) == [(FindingKind.MANIFEST_LOOSENED, "manifest.document")]

    base, head = _checkouts(tmp_path / "link", b"")
    (head / MANIFEST_PATH).unlink()
    (head / MANIFEST_PATH).symlink_to(base / MANIFEST_PATH)
    modified = (ChangedFile(path=MANIFEST_PATH, status="modified"),)
    findings = manifest_checks(_ctx(base, head, modified))
    assert _manifest_findings(findings) == [(FindingKind.MANIFEST_LOOSENED, "manifest.document")]

    no_head = dataclasses.replace(_ctx(base, head, modified), head_dir=None)
    assert _manifest_findings(manifest_checks(no_head)) == [
        (FindingKind.MANIFEST_LOOSENED, "manifest.document")
    ]


def test_a_merge_base_without_the_manifest_that_the_default_branch_has(tmp_path: Path) -> None:
    """Both sides renamed ``security-arch.yml``, and the pull request drops a protected path on the
    way. Git merges that without a conflict, and against the defaults it looks tightened."""
    base, head = _checkouts(tmp_path / "x", _variant(lambda d: d.update(protected_files=[])))
    (base / MANIFEST_PATH).rename(base / "security-arch.yml")
    renamed = (
        ChangedFile(path=MANIFEST_PATH, status="renamed", previous_path="security-arch.yml"),
    )
    ctx = _ctx(base, head, renamed)
    person = [(FindingKind.MANIFEST_LOOSENED, "manifest.document")]
    assert _manifest_findings(manifest_checks(ctx)) == person
    added = (ChangedFile(path=MANIFEST_PATH, status="added"),)
    assert _manifest_findings(manifest_checks(dataclasses.replace(ctx, changed_files=added))) == (
        person
    )

    # The first manifest of a project: there is none to lose anything of.
    first = dataclasses.replace(ctx, manifest=None, changed_files=added)
    found = _manifest_findings(manifest_checks(first))
    assert found and (FindingKind.MANIFEST_LOOSENED, "manifest.document") not in found


# --- routes.public (D-27) -----------------------------------------------------


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        ("[/health]", "[/health, /docs]", [("routes.public", L)]),
        ("[/health]", "[/**]", [("routes.public", L)]),
        ("[/health, /docs]", "[/health]", [("routes.public", T)]),
        ("[/health, /docs]", "[/docs, /health]", []),
    ],
    ids=["added", "changed", "removed", "reordered"],
)
def test_public_routes_are_compared_as_a_set(
    before: str, after: str, expected: list[tuple[str, ManifestDirection]]
) -> None:
    found = compare_manifest_sources(
        f"routes: {{public: {before}}}\n".encode(), f"routes: {{public: {after}}}\n".encode()
    )
    assert [(c.field_path, c.direction) for c in found] == expected


# --- the bounded reader (D-39) ------------------------------------------------

DOCUMENT_ONLY = (ManifestChange("document", L),)


@pytest.mark.parametrize("text", [b"a: !!bool nope\n", b"version: !!timestamp nope\n"])
def test_a_tagged_scalar_yaml_cannot_build_is_one_loosening(tmp_path: Path, text: bytes) -> None:
    assert compare_manifest_sources(None, text) == DOCUMENT_ONLY
    base, head = _checkouts(tmp_path, text)
    changed = (ChangedFile(path=MANIFEST_PATH, status="modified"),)
    findings = manifest_checks(_ctx(base, head, changed))
    assert _manifest_findings(findings) == [(FindingKind.MANIFEST_LOOSENED, "manifest.document")]


LEVELS = 60
NESTED = "x: &x aaaaaaaaaa\nl0: &l0 [*x, *x]\n" + "".join(
    f"l{i}: &l{i} [*l{i - 1}, *l{i - 1}]\n" for i in range(1, LEVELS)
)
LAST = f"*l{LEVELS - 1}"
RUNAWAYS = {
    "gate-mode": f"{NESTED}gate: {{mode: {LAST}}}\n",
    "surface": f"{NESTED}surfaces: [{{pattern: a, surface: {LAST}}}]\n",
    "escalation-trigger": f"{NESTED}gate: {{escalation_triggers: [{LAST}]}}\n",
    "enforce": f"{NESTED}rules: [{{id: a, description: b, enforce: {LAST}}}]\n",
    "one-long-text-many-times": (
        f"x: &s {'a' * 40_000}\ngate: {{mode: [{', '.join(['*s'] * 40_000)}]}}\n"
    ),
    "contains-itself": "a: &a [*a]\n",
}


@pytest.mark.parametrize("text", list(RUNAWAYS.values()), ids=list(RUNAWAYS))
def test_a_document_too_large_once_written_out_is_never_validated(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    validated: list[object] = []

    def record(value: object) -> Manifest:
        validated.append(value)
        raise AssertionError("validated a document over the bound")

    monkeypatch.setattr(Manifest, "model_validate", record)
    assert compare_manifest_sources(None, text.encode()) == DOCUMENT_ONLY
    assert parse_manifest(text.encode()) is None
    assert validated == []


def test_the_bounded_reader_gives_what_the_contract_reader_gives() -> None:
    texts = [p.read_text(encoding="utf-8") for p in (FIXTURE_DIR / "manifests").glob("*.yaml")]
    assert texts
    texts += ["protected_files: &p [a, b]\nsensitive_paths: *p\n", "{}\n"]
    for text in texts:
        expected = Manifest.from_yaml(text)
        assert load_manifest(text.encode()) == expected
        assert parse_manifest(text.encode()) == expected
    with pytest.raises(ValueError):
        Manifest.from_yaml("")
    with pytest.raises(ValueError):
        load_manifest(b"")
    assert parse_manifest(b"") is None


def _asking(tools: str, asks_first: str) -> Callable[[Doc], None]:
    def mutate(doc: Doc) -> None:
        pinned = {name: "1" * 64 for name in tools.split()}
        _server(doc).update(tools=pinned, asks_first=asks_first.split())

    return mutate


@pytest.mark.parametrize(
    ("base", "head", "expected"),
    [
        (("click look", "click"), ("click look", ""), [("asks_first", L)]),
        (("click look", "click"), ("click look", "look"), [("asks_first", L)]),
        (("click look", "click"), ("click look", "look click"), [("asks_first", T)]),
        (("click type", "click type"), ("click type", "type click"), []),
        (("click look", "click"), ("look", ""), [("tools", T)]),
        (("click type", "click type"), ("type", ""), [("asks_first", L), ("tools", T)]),
        (("look", ""), ("click look", ""), [("tools", L)]),
    ],
)
def test_a_tool_that_no_longer_asks_is_loosening(
    base: tuple[str, str],
    head: tuple[str, str],
    expected: list[tuple[str, ManifestDirection]],
) -> None:
    found = compare_manifest_sources(_variant(_asking(*base)), _variant(_asking(*head)))
    prefix = "agent.profiles.*.mcp_servers.*."
    assert [(c.field_path.removeprefix(prefix), c.direction) for c in found] == expected
