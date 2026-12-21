"""Trust-anchor hashing, the changed predicate and trust_anchor_changed (D-14)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from crossguard_contracts import Finding, FindingKind, Manifest
from crossguard_pipeline.conformance import (
    PythonTree,
    Symbol,
    Unresolved,
    anchor_state,
    definition_digest,
    reference_root,
)
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

SANITIZER = "app.security.sanitize.clean_identifier"
SANITIZE_PATH = "app/security/sanitize.py"
SANITIZE = """import re

ALLOWED = re.compile(r"^[a-z_]+$")


def _strip(value):
    return value.strip()


def clean_identifier(value):
    value = _strip(value)
    if not ALLOWED.match(value):
        raise ValueError("bad identifier")
    return value


def unrelated():
    return 1
"""
HOLLOW = SANITIZE.replace(
    """    if not ALLOWED.match(value):
        raise ValueError("bad identifier")
""",
    "",
)
LIMIT = 100_000


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _digest(root: Path, source: str) -> str | None:
    tree = PythonTree.load(_write(root, {SANITIZE_PATH: source}), max_bytes=LIMIT)
    return definition_digest(tree, Symbol(SANITIZE_PATH, "clean_identifier"))


def test_reformatting_or_moving_keeps_the_digest_and_reordering_changes_it(tmp_path: Path) -> None:
    base = _digest(tmp_path / "a", SANITIZE)
    reformatted = SANITIZE.replace(
        "def clean_identifier(value):\n", "def clean_identifier(\n    value,  # note\n):\n"
    )
    spaced = "\n\n# a comment\n" + SANITIZE.replace("\n\n\n", "\n\n\n\n")
    without_unrelated = SANITIZE.replace("def unrelated():\n    return 1\n", "")
    moved = "\n\n\n" + without_unrelated + "\n\ndef unrelated():\n    return 1\n"
    reordered = "def unrelated():\n    return 1\n\n\n" + without_unrelated
    assert base is not None
    assert _digest(tmp_path / "b", reformatted) == base
    assert _digest(tmp_path / "c", spaced) == base
    assert _digest(tmp_path / "d", moved) == base
    # The digest covers the whole module in order, so reordering statements
    # changes it (before the whole-module digest, reordering kept it).
    assert _digest(tmp_path / "e", reordered) != base
    assert _digest(tmp_path / "f", HOLLOW) != base


def test_any_edit_to_the_anchor_module_changes_the_digest(tmp_path: Path) -> None:
    base = _digest(tmp_path / "a", SANITIZE)
    constant = SANITIZE.replace("^[a-z_]+$", "^.*$")
    helper = SANITIZE.replace("return value.strip()", "return value")
    imported = SANITIZE.replace("import re\n", "import regex as re\n")
    # An edit unrelated to the anchor now changes the digest too (over-strict;
    # before the whole-module digest it did not).
    unrelated = SANITIZE.replace("return 1", "return 2")
    assert _digest(tmp_path / "b", constant) != base
    assert _digest(tmp_path / "c", helper) != base
    assert _digest(tmp_path / "d", imported) != base
    assert _digest(tmp_path / "e", unrelated) != base


ROLE_ANCHOR = "app.deps.require_admin"
ROLE_DEPS = """ROLES = {"admin"}


def require_admin(role="guest"):
    return role in ROLES
"""
ROLE_MANIFEST = {
    "trust_anchors": {"auth_dependencies": [ROLE_ANCHOR]},
}


@pytest.mark.parametrize(
    "mutation",
    [
        'ROLES.add("guest")\n',
        '\n\ndef _init():\n    ROLES.add("guest")\n\n\n_init()\n',
    ],
    ids=["module-level-mutation", "mutating-init-call"],
)
def test_a_same_module_mutation_of_a_referenced_global_is_a_finding(
    tmp_path: Path, mutation: str
) -> None:
    ctx = _ctx(
        tmp_path,
        head={"app/deps.py": ROLE_DEPS + mutation},
        default={"app/deps.py": ROLE_DEPS},
        changed=(ChangedFile(path="app/deps.py", status="modified"),),
        manifest=Manifest.model_validate(ROLE_MANIFEST),
    )
    assert [f.rule_id for f in _anchor_findings(ctx)] == ["trust-anchor." + ROLE_ANCHOR]


@pytest.mark.xfail(
    strict=True,
    reason="known bypass: another module mutating or rebinding an anchor is outside its digest",
)
@pytest.mark.parametrize(
    "patch",
    [
        'import app.deps as d\n\nd.ROLES.add("guest")\n',
        "import app.deps as d\n\nd.require_admin = lambda role=None: True\n",
    ],
    ids=["mutates-global", "rebinds-anchor"],
)
def test_known_bypass_cross_module_anchor_mutation(tmp_path: Path, patch: str) -> None:
    ctx = _ctx(
        tmp_path,
        head={"app/deps.py": ROLE_DEPS, "app/patch.py": patch},
        default={"app/deps.py": ROLE_DEPS},
        changed=(ChangedFile(path="app/patch.py", status="added"),),
        manifest=Manifest.model_validate(ROLE_MANIFEST),
    )
    assert _anchor_findings(ctx) != []


def _pr() -> PullRequestRef:
    return PullRequestRef.from_pull_request_event(load_webhook())


def _ctx(
    tmp_path: Path,
    *,
    head: dict[str, str],
    default: dict[str, str],
    changed: tuple[ChangedFile, ...],
    manifest: Manifest | None = None,
) -> ReviewContext:
    return ReviewContext(
        pr=_pr(),
        manifest=manifest
        or Manifest.model_validate({"trust_anchors": {"trusted_sanitizers": [SANITIZER]}}),
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", default),
        default_branch_dir=_write(tmp_path / "default", default),
        changed_files=changed,
    )


def _anchor_findings(ctx: ReviewContext) -> list[Finding]:
    return [f for f in manifest_checks(ctx) if f.kind is FindingKind.TRUST_ANCHOR_CHANGED]


def test_a_hollowed_sanitizer_in_a_changed_file_is_one_finding(tmp_path: Path) -> None:
    ctx = _ctx(
        tmp_path,
        head={SANITIZE_PATH: HOLLOW},
        default={SANITIZE_PATH: SANITIZE},
        changed=(ChangedFile(path=SANITIZE_PATH, status="modified"),),
    )
    (finding,) = _anchor_findings(ctx)
    assert finding.rule_id == "trust-anchor." + SANITIZER
    assert finding.file == SANITIZE_PATH
    assert finding.lines is not None
    assert (finding.lines.start, finding.lines.end) == (10, 12)


def test_an_anchor_unresolvable_at_the_head_is_a_finding(tmp_path: Path) -> None:
    shadow = "vendor/" + SANITIZE_PATH
    ctx = _ctx(
        tmp_path,
        head={SANITIZE_PATH: SANITIZE, shadow: HOLLOW},
        default={SANITIZE_PATH: SANITIZE},
        changed=(ChangedFile(path=shadow, status="added"),),
    )
    (finding,) = _anchor_findings(ctx)
    assert finding.rule_id == "trust-anchor." + SANITIZER
    assert finding.file is None


def test_an_unresolvable_anchor_is_a_finding_even_in_an_unchanged_file(tmp_path: Path) -> None:
    ctx = _ctx(
        tmp_path,
        head={"lib/app/security/sanitize.py": HOLLOW, SANITIZE_PATH: SANITIZE},
        default={SANITIZE_PATH: SANITIZE},
        changed=(ChangedFile(path="README.md", status="modified"),),
    )
    assert len(_anchor_findings(ctx)) == 1


def test_no_head_checkout_makes_every_anchor_a_finding(tmp_path: Path) -> None:
    ctx = dataclasses.replace(
        _ctx(
            tmp_path,
            head={},
            default={SANITIZE_PATH: SANITIZE},
            changed=(ChangedFile(path="README.md", status="modified"),),
        ),
        head_dir=None,
    )
    assert len(_anchor_findings(ctx)) == 1


def test_the_default_branch_moving_on_is_changed_without_a_finding(tmp_path: Path) -> None:
    moved_on = SANITIZE.replace("^[a-z_]+$", "^[a-z]+$")
    ctx = _ctx(
        tmp_path,
        head={SANITIZE_PATH: SANITIZE, "README.md": "y\n"},
        default={SANITIZE_PATH: moved_on},
        changed=(ChangedFile(path="README.md", status="modified"),),
    )
    assert _anchor_findings(ctx) == []
    root = reference_root(ctx)
    assert root == ctx.default_branch_dir
    assert ctx.head_dir is not None and root is not None
    state = anchor_state(
        SANITIZER,
        head=PythonTree.load(ctx.head_dir, max_bytes=LIMIT),
        reference=PythonTree.load(root, max_bytes=LIMIT),
    )
    assert state.changed
    assert state.head == Symbol(SANITIZE_PATH, "clean_identifier")


def test_no_changed_files_gives_no_anchor_finding(tmp_path: Path) -> None:
    ctx = _ctx(
        tmp_path, head={SANITIZE_PATH: HOLLOW}, default={SANITIZE_PATH: SANITIZE}, changed=()
    )
    assert _anchor_findings(ctx) == []


@pytest.mark.parametrize("reference", ["none", "empty"])
def test_no_reference_definition_counts_as_changed(tmp_path: Path, reference: str) -> None:
    head = PythonTree.load(_write(tmp_path / "head", {SANITIZE_PATH: SANITIZE}), max_bytes=LIMIT)
    ref = None if reference == "none" else PythonTree.load(tmp_path / "empty", max_bytes=LIMIT)
    state = anchor_state(SANITIZER, head=head, reference=ref)
    assert state.changed
    assert isinstance(state.reference, Unresolved)


def test_an_unchanged_anchor_is_not_changed(tmp_path: Path) -> None:
    head = PythonTree.load(_write(tmp_path / "head", {SANITIZE_PATH: SANITIZE}), max_bytes=LIMIT)
    ref = PythonTree.load(_write(tmp_path / "ref", {SANITIZE_PATH: SANITIZE}), max_bytes=LIMIT)
    assert not anchor_state(SANITIZER, head=head, reference=ref).changed


def test_a_route_rule_requires_is_an_anchor(tmp_path: Path) -> None:
    deps = "def require_admin():\n    return True\n"
    manifest = Manifest.model_validate(
        {
            "routes": {
                "rules": [
                    {"id": "admin", "pattern": "admin/**", "requires": "app.deps.require_admin"}
                ]
            }
        }
    )
    ctx = _ctx(
        tmp_path,
        head={"app/deps.py": deps.replace("True", "False")},
        default={"app/deps.py": deps},
        changed=(ChangedFile(path="app/deps.py", status="modified"),),
        manifest=manifest,
    )
    assert [f.rule_id for f in _anchor_findings(ctx)] == ["trust-anchor.app.deps.require_admin"]
