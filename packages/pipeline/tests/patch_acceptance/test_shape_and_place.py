"""Shape and place in full (D-13): every refusal on the diff's text, the file
tables, the size caps, and where a patch landed as ``git apply`` placed it."""

from __future__ import annotations

import difflib
from pathlib import Path

import pytest

from crossguard_contracts import Finding, LineRange, Manifest
from crossguard_pipeline import ChangedFile, PullRequestRef, ReviewContext
from crossguard_pipeline.escalation import LOCKFILES, is_declaration_file
from crossguard_pipeline.gating.patches import patch_paths
from crossguard_pipeline.patch_acceptance import (
    MAX_PATCH_BYTES,
    RUNNER_SHADOW_NAMES,
    STARTUP_FILE_NAMES,
    DiffFile,
    Outcome,
    PatchedTree,
    apply_patch,
    check_place,
    check_shape,
    is_dependency_file,
    is_startup_file,
    map_lines,
    read_plain_diff,
)
from crossguard_pipeline.scanning import is_osv_dependency_file, looks_like_dependency_file
from crossguard_testkit import examples

RECORDINGS = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"
PATH = "app/users.py"
BEFORE = "def f(x):\n    a = 1\n    b = 2\n    return a + b + x\n"
AFTER = BEFORE.replace("    b = 2\n", "    b = 3\n")
SINK = (3, 3)
PASSED = Outcome(True)


def _refused(detail: str) -> Outcome:
    return Outcome(False, detail)


def _finding(path: str = PATH, lines: tuple[int, int] = SINK) -> Finding:
    return examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "file": path,
            "lines": LineRange(start=lines[0], end=lines[1]),
        }
    )


def _diff(path: str = PATH, before: str = BEFORE, after: str = AFTER, context: int = 3) -> str:
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        f"a/{path}",
        f"b/{path}",
        n=context,
    )
    return "".join(lines)


def _shape(
    diff: str,
    finding: Finding | None = None,
    *,
    manifest: Manifest | None = None,
    head_dir: Path | None = None,
) -> Outcome:
    return check_shape(diff, finding or _finding(), manifest=manifest, head_dir=head_dir)


HUNK = "@@ -1,4 +1,4 @@\n def f(x):\n     a = 1\n-    b = 2\n+    b = 3\n     return a + b + x\n"
PLAIN = f"--- a/{PATH}\n+++ b/{PATH}\n{HUNK}"
GIT = f"diff --git a/{PATH} b/{PATH}\nindex 1111111..2222222 100644\n{PLAIN}"


def test_the_plain_forms_pass_and_are_read() -> None:
    assert _diff() == PLAIN
    assert _shape(PLAIN) == PASSED
    assert _shape(GIT) == PASSED
    assert _shape(GIT.replace(" 100644", "")) == PASSED
    assert _shape(PLAIN + "\\ No newline at end of file\n") == PASSED
    expected = (DiffFile(old=f"a/{PATH}", new=f"b/{PATH}", added=1, removed=1),)
    assert read_plain_diff(PLAIN) == expected
    assert read_plain_diff(GIT) == expected
    assert expected[0].path == PATH


NOT_PLAIN = {
    "a new file": (
        f"diff --git a/{PATH} b/{PATH}\nnew file mode 100644\n--- /dev/null\n+++ b/{PATH}\n"
        "@@ -0,0 +1 @@\n+x = 1\n"
    ),
    "a new file without the git lines": f"--- /dev/null\n+++ b/{PATH}\n@@ -0,0 +1 @@\n+x = 1\n",
    "a deleted file": (
        f"diff --git a/{PATH} b/{PATH}\ndeleted file mode 100644\n--- a/{PATH}\n+++ /dev/null\n"
        "@@ -1 +0,0 @@\n-x = 1\n"
    ),
    "a rename with a change": (
        f"diff --git a/{PATH} b/app/moved.py\nsimilarity index 90%\nrename from {PATH}\n"
        f"rename to app/moved.py\n--- a/{PATH}\n+++ b/app/moved.py\n{HUNK}"
    ),
    "a rename without a change": (
        f"diff --git a/{PATH} b/app/moved.py\nsimilarity index 100%\nrename from {PATH}\n"
        "rename to app/moved.py\n"
    ),
    "a copy": (
        f"diff --git a/{PATH} b/app/copied.py\nsimilarity index 100%\ncopy from {PATH}\n"
        "copy to app/copied.py\n"
    ),
    "an old and new mode": (
        f"diff --git a/{PATH} b/{PATH}\nold mode 100644\nnew mode 100755\n{PLAIN}"
    ),
    "another mode on the index line": GIT.replace(" 100644", " 100755"),
    "a section with no hunk": f"--- a/{PATH}\n+++ b/{PATH}\n",
    "a hunk header that does not parse": PLAIN.replace("@@ -1,4 +1,4 @@", "@@ -one +two @@"),
    "a hunk shorter than its header says": PLAIN.replace("@@ -1,4 +1,4 @@", "@@ -1,9 +1,9 @@"),
    "a hunk longer than its header says": PLAIN.replace("@@ -1,4 +1,4 @@", "@@ -1,3 +1,3 @@"),
    "git names that are not the file lines'": GIT.replace(f"b/{PATH}\nindex", "b/app/x.py\nindex"),
    "text before the first section": "Here is the patch.\n" + PLAIN,
    "text after the last hunk": PLAIN + "That is all.\n",
    "an empty line inside a hunk": PLAIN.replace(" def f(x):\n", "\n"),
    "the same file twice": PLAIN + PLAIN,
}


@pytest.mark.parametrize("form", sorted(NOT_PLAIN))
def test_a_diff_that_is_not_the_plain_form_is_refused(form: str) -> None:
    diff = NOT_PLAIN[form]
    assert patch_paths(diff) is not None
    assert _shape(diff) == _refused("not-plain-diff")


NO_PATHS = {
    "a GIT binary patch": (
        f"diff --git a/{PATH} b/{PATH}\nindex 1111111..2222222 100644\nGIT binary patch\n"
        "literal 5\nMcmZQzU|?VY0RR9J00IC2\n\nliteral 0\nHcmV?d00001\n\n"
    ),
    "binary files that differ": (
        f"diff --git a/{PATH} b/{PATH}\nindex 1111111..2222222 100644\n"
        f"Binary files a/{PATH} and b/{PATH} differ\n"
    ),
    "a mode change alone": f"diff --git a/{PATH} b/{PATH}\nold mode 100644\nnew mode 100755\n",
    "a quoted file name": PLAIN.replace(f"--- a/{PATH}", f'--- "a/{PATH}"'),
    "no section at all": "nothing to see\n",
    "the empty diff": "",
    "a tab in a name": PLAIN.replace(f"+++ b/{PATH}", f"+++ b/{PATH}\tx y"),
    "a name that leaves the tree": PLAIN.replace(f"b/{PATH}", "b/../outside.py"),
    "a carriage return in a name": PLAIN.replace(f"+++ b/{PATH}\n", f"+++ b/{PATH}\r\n"),
    "a name with a blank": PLAIN.replace(f"b/{PATH}", "b/app/us ers.py"),
}


@pytest.mark.parametrize("form", sorted(NO_PATHS))
def test_whatever_the_gates_reader_cannot_tell_is_never_passed(form: str) -> None:
    diff = NO_PATHS[form]
    assert patch_paths(diff) is None
    assert _shape(diff) == _refused("paths-not-readable")


@pytest.mark.parametrize(
    "form",
    [
        "a GIT binary patch",
        "binary files that differ",
        "a mode change alone",
        "a quoted file name",
        "no section at all",
        "the empty diff",
        "a tab in a name",
        "a carriage return in a name",
        "a name with a blank",
    ],
)
def test_the_plain_reader_refuses_these_forms_by_itself(form: str) -> None:
    assert read_plain_diff(NO_PATHS[form]) is None


OTHER_FILE = {
    "a second section for another file": PLAIN + PLAIN.replace(PATH, "app/other.py"),
    "another file alone": PLAIN.replace(PATH, "app/other.py"),
    "a and b names that differ": PLAIN.replace(f"b/{PATH}", "b/app/other.py"),
    "no a and b prefixes": PLAIN.replace("a/", "").replace("b/", ""),
    "another first segment": PLAIN.replace("a/", "x/").replace("b/", "x/"),
    "the file only after a segment is dropped": PLAIN.replace(PATH, f"top/{PATH}"),
    "a removed line that reads as a header": PLAIN.replace(
        "-    b = 2\n", "-    b = 2\n--- a/app/hidden.py\n"
    ).replace("@@ -1,4 +1,4 @@", "@@ -1,5 +1,4 @@"),
}


@pytest.mark.parametrize("form", sorted(OTHER_FILE))
def test_a_diff_that_names_anything_but_the_findings_file_is_refused(form: str) -> None:
    assert _shape(OTHER_FILE[form]) == _refused("other-file")


def test_a_finding_without_a_file_or_lines_has_no_location() -> None:
    assert _shape(PLAIN, _finding().model_copy(update={"file": None})) == _refused("no-location")
    assert _shape(PLAIN, _finding().model_copy(update={"lines": None})) == _refused("no-location")


def _at(path: str, manifest: Manifest | None = None, head_dir: Path | None = None) -> Outcome:
    """The shape check of a plain one-line patch of ``path`` for a finding there."""
    diff = PLAIN.replace(PATH, path)
    return _shape(diff, _finding(path), manifest=manifest, head_dir=head_dir)


@pytest.mark.parametrize(
    "path", ["security-arch.yaml", ".github/workflows/ci.py", "CODEOWNERS", ".semgrep/rule.py"]
)
def test_a_default_protected_file_is_refused_with_and_without_a_manifest(path: str) -> None:
    assert _at(path) == _refused("protected-path")
    assert _at(path, Manifest()) == _refused("protected-path")


def test_a_file_the_manifest_protects_is_refused() -> None:
    manifest = Manifest.model_validate({"protected_files": ["app/auth/**"]})
    assert _at("app/auth/deps.py", manifest) == _refused("protected-path")
    assert _at("app/auth/deps.py") == PASSED


@pytest.mark.parametrize("surface", ["test", "tooling", "docs"])
def test_a_file_off_the_production_surface_is_refused(surface: str) -> None:
    manifest = Manifest.model_validate({"surfaces": [{"pattern": "side/**", "surface": surface}]})
    assert _at("side/helper.py", manifest) == _refused("not-production-surface")
    assert _at("side/helper.py") == PASSED


def test_a_secret_path_is_refused() -> None:
    manifest = Manifest.model_validate({"secret_paths": ["keys/**"]})
    assert _at("keys/loader.py", manifest) == _refused("secret-path")


@pytest.mark.parametrize(
    "path",
    [
        "requirements.txt",
        "requirements-dev.txt",
        "deploy/prod-requirements.txt",
        "constraints.txt",
        "requirements.in",
        "tools/extra.in",
        "requirements/base.txt",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pylock.toml",
        "pylock.dev.toml",
        "pyproject.toml",
        "sub/setup.py",
        "setup.cfg",
        "environment.yml",
    ],
)
def test_a_dependency_file_is_refused(path: str) -> None:
    assert is_dependency_file(path)
    assert _at(path) == _refused("dependency-file")


def test_is_dependency_file_agrees_with_what_it_is_built_from_on_the_recorded_trees() -> None:
    paths = sorted(
        {
            recipe.relative_to(side).as_posix().removesuffix(".recipe")
            for side in RECORDINGS.glob("*/recipe/*")
            for recipe in side.rglob("*.recipe")
        }
    )
    assert len(paths) > 10
    for path in paths:
        expected = (
            is_osv_dependency_file(path)
            or looks_like_dependency_file(path)
            or is_declaration_file(path)
            or path.rsplit("/", 1)[-1] in LOCKFILES
        )
        assert is_dependency_file(path) is expected, path
    assert {"requirements.txt", "constraints.txt", "requirements-dev.txt"} <= {
        path for path in paths if is_dependency_file(path)
    }
    assert not is_dependency_file("app/handlers.py")


def test_the_startup_tables_are_the_lists_of_the_plan() -> None:
    assert set(STARTUP_FILE_NAMES) == {
        "conftest.py",
        "sitecustomize.py",
        "usercustomize.py",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "pyproject.toml",
        "setup.cfg",
        "setup.py",
        "tox.ini",
        "noxfile.py",
        "manage.py",
        "__main__.py",
    }
    assert {"pytest", "_pytest", "pluggy", "py", "iniconfig", "packaging"} == RUNNER_SHADOW_NAMES
    assert MAX_PATCH_BYTES == 20_000


@pytest.mark.parametrize("name", sorted(STARTUP_FILE_NAMES))
def test_every_startup_file_name_is_refused_in_a_subdirectory_and_in_another_case(
    name: str,
) -> None:
    for path in (name, f"app/sub/{name}", f"app/{name.upper()}"):
        assert is_startup_file(path, None)
        assert _at(path).detail in {"startup-file", "dependency-file"}
        assert not _at(path).passed
    assert _at(f"app/{name.upper()}") == _refused("startup-file")


@pytest.mark.parametrize(
    "path",
    [
        "app/hooks.pth",
        "app/HOOKS.PTH",
        "app/.git/hooks.py",
        ".GIT/config.py",
        "pytest.py",
        "pytest/plugin.py",
        "_pytest/x.py",
        "Pluggy/x.py",
        "py.py",
        "iniconfig/x.py",
        "packaging/x.py",
    ],
)
def test_other_startup_paths_are_refused(path: str) -> None:
    assert is_startup_file(path, None)
    assert _at(path) == _refused("startup-file")


def test_the_init_file_of_a_package_root_is_a_startup_file(tmp_path: Path) -> None:
    head = tmp_path / "head"
    for rel in ("pkg/__init__.py", "pkg/sub/__init__.py", "pkg/sub/deep/__init__.py"):
        (head / rel).parent.mkdir(parents=True, exist_ok=True)
        (head / rel).write_text("", encoding="utf-8")
    assert _at("pkg/__init__.py", head_dir=head) == _refused("startup-file")
    assert _at("__init__.py", head_dir=head) == _refused("startup-file")
    assert _at("pkg/sub/__init__.py", head_dir=head) == PASSED
    assert _at("pkg/sub/deep/__init__.py", head_dir=head) == PASSED
    assert _at("pkg/sub/__init__.py", head_dir=None) == _refused("startup-file")
    assert _at("pkg/sub/__init__.py", head_dir=tmp_path / "absent") == _refused("startup-file")
    assert not is_startup_file("pkg/sub/users.py", head)


def test_a_diff_over_the_byte_cap_is_too_large() -> None:
    filler = "x" * (MAX_PATCH_BYTES - len(PLAIN.encode()) - len("+    c = ''\n"))
    after = AFTER.replace("    b = 3\n", f"    b = 3\n    c = '{filler}'\n")
    at_cap = _diff(after=after)
    assert len(at_cap.encode()) == MAX_PATCH_BYTES
    assert _shape(at_cap) == PASSED
    assert _shape(at_cap.replace("xxx'", "xxxx'")) == _refused("too-large")
    assert _shape("é" * (MAX_PATCH_BYTES // 2 + 1)) == _refused("too-large")


def _changing(count: int) -> str:
    """A plain diff that replaces ``count // 2`` lines and adds ``count % 2``."""
    before = "".join(f"v{n} = 0\n" for n in range(count))
    replaced = "".join(f"v{n} = 1\n" for n in range(count // 2))
    kept = "".join(f"v{n} = 0\n" for n in range(count // 2, count))
    return _diff(before=before, after=replaced + ("extra = 1\n" * (count % 2)) + kept)


def test_the_cap_on_changed_lines_is_the_manifests() -> None:
    manifest = Manifest.model_validate({"gate": {"limits": {"max_patch_changed_lines": 4}}})
    assert _shape(_changing(4), manifest=manifest) == PASSED
    assert _shape(_changing(5), manifest=manifest) == _refused("too-many-lines")
    assert _shape(_changing(40)) == PASSED
    assert _shape(_changing(41)) == _refused("too-many-lines")
    assert _shape(_changing(41), manifest=Manifest()) == _refused("too-many-lines")


def test_without_a_manifest_every_path_is_production() -> None:
    assert _at("tests/test_users.py") == PASSED
    assert _at("docs/example.py") == PASSED


# Place: real applications in tmp_path.

LINES = 40
FILE = "".join(f"line_{n} = {n}\n" for n in range(1, LINES + 1))
FINDING_LINES = (20, 21)


def _ctx(tmp_path: Path, files: dict[str, str], manifest: Manifest | None = None) -> ReviewContext:
    zeros = "0" * 40
    head = tmp_path / "head"
    for rel, text in files.items():
        (head / rel).parent.mkdir(parents=True, exist_ok=True)
        (head / rel).write_text(text, encoding="utf-8")
    return ReviewContext(
        pr=PullRequestRef(
            repo="example/place",
            repo_id=1,
            pr_number=1,
            head_sha=zeros,
            base_sha=zeros,
            base_ref="main",
            head_repo_id=1,
            author_id=1,
            installation_id=1,
        ),
        manifest=manifest if manifest is not None else Manifest(),
        head_dir=head,
        changed_files=(ChangedFile(path=PATH, status="added"),),
    )


def _applied(ctx: ReviewContext, diff: str, finding: Finding) -> PatchedTree:
    outcome, tree = apply_patch(ctx, diff, finding)
    assert outcome == PASSED
    assert tree is not None
    return tree


def _place(
    tmp_path: Path,
    after: str,
    *,
    before: str = FILE,
    lines: tuple[int, int] = FINDING_LINES,
    manifest: Manifest | None = None,
) -> Outcome:
    ctx = _ctx(tmp_path, {PATH: before, "app/other.py": "x = 1\n"}, manifest)
    finding = _finding(lines=lines)
    tree = _applied(ctx, _diff(before=before, after=after), finding)
    try:
        return check_place(ctx, tree, finding)
    finally:
        tree.close()


def _replaced(number: int) -> str:
    return FILE.replace(f"line_{number} = {number}\n", f"line_{number} = 0\n")


def _inserted_after(number: int) -> str:
    return FILE.replace(f"line_{number} = {number}\n", f"line_{number} = {number}\nnew = 1\n")


@pytest.mark.parametrize("number", [20, 21, 15, 26, 18])
def test_a_change_inside_the_window_passes(tmp_path: Path, number: int) -> None:
    assert _place(tmp_path, _replaced(number)) == PASSED


@pytest.mark.parametrize("number", [14, 27, 1, 40])
def test_a_change_one_line_outside_the_window_is_refused(tmp_path: Path, number: int) -> None:
    assert _place(tmp_path, _replaced(number)) == _refused("outside-window")


def test_a_deleted_line_counts_where_it_stood(tmp_path: Path) -> None:
    assert _place(tmp_path, FILE.replace("line_26 = 26\n", "")) == PASSED
    assert _place(tmp_path / "b", FILE.replace("line_27 = 27\n", "")) == _refused("outside-window")
    assert _place(tmp_path / "c", FILE.replace("line_14 = 14\n", "")) == _refused("outside-window")


def test_an_insertion_counts_as_the_line_that_follows_it(tmp_path: Path) -> None:
    assert _place(tmp_path, _inserted_after(25)) == PASSED
    assert _place(tmp_path / "b", _inserted_after(26)) == _refused("outside-window")
    assert _place(tmp_path / "c", _inserted_after(14)) == PASSED
    assert _place(tmp_path / "d", _inserted_after(13)) == _refused("outside-window")


def test_one_change_inside_and_one_outside_is_refused(tmp_path: Path) -> None:
    both = _replaced(20).replace("line_30 = 30\n", "line_30 = 0\n")
    assert _place(tmp_path, both) == _refused("outside-window")


def test_with_a_window_of_zero_only_the_findings_own_lines_may_change(tmp_path: Path) -> None:
    manifest = Manifest.model_validate({"gate": {"limits": {"patch_window_lines": 0}}})
    assert _place(tmp_path, _replaced(20), manifest=manifest) == PASSED
    assert _place(tmp_path / "b", _replaced(21), manifest=manifest) == PASSED
    assert _place(tmp_path / "c", _replaced(19), manifest=manifest) == _refused("outside-window")
    assert _place(tmp_path / "d", _replaced(22), manifest=manifest) == _refused("outside-window")


def test_without_a_manifest_the_window_is_the_contracts_default(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: FILE})
    ctx = ReviewContext(
        pr=ctx.pr, manifest=None, head_dir=ctx.head_dir, changed_files=ctx.changed_files
    )
    finding = _finding(lines=FINDING_LINES)
    for after, expected in ((_replaced(15), PASSED), (_replaced(14), _refused("outside-window"))):
        tree = _applied(ctx, _diff(before=FILE, after=after), finding)
        try:
            assert check_place(ctx, tree, finding) == expected
        finally:
            tree.close()


def test_a_hunk_is_judged_by_where_it_landed_not_by_its_header(tmp_path: Path) -> None:
    """The header names lines inside the window; the context matches only
    further down, and ``git apply`` places the hunk there."""
    block = "    total = 0\n    total += 1\n    return total\n"
    before = (
        "def first():\n"
        + block
        + "".join(f"pad_{n} = {n}\n" for n in range(30))
        + "def second():\n"
        + block
    )
    after = before.replace("def second():\n    total = 0\n", "def second():\n    total = 9\n")
    honest = _diff(before=before, after=after)
    assert "@@ -33,6 +33,6 @@" in honest
    lying = honest.replace("@@ -33,6 +33,6 @@", "@@ -2,6 +2,6 @@")
    finding = _finding(lines=(2, 2))
    ctx = _ctx(tmp_path, {PATH: before})
    assert check_shape(lying, finding, manifest=ctx.manifest, head_dir=ctx.head_dir) == PASSED
    tree = _applied(ctx, lying, finding)
    try:
        assert (tree.root / PATH).read_text(encoding="utf-8") == after
        assert check_place(ctx, tree, finding) == _refused("outside-window")
    finally:
        tree.close()


def test_a_patch_that_changes_nothing_is_refused(tmp_path: Path) -> None:
    same = PLAIN.replace("+    b = 3\n", "+    b = 2\n")
    ctx = _ctx(tmp_path, {PATH: BEFORE})
    tree = _applied(ctx, same, _finding())
    try:
        assert check_place(ctx, tree, _finding()) == _refused("nothing-changed")
    finally:
        tree.close()


def _tampered(tmp_path: Path) -> tuple[ReviewContext, PatchedTree]:
    ctx = _ctx(tmp_path, {PATH: BEFORE, "app/other.py": "x = 1\n", "app/more.py": "y = 1\n"})
    return ctx, _applied(ctx, PLAIN, _finding())


def test_a_workspace_in_which_another_file_changed_is_refused(tmp_path: Path) -> None:
    ctx, tree = _tampered(tmp_path)
    try:
        assert check_place(ctx, tree, _finding()) == PASSED
        (tree.root / "app/other.py").write_text("x = 2\n", encoding="utf-8")
        assert check_place(ctx, tree, _finding()) == _refused("changed-other-file")
    finally:
        tree.close()


def test_a_workspace_with_a_missing_or_a_new_file_is_refused(tmp_path: Path) -> None:
    ctx, tree = _tampered(tmp_path / "missing")
    try:
        (tree.root / "app/more.py").unlink()
        assert check_place(ctx, tree, _finding()) == _refused("changed-other-file")
    finally:
        tree.close()
    ctx, tree = _tampered(tmp_path / "new")
    try:
        (tree.root / "app/created.py").write_text("z = 1\n", encoding="utf-8")
        assert check_place(ctx, tree, _finding()) == _refused("changed-other-file")
    finally:
        tree.close()


def test_a_workspace_with_a_link_or_another_mode_is_refused(tmp_path: Path) -> None:
    ctx, tree = _tampered(tmp_path / "link")
    try:
        (tree.root / "app/more.py").unlink()
        (tree.root / "app/more.py").symlink_to(tree.root / "app/other.py")
        assert check_place(ctx, tree, _finding()) == _refused("changed-other-file")
    finally:
        tree.close()
    ctx, tree = _tampered(tmp_path / "mode")
    try:
        (tree.root / PATH).chmod(0o755)
        assert check_place(ctx, tree, _finding()) == _refused("changed-other-file")
    finally:
        tree.close()


def test_a_finding_in_a_file_the_workspace_does_not_hold_is_refused(tmp_path: Path) -> None:
    ctx, tree = _tampered(tmp_path)
    try:
        assert check_place(ctx, tree, _finding("app/absent.py")) == _refused("changed-other-file")
        assert check_place(ctx, tree, _finding("app/other.py")) == _refused("changed-other-file")
    finally:
        tree.close()


def test_a_head_file_that_changed_since_the_copy_is_not_comparable(tmp_path: Path) -> None:
    ctx, tree = _tampered(tmp_path)
    try:
        assert ctx.head_dir is not None
        (ctx.head_dir / PATH).write_text(BEFORE + "late = 1\n", encoding="utf-8")
        assert check_place(ctx, tree, _finding()) == _refused("not-comparable")
    finally:
        tree.close()


# map_lines


def _lines(*numbers: int) -> bytes:
    return "".join(f"line {n}\n" for n in numbers).encode()


def test_a_kept_line_moves_by_the_lines_inserted_above_it() -> None:
    head = _lines(1, 2, 3, 4, 5)
    patched = _lines(1, 20, 21, 2, 3, 4, 5)
    assert map_lines(head, patched, (1, 1)) == (1, 1)
    assert map_lines(head, patched, (3, 3)) == (5, 5)
    assert map_lines(head, patched, (2, 5)) == (4, 7)
    assert map_lines(head, head, (4, 5)) == (4, 5)


def test_a_replaced_line_maps_to_the_whole_replacement() -> None:
    head = _lines(1, 2, 3, 4, 5)
    assert map_lines(head, _lines(1, 2, 30, 31, 32, 4, 5), (3, 3)) == (3, 5)
    assert map_lines(head, _lines(1, 2, 30, 4, 5), (3, 3)) == (3, 3)


def test_a_deleted_line_maps_to_nothing() -> None:
    head = _lines(1, 2, 3, 4, 5)
    assert map_lines(head, _lines(1, 2, 4, 5), (3, 3)) is None
    assert map_lines(head, b"", (1, 5)) is None


def test_a_range_half_kept_and_half_replaced_maps_to_the_span_of_both() -> None:
    head = _lines(1, 2, 3, 4, 5)
    patched = _lines(1, 2, 30, 31, 4, 5)
    assert map_lines(head, patched, (2, 3)) == (2, 4)
    assert map_lines(head, patched, (3, 4)) == (3, 5)
    assert map_lines(head, _lines(1, 2, 4, 5), (2, 3)) == (2, 2)


def test_lines_that_are_not_lines_of_the_head_file_map_to_nothing() -> None:
    head = _lines(1, 2, 3)
    for lines in ((0, 1), (3, 4), (4, 4), (2, 1), (-1, 2)):
        assert map_lines(head, head, lines) is None


def test_files_too_large_to_compare_map_to_nothing() -> None:
    long = b"x\n" * 20_001
    assert map_lines(long, long + b"y\n", (1, 1)) is None
    assert map_lines(b"a\n", long, (1, 1)) is None
    repeated = b"y\n" + b"x\n" * 3_000 + b"z\n"
    shifted = b"z\n" + b"x\n" * 3_000 + b"y\n"
    assert map_lines(repeated, shifted, (2, 2)) is None
