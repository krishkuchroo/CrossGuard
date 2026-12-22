"""The route check is left out of a project that has nothing of FastAPI.

The adapter reads FastAPI only. The question is asked of the whole project: the
judging manifest's route rules and public routes, and every ``.py`` file of the
head and the merge-base tree. Every test is differential, through the stage.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import FindingKind, Manifest, Novelty
from crossguard_pipeline.conformance import PythonTree, route_check_applies
from crossguard_pipeline.stages import manifest_checks
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
FLASK_APP = GUARD + "from flask import Flask\n\napp = Flask(__name__)\n"
FLASK_INIT = (
    GUARD
    + """def init(app):
    @app.route("/admin/users")
    def users():
        return []
"""
)
FLASK_BLUEPRINT = (
    GUARD
    + """from flask import Blueprint

admin = Blueprint("admin", __name__)


def users():
    return []


@admin.route("/admin/x")
def x():
    return 1


admin.add_url_rule("/admin/users", view_func=users)
"""
)
FLASK = {"web/app.py": FLASK_APP, "web/__init__.py": ""}
FASTAPI_MAIN = GUARD + "from fastapi import FastAPI\n\napp = FastAPI()\n"
RULES = Manifest.model_validate(
    {"routes": {"rules": [{"id": "admin", "pattern": "/admin/**", "requires": "web.auth.guard"}]}}
)
PUBLIC = Manifest.model_validate({"routes": {"public": ["/health"]}})
PREFIX = "route-auth.unresolvable."


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _new_route_ids(
    tmp_path: Path,
    base: dict[str, str] | None,
    head: dict[str, str],
    manifest: Manifest | None = None,
) -> set[str]:
    """The rule ids of the new route findings when ``base`` is turned into ``head``."""
    before = base or {}
    paths = sorted(set(before) | set(head))
    changed = tuple(
        ChangedFile(
            path=path,
            status="added" if path not in before else "removed" if path not in head else "modified",
        )
        for path in paths
        if before.get(path) != head.get(path)
    )
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=None if base is None else _write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", before),
        changed_files=changed,
    )
    return {
        f.rule_id
        for f in manifest_checks(ctx)
        if f.kind is FindingKind.ROUTE_AUTH_VIOLATION and f.novelty is Novelty.NEW
    }


FLASK_PULL_REQUESTS = {
    "route-in-a-function": {**FLASK, "web/views.py": FLASK_INIT},
    "blueprint": {**FLASK, "web/admin.py": FLASK_BLUEPRINT},
}


@pytest.mark.parametrize("head", list(FLASK_PULL_REQUESTS))
@pytest.mark.parametrize("manifest", [None, Manifest()], ids=["no-manifest", "no-route-rules"])
def test_a_project_without_fastapi_gets_no_route_finding(
    tmp_path: Path, head: str, manifest: Manifest | None
) -> None:
    assert _new_route_ids(tmp_path, FLASK, FLASK_PULL_REQUESTS[head], manifest) == set()


@pytest.mark.parametrize("head", list(FLASK_PULL_REQUESTS))
@pytest.mark.parametrize("manifest", [RULES, PUBLIC], ids=["route-rule", "public-route"])
def test_a_route_rule_or_a_public_route_keeps_the_check(
    tmp_path: Path, head: str, manifest: Manifest
) -> None:
    assert _new_route_ids(tmp_path, FLASK, FLASK_PULL_REQUESTS[head], manifest) != set()


def test_a_file_of_another_framework_in_a_fastapi_project_is_judged(tmp_path: Path) -> None:
    base = {"web/__init__.py": "", "web/main.py": FASTAPI_MAIN}
    added = GUARD + "import flask\n\nfrom web.main import app\n\n\n@app.get('/admin/x')\n"
    head = {**base, "web/extra.py": added + "def x():\n    return flask.jsonify([])\n"}
    assert _new_route_ids(tmp_path, base, head) == {"route-auth.no-matching-rule"}


def test_the_first_fastapi_file_of_a_project_is_judged(tmp_path: Path) -> None:
    api = FASTAPI_MAIN + "\n\n@app.get('/admin/x')\ndef x():\n    return 1\n"
    assert _new_route_ids(tmp_path, FLASK, {**FLASK, "web/api.py": api}) == {
        "route-auth.no-matching-rule"
    }


def test_a_pull_request_that_removes_every_mention_is_judged(tmp_path: Path) -> None:
    base = {"web/__init__.py": "", "web/main.py": FASTAPI_MAIN}
    head = {"web/__init__.py": "", "web/main.py": FLASK_APP, "web/views.py": FLASK_INIT}
    assert _new_route_ids(tmp_path, base, head) != set()


def test_a_mention_in_a_test_file_or_in_another_case_counts(tmp_path: Path) -> None:
    for name, text in (("tests/test_x.py", "import starlette\n"), ("web/note.py", "# FastAPI\n")):
        base = {**FLASK, name: GUARD + text}
        head = {**base, "web/views.py": FLASK_INIT}
        assert _new_route_ids(tmp_path / name, base, head) != set()


def test_a_file_that_cannot_be_read_or_a_missing_tree_counts(tmp_path: Path) -> None:
    root = _write(tmp_path / "tree", {**FLASK, "web/big.py": "x = 1\n" * 100})
    small = PythonTree.load(root, max_bytes=100)
    whole = PythonTree.load(root, max_bytes=100_000)
    assert not route_check_applies(Manifest(), head=whole, base=whole)
    assert route_check_applies(Manifest(), head=small, base=whole)
    assert route_check_applies(Manifest(), head=whole, base=small)
    assert route_check_applies(Manifest(), head=whole, base=None)
    assert route_check_applies(RULES, head=whole, base=whole)
    head = {**FLASK, "web/views.py": FLASK_INIT}
    assert _new_route_ids(tmp_path / "no-base", None, head) != set()
