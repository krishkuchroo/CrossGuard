"""The route, auth, serialization and dependency triggers (D-23)."""

from __future__ import annotations

from pathlib import Path

from crossguard_contracts import EscalationTrigger, Finding, Manifest
from crossguard_pipeline.escalation import (
    LOCKFILES,
    declared_names,
    is_declaration_file,
    serialization_touched,
)
from crossguard_pipeline.stages import triage
from crossguard_pipeline.types import ChangedFile, PullRequestRef, ReviewContext, TriageResult
from crossguard_testkit import examples
from crossguard_testkit.fixtures import load_webhook

GUARD = 'raise SystemExit("target code ran")\n'
DEPS = GUARD + 'def require_admin():\n    return "admin"\n'
MAIN = (
    GUARD
    + """from fastapi import FastAPI
from zzapp.routes.admin import router

app = FastAPI()
app.include_router(router)
"""
)
ADMIN = (
    GUARD
    + """from fastapi import APIRouter, Depends
from zzapp.auth.deps import require_admin

router = APIRouter(prefix="/admin")


@router.get("/users")
def list_users(user=Depends(require_admin)):
    return []
"""
)
APP = {"zzapp/auth/deps.py": DEPS, "zzapp/main.py": MAIN, "zzapp/routes/admin.py": ADMIN}
RULE = {"id": "admin", "pattern": "/admin/**", "requires": "zzapp.auth.deps.require_admin"}


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _manifest(*triggers: EscalationTrigger, **fields: object) -> Manifest:
    data: dict[str, object] = {
        "routes": {"rules": [RULE]},
        "gate": {"escalation_triggers": [t.value for t in triggers]},
    }
    data.update(fields)
    return Manifest.model_validate(data)


def _run(
    tmp_path: Path,
    base: dict[str, str],
    head: dict[str, str],
    changed: tuple[ChangedFile, ...],
    manifest: Manifest,
    findings: tuple[Finding, ...] = (),
) -> TriageResult:
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_write(tmp_path / "head", head),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=changed,
    )
    result = triage(ctx, findings)
    assert result.findings == findings
    return result


def _modified(*paths: str) -> tuple[ChangedFile, ...]:
    return tuple(ChangedFile(path=p, status="modified") for p in paths)


SER = EscalationTrigger.SERIALIZATION_CHANGE
DEP = EscalationTrigger.NEW_DIRECT_DEPENDENCY
ROUTE = EscalationTrigger.ROUTE_CHANGE
AUTH = EscalationTrigger.AUTH_CHANGE


def test_serialization_change_follows_the_scope_of_the_changed_line(tmp_path: Path) -> None:
    base = (
        b"import pickle\n\n\ndef load(b):\n    return pickle.loads(b)\n\n\n"
        b"def other():\n    return 1\n"
    )
    in_loader = base.replace(b"return pickle.loads(b)", b"return pickle.loads(b[1:])")
    unrelated = base.replace(b"return 1", b"return 2")
    assert serialization_touched(base, in_loader)
    assert not serialization_touched(base, unrelated)
    assert serialization_touched(b"x = 1\n", b"x = 1\nimport yaml\n")
    assert serialization_touched(None, b"from ruamel.yaml import YAML\n")
    assert serialization_touched(base, b"import pickle\ndef (:\n")  # unparsable: by word

    files = {"app/io.py": base.decode()}
    hit = _run(
        tmp_path / "a",
        files,
        {"app/io.py": in_loader.decode()},
        _modified("app/io.py"),
        _manifest(SER),
    )
    assert hit.triggers == (SER,)
    miss = _run(
        tmp_path / "b",
        files,
        {"app/io.py": unrelated.decode()},
        _modified("app/io.py"),
        _manifest(SER),
    )
    assert miss.triggers == ()


def test_new_direct_dependency_sources_and_non_triggers(tmp_path: Path) -> None:
    pyproject = '[project]\nname = "x"\ndependencies = ["fastapi>=0.1"]\n'
    base = {"requirements.txt": "fastapi==0.1\n", "pyproject.toml": pyproject}
    cases = {
        "req": {"requirements.txt": "fastapi==0.1\nrequests>=2  # http\n"},
        "project": {"pyproject.toml": pyproject.replace('"fastapi>=0.1"', '"fastapi", "requests"')},
        "group": {"pyproject.toml": pyproject + '[dependency-groups]\ndev = ["requests"]\n'},
    }
    for name, head_files in cases.items():
        head = {**base, **head_files}
        result = _run(tmp_path / name, base, head, _modified(*head_files), _manifest(DEP))
        assert result.triggers == (DEP,), name

    setup_base = {"setup.py": "from setuptools import setup\nsetup(install_requires=['a'])\n"}
    setup_head = {"setup.py": "from setuptools import setup\nsetup(install_requires=['a', 'b'])\n"}
    result = _run(tmp_path / "setup", setup_base, setup_head, _modified("setup.py"), _manifest(DEP))
    assert result.triggers == (DEP,)

    # PEP 503: one name. Moving a name between changed files: nothing new.
    spelled = {"requirements.txt": "Requests_Lib\n"}
    respelled = {"requirements.txt": "requests-lib\n"}
    result = _run(
        tmp_path / "pep", spelled, respelled, _modified("requirements.txt"), _manifest(DEP)
    )
    assert result.triggers == ()
    moved_base = {"requirements.txt": "requests\n", "requirements/dev.txt": "pytest\n"}
    moved_head = {"requirements.txt": "", "requirements/dev.txt": "pytest\nrequests\n"}
    changed = _modified("requirements.txt", "requirements/dev.txt")
    result = _run(tmp_path / "move", moved_base, moved_head, changed, _manifest(DEP))
    assert result.triggers == ()

    lock = {"uv.lock": "version = 1\n"}
    relocked = {"uv.lock": 'version = 1\n[[package]]\nname = "requests"\n'}
    result = _run(tmp_path / "lock", lock, relocked, _modified("uv.lock"), _manifest(DEP))
    assert result.triggers == ()
    assert "uv.lock" in LOCKFILES and not is_declaration_file("uv.lock")
    assert declared_names("requirements.txt", b"Requests_Lib\n") == {"requests-lib"}


def test_route_change_from_a_new_route_a_changed_body_or_a_construct(tmp_path: Path) -> None:
    new_route = ADMIN + '\n\n@router.get("/stats")\ndef stats(user=Depends(require_admin)):\n'
    new_route += "    return {}\n"
    body = ADMIN.replace("return []", "return [1]")
    construct = MAIN + "\n\ndef ping():\n    return 1\n\n\napp.add_api_route('/p', ping)\n"
    cases = {
        "new": ({**APP, "zzapp/routes/admin.py": new_route}, "zzapp/routes/admin.py"),
        "body": ({**APP, "zzapp/routes/admin.py": body}, "zzapp/routes/admin.py"),
        "construct": ({**APP, "zzapp/main.py": construct}, "zzapp/main.py"),
    }
    for name, (head, path) in cases.items():
        result = _run(tmp_path / name, APP, head, _modified(path), _manifest(ROUTE))
        assert result.triggers == (ROUTE,), name
    unrelated = {**APP, "README.md": "x\n"}
    result = _run(tmp_path / "none", APP, unrelated, _modified("README.md"), _manifest(ROUTE))
    assert result.triggers == ()


def test_auth_change_from_approval_paths_auth_definitions_or_dependency_sets(
    tmp_path: Path,
) -> None:
    approval = _manifest(AUTH, human_approval_paths=["ops/**"])
    head = {**APP, "ops/deploy.sh": "echo\n"}
    result = _run(tmp_path / "approval", APP, head, _modified("ops/deploy.sh"), approval)
    assert result.triggers == (AUTH,)

    deps = {**APP, "zzapp/auth/deps.py": DEPS + "\n\nX = 1\n"}
    result = _run(tmp_path / "deps", APP, deps, _modified("zzapp/auth/deps.py"), _manifest(AUTH))
    assert result.triggers == (AUTH,)

    unguarded = {**APP, "zzapp/routes/admin.py": ADMIN.replace("user=Depends(require_admin)", "")}
    changed = _modified("zzapp/routes/admin.py")
    result = _run(tmp_path / "set", APP, unguarded, changed, _manifest(AUTH))
    assert result.triggers == (AUTH,)

    unrelated = {**APP, "README.md": "x\n"}
    result = _run(tmp_path / "none", APP, unrelated, _modified("README.md"), _manifest(AUTH))
    assert result.triggers == ()


def test_triggers_in_enum_order_only_when_enabled_and_findings_unchanged(tmp_path: Path) -> None:
    head = {
        **APP,
        "zzapp/routes/admin.py": ADMIN.replace("user=Depends(require_admin)", ""),
        "zzapp/io.py": "import pickle\n",
        "requirements.txt": "requests\n",
    }
    base = {**APP, "requirements.txt": ""}
    changed = (
        *_modified("zzapp/routes/admin.py", "requirements.txt"),
        ChangedFile(path="zzapp/io.py", status="added"),
    )
    finding = examples.finding().model_copy(update={"resolution": None, "resolution_reason": None})
    every = _manifest(DEP, SER, AUTH, ROUTE)
    result = _run(tmp_path / "all", base, head, changed, every, (finding,))
    assert result.triggers == (ROUTE, AUTH, SER, DEP)
    some = _run(tmp_path / "some", base, head, changed, _manifest(DEP, ROUTE), (finding,))
    assert some.triggers == (ROUTE, DEP)
    assert some.suppressed_by_path == ()


def test_no_head_checkout_with_changed_files_fires_both_route_triggers(tmp_path: Path) -> None:
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=_manifest(ROUTE, AUTH),
        merge_base_dir=_write(tmp_path / "base", APP),
        changed_files=_modified("README.md"),
    )
    assert triage(ctx, ()).triggers == (ROUTE, AUTH)
