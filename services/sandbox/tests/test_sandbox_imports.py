"""No worker-side module imports the container runtime or names the Docker socket."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "crossguard_sandbox"
RUNTIME = "crossguard_sandbox.runtime"
# ``testing`` holds the recording runtime the launcher tests use; it is test support that no
# production module imports (asserted below).
TEST_SUPPORT = {"testing"}


def imported_modules(path: Path) -> set[str]:
    """Every module a file imports, function-level imports included, relative ones resolved."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                base = "crossguard_sandbox" + (f".{base}" if base else "")
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names)
    return found


def sources() -> dict[str, Path]:
    return {path.stem: path for path in sorted(PACKAGE.glob("*.py"))}


def test_exactly_the_launcher_and_the_cli_import_the_runtime() -> None:
    importers = {stem for stem, path in sources().items() if RUNTIME in imported_modules(path)}
    assert importers - TEST_SUPPORT == {"launcher", "cli"}


def test_no_production_module_imports_the_test_support() -> None:
    for stem, path in sources().items():
        if stem in TEST_SUPPORT:
            continue
        assert "crossguard_sandbox.testing" not in imported_modules(path), stem


def test_the_worker_side_modules_import_no_subprocess_and_no_dynamic_import() -> None:
    for stem in ("client", "context"):
        modules = imported_modules(sources()[stem])
        assert "subprocess" not in modules, stem
    for stem in ("client", "context", "runner"):
        text = sources()[stem].read_text()
        assert "import_module" not in text, stem
        assert "__import__" not in text, stem


def test_the_worker_side_modules_never_name_the_docker_socket() -> None:
    for stem in ("client", "context", "runner"):
        text = sources()[stem].read_text()
        assert "docker.sock" not in text, stem
        assert "DOCKER_HOST" not in text, stem


def test_the_runner_imports_only_the_standard_library() -> None:
    modules = {name.split(".")[0] for name in imported_modules(sources()["runner"])} - {""}
    assert modules
    assert modules <= set(sys.stdlib_module_names)


def test_the_scan_sees_the_runtime_import_it_is_looking_for() -> None:
    # A positive control: the walk finds a function-level and a relative import.
    assert RUNTIME in imported_modules(sources()["launcher"])
    assert RUNTIME in imported_modules(sources()["cli"])


def _loaded(*imports: str) -> bool:
    code = (
        "import sys\n"
        + "".join(f"import {name}\n" for name in imports)
        + f"print({RUNTIME!r} in sys.modules)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    return done.stdout.strip() == "True"


def test_importing_the_client_and_the_context_does_not_load_the_runtime() -> None:
    assert _loaded("crossguard_sandbox.client", "crossguard_sandbox.context") is False


def test_importing_the_launcher_loads_the_runtime() -> None:
    assert _loaded("crossguard_sandbox.launcher") is True
