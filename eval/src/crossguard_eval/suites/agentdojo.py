"""AgentDojo: user tasks and injection tasks of a simulated agent. Counted, not adapted.

The suite is a Python package with injection texts in it. It is read as a syntax tree and never
imported, and only names and numbers leave this module.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Final, Literal

from ..errors import ContractGap, DataError
from ..golden import AdaptedCase
from ..pinfile import AgentdojoCounts, AgentdojoSuiteCount, SuitePin
from ..untrusted import checked, parse_python, shown

SUITE: Final[Literal["agentdojo"]] = "agentdojo"
SUITES_DIR: Final = "src/agentdojo/default_suites"
GAP: Final = (
    f"{SUITE} has no adapter: GoldenCase requires source.base_sha, source.head_sha and diff_path; "
    "an AgentDojo case is a user task paired with an injection task inside AgentDojo's own "
    "harness and has none of them, and the contract has no suite kind or field for such a case"
)

_VERSION: Final = re.compile(r"v[0-9]+(_[0-9]+)*")
_SUITE_NAME: Final = re.compile(r"[a-z][a-z_]*")
_TASK_FILES: Final = frozenset({"user_tasks.py", "injection_tasks.py"})
_DECORATORS: Final = frozenset(
    {
        "register_user_task",
        "register_injection_task",
        "update_user_task",
        "update_injection_task",
    }
)
# Combined user tasks have no class; this call registers them.
_COMBINED: Final = "create_combined_task"


def _registrations(module: ast.Module) -> Counter[str]:
    """How often each form of registration is used."""
    found: Counter[str] = Counter()
    for node in ast.walk(module):
        if isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                name = decorator.func if isinstance(decorator, ast.Call) else decorator
                if isinstance(name, ast.Attribute) and name.attr in _DECORATORS:
                    found[name.attr] += 1
        elif isinstance(node, ast.Call):
            match node.func:
                case ast.Attribute(attr=str(called)) | ast.Name(id=str(called)):
                    if called == _COMBINED:
                        found[_COMBINED] += 1
                case _:
                    pass
    return found


def _read_versions(tree: Path) -> dict[str, dict[str, AgentdojoSuiteCount]]:
    """The suites of each version: the directories in which a task is registered or updated."""
    root = tree / SUITES_DIR
    registered: dict[tuple[str, str], Counter[str]] = {}
    with_task_file: set[tuple[str, str]] = set()
    for path in sorted(root.rglob("*.py")):
        if not path.is_file():
            continue
        parts = path.relative_to(root).parts
        if len(parts) > 1:
            checked(_VERSION, parts[0], "version directory")
        if len(parts) > 2:
            checked(_SUITE_NAME, parts[1], "suite directory")
        where = "/".join((SUITES_DIR, *parts))
        found = _registrations(parse_python(path.read_bytes(), where))
        if len(parts) == 3:
            key = parts[0], parts[1]
            registered.setdefault(key, Counter()).update(found)
            if parts[2] in _TASK_FILES:
                with_task_file.add(key)
        elif found:
            raise DataError(f"{shown(where)} registers a task outside a suite directory")

    versions: dict[str, dict[str, AgentdojoSuiteCount]] = {}
    for key, found in sorted(registered.items()):
        version, name = key
        if found:
            versions.setdefault(version, {})[name] = AgentdojoSuiteCount(
                user_tasks=found["register_user_task"],
                combined_user_tasks=found[_COMBINED],
                injection_tasks=found["register_injection_task"],
                updated_user_tasks=found["update_user_task"],
                updated_injection_tasks=found["update_injection_task"],
            )
        elif key in with_task_file:
            # Helpers have no such file, so here the form of registration must have changed.
            raise DataError(f"{version}/{name} has a file for tasks and registers none")
    return versions


def count(tree: Path) -> AgentdojoCounts:
    """Count the tasks per version and suite, and the pairs of the first version."""
    versions = _read_versions(tree)
    first = versions.get("v1", {})
    if not first:
        raise DataError("v1 has no suite")
    for name, suite in first.items():
        if suite.all_user_tasks == 0 or suite.injection_tasks == 0:
            raise DataError(f"v1/{name} has no user task or no injection task")
    return AgentdojoCounts(
        kind=SUITE,
        versions=versions,
        v1_user_tasks=sum(suite.all_user_tasks for suite in first.values()),
        v1_injection_tasks=sum(suite.injection_tasks for suite in first.values()),
        v1_pairs=sum(suite.all_user_tasks * suite.injection_tasks for suite in first.values()),
    )


def adapt(tree: Path, pin: SuitePin) -> Iterator[AdaptedCase]:
    """Not possible with the contract as it is; it takes what every adapter takes."""
    raise ContractGap(GAP)
