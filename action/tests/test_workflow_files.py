"""Static checks on the composite action and the example workflow.

Each check is a function over a parsed document that returns the violations it finds, so a
hostile synthetic document proves the check can fail. The real files must have no violations
and must contain at least one ``uses`` and one ``run``, so an empty parse cannot pass.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import cast

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
EXAMPLE = ROOT / "examples" / "crossguard-advisory.yml"
PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")

Document = dict[str, object]


def load(path: Path) -> Document:
    loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return cast("Document", loaded)


def walk(node: object, key: str = "") -> Iterator[tuple[str, object]]:
    """Every (key, value) pair in a document, through nested mappings and lists."""
    yield key, node
    if isinstance(node, Mapping):
        for child_key, child in cast("Mapping[object, object]", node).items():
            yield from walk(child, str(child_key))
    elif isinstance(node, list):
        for child in cast("list[object]", node):
            yield from walk(child, key)


def strings(doc: Document) -> Iterator[str]:
    for key, value in walk(doc):
        yield key
        if isinstance(value, str):
            yield value


def uses_values(doc: Document) -> list[str]:
    return [v for k, v in walk(doc) if k == "uses" and isinstance(v, str)]


def run_values(doc: Document) -> list[str]:
    return [v for k, v in walk(doc) if k == "run" and isinstance(v, str)]


def check_no_base_trigger(doc: Document) -> list[str]:
    return [s for s in strings(doc) if "pull_request_target" in s]


def check_no_secrets(doc: Document) -> list[str]:
    return [s for s in strings(doc) if "secrets" in s.lower()]


def check_pinned(doc: Document) -> list[str]:
    return [u for u in uses_values(doc) if not PINNED.fullmatch(u)]


def check_no_expression_in_run(doc: Document) -> list[str]:
    return [r for r in run_values(doc) if "${{" in r]


def triggers(doc: Document) -> set[str]:
    keyed = cast("Mapping[object, object]", doc)
    raw = keyed.get("on", keyed.get(True))  # YAML 1.1 reads the key `on` as True
    if isinstance(raw, Mapping):
        return {str(k) for k in cast("Mapping[object, object]", raw)}
    if isinstance(raw, list):
        return {str(v) for v in cast("list[object]", raw)}
    return {str(raw)}


def check_permissions(doc: Document) -> list[str]:
    allowed = {"contents": "read", "checks": "write"}
    problems: list[str] = []
    if doc.get("permissions") != allowed:
        problems.append(f"top-level permissions: {doc.get('permissions')!r}")
    jobs = doc.get("jobs")
    if isinstance(jobs, Mapping):
        for name, job in cast("Mapping[object, object]", jobs).items():
            if isinstance(job, Mapping) and "permissions" in job:
                perms = cast("Mapping[object, object]", job)["permissions"]
                if not isinstance(perms, Mapping) or any(
                    allowed.get(str(k)) != v
                    for k, v in cast("Mapping[object, object]", perms).items()
                ):
                    problems.append(f"job {name} widens permissions")
    return problems


def check_checkout_credentials(doc: Document) -> list[str]:
    """Checkout steps that do not set ``persist-credentials`` to false."""
    bad: list[str] = []
    for _, step in walk(doc):
        if not isinstance(step, Mapping):
            continue
        mapping = cast("Mapping[str, object]", step)
        uses = mapping.get("uses")
        if not (isinstance(uses, str) and uses.startswith("actions/checkout@")):
            continue
        options = mapping.get("with")
        flag: object = None
        if isinstance(options, Mapping):
            flag = cast("Mapping[str, object]", options).get("persist-credentials")
        if flag not in (False, "false"):
            bad.append(uses)
    return bad


HOSTILE: Document = {
    "on": {"pull_request_target": {}},
    "permissions": {"contents": "write"},
    "jobs": {
        "j": {
            "permissions": {"contents": "write"},
            "steps": [
                {"uses": "x@v4", "with": {"t": "${{ secrets.X }}"}},
                {"uses": "actions/checkout@" + "a" * 40},
                {"run": "echo ${{ inputs.a }}", "env": {"a": "secrets['X']"}},
                {"env": {"b": "${{ toJSON(secrets) }}"}},
            ],
        }
    },
}


def test_each_check_reports_a_hostile_document() -> None:
    assert check_no_base_trigger(HOSTILE)
    assert check_no_secrets(HOSTILE)
    assert len(check_no_secrets(HOSTILE)) >= 3
    assert check_pinned(HOSTILE) == ["x@v4"]
    assert check_no_expression_in_run(HOSTILE) == ["echo ${{ inputs.a }}"]
    assert check_permissions(HOSTILE)
    assert check_checkout_credentials(HOSTILE)
    assert triggers(HOSTILE) == {"pull_request_target"}


@pytest.mark.parametrize("path", [ACTION, EXAMPLE], ids=["action", "example"])
def test_the_real_files_have_no_violations(path: Path) -> None:
    doc = load(path)
    assert uses_values(doc)
    assert check_no_base_trigger(doc) == []
    assert check_no_secrets(doc) == []
    assert check_pinned(doc) == []
    assert check_no_expression_in_run(doc) == []


def test_the_real_files_are_not_vacuous() -> None:
    assert run_values(load(ACTION))
    assert len(uses_values(load(ACTION))) == 1
    assert len(uses_values(load(EXAMPLE))) == 2


def test_the_example_triggers_on_pull_request_only() -> None:
    doc = load(EXAMPLE)
    assert triggers(doc) == {"pull_request"}
    assert "schedule" not in triggers(doc)


def test_the_example_permissions_and_checkout() -> None:
    doc = load(EXAMPLE)
    assert check_permissions(doc) == []
    assert check_checkout_credentials(doc) == []
    assert len(uses_values(doc)) == 2


def test_the_action_is_composite_with_the_expected_inputs() -> None:
    doc = load(ACTION)
    runs = cast("Mapping[str, object]", doc["runs"])
    assert runs["using"] == "composite"
    inputs = cast("Mapping[str, Mapping[str, object]]", doc["inputs"])
    assert inputs["fail-on"]["default"] == "failure"
    assert "manifest" in inputs
    assert any("crossguard advisory" in r for r in run_values(doc))
    assert any("GITHUB_ACTION_PATH" in r for r in run_values(doc))
