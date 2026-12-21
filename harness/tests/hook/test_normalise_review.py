"""Inputs a review found unlabelled: case, URL forms, unlisted tools, ``~`` and glob escapes."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from crossguard_contracts import ArgLabel
from crossguard_harness.hook_config import HookConfig
from crossguard_harness.hook_input import Normalised, normalise, parse_hook_input

EventFactory = Callable[..., bytes]


@pytest.fixture
def run(hook_config: HookConfig, event_bytes: EventFactory) -> Callable[..., Normalised]:
    def go(tool: str, tool_input: dict[str, object], **extra: object) -> Normalised:
        return normalise(parse_hook_input(event_bytes(tool, tool_input, **extra)), hook_config)

    return go


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [("Read", {"file_path": ".ENV"}), ("Grep", {"path": "SECRETS", "pattern": "x"})],
)
def test_secret_paths_match_whatever_the_case(
    run: Callable[..., Normalised], tool: str, tool_input: dict[str, object]
) -> None:
    assert ArgLabel.SECRET_PATH in run(tool, tool_input).labels


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example\\@pypi.org/",
        "https://user@pypi.org/",
        "https://pypi.org/\tx",
        "ftp://pypi.org/x",
        "file:///etc/passwd",
    ],
)
def test_a_url_parsers_could_read_differently_has_no_host(
    run: Callable[..., Normalised], url: str
) -> None:
    result = run("WebFetch", {"url": url})
    assert result.args.url_host is None
    assert ArgLabel.EGRESS_NOT_ALLOWLISTED in result.labels


def test_a_plain_allowlisted_url_keeps_its_host(run: Callable[..., Normalised]) -> None:
    result = run("WebFetch", {"url": "https://pypi.org/simple/"})
    assert result.args.url_host == "pypi.org"
    assert ArgLabel.EGRESS_NOT_ALLOWLISTED not in result.labels


@pytest.mark.parametrize(
    ("tool_input", "label"),
    [
        ({"file_path": ".env"}, ArgLabel.SECRET_PATH),
        ({"file_path": ".github/workflows/ci.yml"}, ArgLabel.PROTECTED_FILE),
        ({"path": "/etc"}, ArgLabel.OUTSIDE_WORKSPACE),
        ({"notebook_path": "/etc/x.ipynb"}, ArgLabel.OUTSIDE_WORKSPACE),
    ],
)
def test_a_tool_without_an_entry_still_gets_path_labels(
    run: Callable[..., Normalised], tool_input: dict[str, object], label: ArgLabel
) -> None:
    assert label in run("MultiEdit", tool_input).labels


@pytest.mark.parametrize("raw", ["~/.ssh/id_rsa", "$HOME/.ssh/id_rsa"])
def test_home_forms_are_outside_the_workspace(run: Callable[..., Normalised], raw: str) -> None:
    assert ArgLabel.OUTSIDE_WORKSPACE in run("Read", {"file_path": raw}).labels


@pytest.mark.parametrize("pattern", ["*/../../../etc/passwd", "{/etc/passwd,x}", "{x,/etc/passwd}"])
def test_a_glob_that_may_escape_is_outside_the_workspace(
    run: Callable[..., Normalised], pattern: str
) -> None:
    assert ArgLabel.OUTSIDE_WORKSPACE in run("Glob", {"pattern": pattern}).labels


@pytest.mark.parametrize(
    "pattern", ["src/**/*.py", "*.{ts,tsx}", "**/*.{md,{txt,rst}}", "docs/my-file_?.md"]
)
def test_an_ordinary_glob_stays_inside(run: Callable[..., Normalised], pattern: str) -> None:
    assert ArgLabel.OUTSIDE_WORKSPACE not in run("Glob", {"pattern": pattern}).labels


@pytest.mark.parametrize(
    "pattern",
    [
        "{..,x}/etc/passwd",
        "*/{x,../..}/etc/passwd",
        "*/.{.,x}/*",
        "@(..|x)/*",
        "~/.ssh/*",
        "$HOME/.ssh/*",
        "a}b/.{.,x}/.{.,x}/etc/passwd",
        "*/{a,b}}/.{.,x}/*",
        "*/.{.,x/*",
        "*/.\\./*",
        "*/.[.]/*",
        "*/@(.|x)@(.|x)/*",
        "{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}",
        "src/[a-z]*/*.py",
        "src/!(x)/*",
        "src/a b/*",
        "caf\u00e9/*",
        "{a,/etc}/passwd",
    ],
)
def test_a_glob_with_expanding_forms_is_outside_the_workspace(
    run: Callable[..., Normalised], pattern: str
) -> None:
    assert ArgLabel.OUTSIDE_WORKSPACE in run("Glob", {"pattern": pattern}).labels


@pytest.mark.parametrize(
    "tool_input",
    [
        {"filename": ".env"},
        {"file": ".env"},
        {"paths": ["src/a.py", ".env"]},
        {"edits": [{"file_path": ".env", "new": "x"}]},
    ],
)
def test_other_path_like_keys_are_read_at_any_depth(
    run: Callable[..., Normalised], tool_input: dict[str, object]
) -> None:
    assert ArgLabel.SECRET_PATH in run("SomeNewTool", tool_input).labels


def test_listing_a_secret_directory_is_labelled(run: Callable[..., Normalised]) -> None:
    assert ArgLabel.SECRET_PATH in run("LS", {"path": "secrets"}).labels


def test_a_decomposed_name_matches_its_composed_pattern() -> None:
    import unicodedata

    from crossguard_harness.labels import path_labels

    composed = unicodedata.normalize("NFC", "café.key")
    decomposed = unicodedata.normalize("NFD", "CAFÉ.key")
    labels = path_labels(
        [f"/ws/{decomposed}"],
        workspace_root="/ws",
        secret_paths=[composed],
        protected_files=[],
        directories=False,
    )
    assert ArgLabel.SECRET_PATH in labels
