"""The credential scrub matrix: which names leave the session environment and which stay."""

from __future__ import annotations

import re

import pytest

from crossguard_harness.environment import (
    DISABLE_AUTO_MEMORY_VAR,
    ROOT_SESSION_VAR,
    SCRUBBED_EXACT_NAMES,
    ScrubResult,
    is_scrubbed_name,
    new_root_session,
    scrub_environment,
)

D19_NAMES = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GH_HOST",
    "GH_CONFIG_DIR",
    "GITHUB_PAT",
    "GIT_TOKEN",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK",
    "GIT_CREDENTIAL_HELPER",
)
PATTERN_AND_PREFIX_NAMES = (
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_GLOBAL",
    "GITLAB_TOKEN",
    "MY_GITHUB_API_KEY",
    "bitbucket_app_password",
    "GH_ENTERPRISE_TOKEN",
)
KEPT_NAMES = (
    "PATH",
    "HOME",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "GH_PAGER",
    "GITHUB_ACTIONS",
)
# A value that must never appear in anything the scrub returns.
SENTINEL = "sentinel-value-0f3a"


def test_the_matrix_covers_all_fourteen_exact_names() -> None:
    assert set(D19_NAMES) == SCRUBBED_EXACT_NAMES
    assert len(D19_NAMES) == 14


@pytest.mark.parametrize("name", [*D19_NAMES, *PATTERN_AND_PREFIX_NAMES])
def test_a_scrubbed_name_is_removed_and_reported(name: str) -> None:
    result = scrub_environment({"PATH": "/usr/bin", name: SENTINEL})
    assert name not in result.env
    assert name in result.removed
    assert is_scrubbed_name(name)


@pytest.mark.parametrize("name", KEPT_NAMES)
def test_a_kept_name_survives_and_is_not_reported(name: str) -> None:
    result = scrub_environment({name: "kept-value"})
    assert result.env[name] == "kept-value"
    assert name not in result.removed
    assert not is_scrubbed_name(name)


def test_every_scrubbed_name_at_once_leaves_only_what_should_stay() -> None:
    environ = {name: SENTINEL for name in (*D19_NAMES, *PATTERN_AND_PREFIX_NAMES)}
    environ.update({name: "kept" for name in KEPT_NAMES})
    result = scrub_environment(environ)
    assert set(result.env) == {*KEPT_NAMES, "GIT_TERMINAL_PROMPT"}
    assert set(result.removed) == set(D19_NAMES) | set(PATTERN_AND_PREFIX_NAMES)


def test_git_terminal_prompt_is_set_to_zero_even_when_inherited_otherwise() -> None:
    assert scrub_environment({}).env["GIT_TERMINAL_PROMPT"] == "0"
    assert scrub_environment({"GIT_TERMINAL_PROMPT": "1"}).env["GIT_TERMINAL_PROMPT"] == "0"


def test_removed_names_are_sorted_and_no_value_is_returned() -> None:
    result = scrub_environment({"GITHUB_TOKEN": SENTINEL, "GH_TOKEN": SENTINEL, "HOME": "/h"})
    assert result.removed == ("GH_TOKEN", "GITHUB_TOKEN")
    assert SENTINEL not in repr(result)
    assert SENTINEL not in "".join(result.env.values())


def test_the_input_mapping_is_not_modified() -> None:
    environ = {"GH_TOKEN": SENTINEL, "HOME": "/h"}
    scrub_environment(environ)
    assert environ == {"GH_TOKEN": SENTINEL, "HOME": "/h"}


def test_a_scrub_result_is_a_plain_value() -> None:
    result = scrub_environment({})
    assert isinstance(result, ScrubResult)
    assert result.removed == ()


def test_root_session_tokens_are_32_hex_and_distinct() -> None:
    first, second = new_root_session(), new_root_session()
    assert re.fullmatch(r"[0-9a-f]{32}", first)
    assert first != second


def test_the_added_variable_names_are_fixed() -> None:
    assert ROOT_SESSION_VAR == "CROSSGUARD_ROOT_SESSION"
    assert DISABLE_AUTO_MEMORY_VAR == "CLAUDE_CODE_DISABLE_AUTO_MEMORY"
