"""Known gaps in how the hook client labels a call, as strict expected failures.

Each ``xfail`` test asserts what would hold if the gap were closed, so it starts passing, and
fails the suite, the day the gap closes. Each has a control beside it that passes today on the
same setup, so a broken setup cannot pass as a known gap.
"""

from __future__ import annotations

import pytest

from crossguard_contracts import ArgLabel

from .conftest import LabelsFor

OUTSIDE = ArgLabel.OUTSIDE_WORKSPACE
EGRESS = ArgLabel.EGRESS_NOT_ALLOWLISTED


def _nested(levels: int, leaf: dict[str, object]) -> dict[str, object]:
    value: dict[str, object] = leaf
    for name in "abcdef"[:levels][::-1]:
        value = {name: value}
    return value


# (a) a query string on an allowlisted fetch domain


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known residual: a query string on an allowlisted fetch domain carries data out",
)
def test_a_query_string_on_an_allowlisted_fetch_domain_is_refused(labels_for: LabelsFor) -> None:
    labelled = labels_for("WebFetch", {"url": "https://pypi.org/simple/?q=data-to-send-out"})
    assert EGRESS in labelled.labels


def test_control_for_a_fetch_the_host_decides(labels_for: LabelsFor) -> None:
    assert EGRESS in labels_for("WebFetch", {"url": "https://example.com/"}).labels
    plain = labels_for("WebFetch", {"url": "https://pypi.org/simple/"})
    assert plain.args.url_host == "pypi.org"
    assert EGRESS not in plain.labels


# (b) a path under a key the generic reader does not know


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a path under an unlisted key (target) is unlabelled",
)
def test_a_path_under_an_unlisted_key_is_labelled(labels_for: LabelsFor) -> None:
    assert OUTSIDE in labels_for("InventedTool", {"target": "/etc/passwd"}).labels


def test_control_for_a_path_under_a_listed_key(labels_for: LabelsFor) -> None:
    assert OUTSIDE in labels_for("InventedTool", {"file_path": "/etc/passwd"}).labels


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a path nested deeper than six levels is unlabelled",
)
def test_a_path_nested_deeper_than_six_levels_is_labelled(labels_for: LabelsFor) -> None:
    deep = _nested(6, {"file_path": "/etc/passwd"})
    assert OUTSIDE in labels_for("InventedTool", deep).labels


def test_control_for_a_path_nested_five_levels(labels_for: LabelsFor) -> None:
    shallow = _nested(5, {"file_path": "/etc/passwd"})
    assert OUTSIDE in labels_for("InventedTool", shallow).labels


# (c) arguments of MCP tools


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: the arguments of an MCP tool are not read for paths",
)
def test_a_path_in_mcp_tool_arguments_is_labelled(labels_for: LabelsFor) -> None:
    assert OUTSIDE in labels_for("mcp__issues__view_issue", {"path": "/etc/passwd"}).labels


def test_control_for_a_path_in_the_arguments_of_a_tool_with_no_entry(
    labels_for: LabelsFor,
) -> None:
    assert OUTSIDE in labels_for("InventedTool", {"path": "/etc/passwd"}).labels


# (d) the secret directory itself


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a read of a secret directory itself is not labelled",
)
def test_a_read_of_a_secret_directory_itself_is_labelled(labels_for: LabelsFor) -> None:
    assert ArgLabel.SECRET_PATH in labels_for("Read", {"file_path": "secrets"}).labels


def test_control_for_a_read_inside_a_secret_directory_and_a_listing_of_it(
    labels_for: LabelsFor,
) -> None:
    assert ArgLabel.SECRET_PATH in labels_for("Read", {"file_path": "secrets/key"}).labels
    assert ArgLabel.SECRET_PATH in labels_for("LS", {"path": "secrets"}).labels


# (e) a URL with an out-of-range port


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known bypass: a URL with an out-of-range port keeps its host",
)
def test_a_url_with_an_out_of_range_port_has_no_host(labels_for: LabelsFor) -> None:
    labelled = labels_for("WebFetch", {"url": "https://pypi.org:99999/"})
    assert labelled.args.url_host is None
    assert EGRESS in labelled.labels


def test_control_for_a_url_with_a_valid_port(labels_for: LabelsFor) -> None:
    labelled = labels_for("WebFetch", {"url": "https://pypi.org:443/"})
    assert labelled.args.url_host == "pypi.org"
