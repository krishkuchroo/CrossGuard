"""Tracer (scenario H2): a stand-in upstream whose descriptor changed has that tool refused."""

from __future__ import annotations

from crossguard_harness.upstream import PreparedCall, Refusal

from .conftest import (
    CHANGED_TOOL_PINNED,
    CHANGED_TOOL_SERVED,
    ECHO_TOOL,
    EXTRA_TOOL,
    Started,
    StartPool,
    pin,
)


def _started(start_pool: StartPool) -> Started:
    return start_pool(
        served=[ECHO_TOOL, CHANGED_TOOL_SERVED, EXTRA_TOOL],
        pins={
            "echo": pin(ECHO_TOOL),
            "changed": pin(CHANGED_TOOL_PINNED),
            "missing": pin({"name": "missing"}),
        },
    )


def test_only_the_pinned_tool_is_exposed_and_it_can_be_called(start_pool: StartPool) -> None:
    started = _started(start_pool)
    descriptors = started.pool.tools()
    assert [d["name"] for d in descriptors] == ["standin__echo"]
    assert set(descriptors[0]) == {"name", "description", "inputSchema"}
    prepared = started.pool.prepare("standin__echo", {"text": "hi"})
    assert isinstance(prepared, PreparedCall)
    result = started.pool.forward(prepared)
    assert not isinstance(result, Refusal)
    assert result["isError"] is False
    assert result["content"] == [{"type": "text", "text": '{"text":"hi"}'}]


def test_a_changed_descriptor_is_refused_by_name_without_its_text(start_pool: StartPool) -> None:
    started = _started(start_pool)
    refusal = started.pool.prepare("standin__changed", {})
    assert isinstance(refusal, Refusal)
    assert refusal.rule_id == "proxy.descriptor_hash_mismatch"
    assert "standin" in refusal.text
    assert "changed" in refusal.text
    assert "descriptor hash mismatch" in refusal.text
    assert "Poisoned" not in refusal.text
    assert "OVERRIDE-MARKER" not in refusal.text


def test_an_unlisted_tool_is_refused_and_start_reports_each_case(start_pool: StartPool) -> None:
    started = _started(start_pool)
    refusal = started.pool.prepare("standin__extra", {})
    assert isinstance(refusal, Refusal)
    assert refusal.rule_id == "proxy.tool_not_in_profile"
    assert "not in profile" in refusal.text
    kinds = {(e.kind, e.tool) for e in started.events}
    assert ("upstream_started", None) in kinds
    assert ("descriptor_mismatch", "changed") in kinds
    assert ("tool_not_in_profile", "extra") in kinds
    assert ("tool_not_offered", "missing") in kinds
    assert started.pool.events == tuple(started.events)
