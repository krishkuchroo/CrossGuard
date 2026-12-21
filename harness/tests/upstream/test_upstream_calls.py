"""Argument validation, the breaker, timeouts, redaction and client edge cases (D-07, D-08)."""

from __future__ import annotations

import re
import socket
import urllib.request
from collections.abc import Sequence

import pytest
from pydantic import JsonValue

from crossguard_harness.upstream import (
    CircuitBreaker,
    PreparedCall,
    Refusal,
    UpstreamEvent,
    validate_arguments,
)
from crossguard_harness.upstream_client import UpstreamClient, UpstreamFailure

from .conftest import ECHO_TOOL, FakeClock, Started, StartPool, pin

MARKER = "ARG-VALUE-MARKER"
ERROR_MARKER = "STANDIN-ERROR-TEXT"


def _tool(name: str, schema: JsonValue | None = None) -> dict[str, JsonValue]:
    return {
        "name": name,
        "description": "A tool.",
        "inputSchema": {"type": "object"} if schema is None else schema,
    }


def _pins(tools: Sequence[dict[str, JsonValue]]) -> dict[str, str]:
    return {str(t["name"]): pin(t) for t in tools}


def _echo(start_pool: StartPool, **options: object) -> Started:
    return start_pool(served=[ECHO_TOOL], pins={"echo": pin(ECHO_TOOL)}, **options)


def _event_text(events: Sequence[UpstreamEvent]) -> str:
    return " ".join(f"{e.kind} {e.server} {e.tool} {e.detail}" for e in events)


def _refusal(outcome: object) -> Refusal:
    assert isinstance(outcome, Refusal)
    return outcome


def _forwarded(started: Started, arguments: JsonValue = None) -> object:
    prepared = started.pool.prepare(
        "standin__echo", {"text": "hi"} if arguments is None else arguments
    )
    assert isinstance(prepared, PreparedCall)
    return started.pool.forward(prepared)


# -- argument validation -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "text"),
    [
        ({"items": [1]}, "server standin, tool echo: arguments refused at / (required)"),
        (
            {"text": "hi", "items": [MARKER]},
            "server standin, tool echo: arguments refused at /items/0 (type)",
        ),
        (
            {"text": "hi", "other": MARKER},
            "server standin, tool echo: arguments refused at / (additionalProperties)",
        ),
    ],
)
def test_arguments_are_checked_against_the_pinned_schema_without_echoing_values(
    start_pool: StartPool, arguments: JsonValue, text: str
) -> None:
    refusal = _refusal(_echo(start_pool).pool.prepare("standin__echo", arguments))
    assert refusal.rule_id == "proxy.arguments_invalid"
    assert refusal.text == text
    assert MARKER not in refusal.text


def test_arguments_that_are_not_an_object_are_refused(start_pool: StartPool) -> None:
    refusal = _refusal(_echo(start_pool).pool.prepare("standin__echo", [MARKER]))
    assert refusal.text == "server standin, tool echo: arguments refused at / (type)"


def test_the_first_failing_path_is_chosen_in_a_fixed_order() -> None:
    schema: dict[str, JsonValue] = {
        "type": "object",
        "properties": {"b": {"type": "string"}, "a": {"type": "integer"}},
    }
    assert validate_arguments(schema, {"b": 1, "a": "x"}) == "arguments refused at /a (type)"


def test_a_remote_reference_is_not_followed(
    start_pool: StartPool, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def record(*_args: object, **_kwargs: object) -> None:
        calls.append("network")
        raise OSError("no network in tests")

    monkeypatch.setattr(socket, "create_connection", record)
    monkeypatch.setattr(urllib.request, "urlopen", record)
    schema: JsonValue = {
        "type": "object",
        "properties": {"a": {"$ref": "http://example.invalid/schema.json"}},
    }
    tool = _tool("remote", schema)
    started = start_pool(served=[tool], pins={"remote": pin(tool)})
    refusal = _refusal(started.pool.prepare("standin__remote", {"a": 1}))
    assert refusal.rule_id == "proxy.arguments_invalid"
    assert refusal.text.endswith("the input schema could not be applied")
    assert calls == []


# -- what is exposed ---------------------------------------------------------------------


def test_tools_with_unusable_schemas_names_or_copies_are_not_exposed(start_pool: StartPool) -> None:
    bad_schema = _tool("badschema", {"type": "object", "properties": {"a": {"type": "nonsense"}}})
    not_object = _tool("notobject", {"type": "string"})
    spaced = _tool("has space")
    long_name = _tool("n" * 65)
    twice = _tool("twice")
    served = [bad_schema, not_object, spaced, long_name, twice, twice]
    started = start_pool(served=served, pins=_pins([bad_schema, not_object, twice]))
    assert started.pool.tools() == []
    by_tool = {e.tool: e for e in started.events if e.kind == "tool_rejected"}
    assert by_tool["badschema"].detail == "invalid input schema"
    assert by_tool["notobject"].detail == "invalid input schema"
    assert by_tool["twice"].detail == "duplicate tool name"
    hashed = [e for e in started.events if e.tool is not None and e.tool.startswith("sha256:")]
    assert len(hashed) == 2
    assert all(re.fullmatch(r"sha256:[0-9a-f]{12}", e.tool or "") for e in hashed)
    assert "has space" not in _event_text(started.events)
    assert "n" * 65 not in _event_text(started.events)
    refusal = _refusal(started.pool.prepare("standin__twice", {}))
    assert "duplicate tool name" in refusal.text


@pytest.mark.parametrize("name", ["bad_name", "crossguard", "CrossGuard"])
def test_a_server_name_that_cannot_be_used_is_unavailable_and_never_started(
    start_pool: StartPool, name: str
) -> None:
    started = _echo(start_pool, name=name)
    assert started.launcher.started == []
    assert started.pool.tools() == []
    assert [e.kind for e in started.events] == ["upstream_unavailable"]


def test_a_call_to_an_unavailable_server_is_refused_by_name(start_pool: StartPool) -> None:
    started = start_pool(served=[], pins={}, behaviour="hang-initialize", start_timeout=0.3)
    refusal = _refusal(started.pool.prepare("standin__echo", {}))
    assert refusal.rule_id == "proxy.server_unavailable"
    assert refusal.text == "server standin is unavailable"


def test_unknown_names_are_refused_without_repeating_odd_text(start_pool: StartPool) -> None:
    started = _echo(start_pool)
    plain = _refusal(started.pool.prepare("standin__nothing", {}))
    assert plain.rule_id == "proxy.tool_unknown"
    assert plain.text == "server standin, tool nothing: not offered by the proxy"
    odd = _refusal(started.pool.prepare("elsewhere__a b<script>", {}))
    assert "script" not in odd.text
    assert re.search(r"tool sha256:[0-9a-f]{12}:", odd.text)
    assert _refusal(started.pool.prepare("noseparator", {})).rule_id == "proxy.tool_unknown"


def test_a_listing_longer_than_the_page_or_tool_cap_makes_the_server_unavailable(
    start_pool: StartPool,
) -> None:
    many = [_tool(f"t{i}") for i in range(12)]
    paged = start_pool(served=many, pins={}, behaviour="paged")
    assert [e.detail for e in paged.events] == ["too many tools"]
    wide = [_tool(f"w{i}") for i in range(257)]
    single = start_pool(served=wide, pins={})
    assert [e.detail for e in single.events] == ["too many tools"]
    few = [_tool(f"p{i}") for i in range(3)]
    ok = start_pool(served=few, pins=_pins(few), behaviour="paged")
    assert [d["name"] for d in ok.pool.tools()] == ["standin__p0", "standin__p1", "standin__p2"]


# -- the breaker -------------------------------------------------------------------------


def _fail_calls(monkeypatch: pytest.MonkeyPatch, state: dict[str, int]) -> None:
    real = UpstreamClient.call_tool

    def call_tool(
        self: UpstreamClient, name: str, arguments: dict[str, JsonValue], *, timeout: float
    ) -> dict[str, JsonValue]:
        state["calls"] += 1
        if state["fail"] > 0:
            state["fail"] -= 1
            raise UpstreamFailure("transport")
        return real(self, name, arguments, timeout=timeout)

    monkeypatch.setattr(UpstreamClient, "call_tool", call_tool)


def test_three_failures_open_the_breaker_and_a_trial_after_60_seconds_decides(
    start_pool: StartPool, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = {"calls": 0, "fail": 4}
    _fail_calls(monkeypatch, state)
    clock = FakeClock()
    started = _echo(start_pool, clock=clock)
    for _ in range(3):
        failure = _refusal(_forwarded(started))
        assert failure.text == "upstream standin failed: transport"
    assert [e.kind for e in started.events].count("breaker_opened") == 1
    refused = _refusal(started.pool.prepare("standin__echo", {"text": "hi"}))
    assert refused.rule_id == "proxy.circuit_open"
    assert refused.text == "circuit open for server standin; retry after 60 s"
    assert state["calls"] == 3
    clock.advance(60)
    assert _refusal(_forwarded(started)).text == "upstream standin failed: transport"
    assert [e.kind for e in started.events].count("breaker_opened") == 2
    assert isinstance(started.pool.prepare("standin__echo", {"text": "hi"}), Refusal)
    clock.advance(60)
    assert not isinstance(_forwarded(started), Refusal)
    assert [e.kind for e in started.events].count("breaker_closed") == 1
    assert not isinstance(_forwarded(started), Refusal)
    assert state["calls"] == 6


def test_a_success_between_failures_resets_the_count(
    start_pool: StartPool, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = {"calls": 0, "fail": 2}
    _fail_calls(monkeypatch, state)
    started = _echo(start_pool, clock=FakeClock())
    _forwarded(started)
    _forwarded(started)
    assert not isinstance(_forwarded(started), Refusal)
    state["fail"] = 2
    _forwarded(started)
    _forwarded(started)
    assert isinstance(started.pool.prepare("standin__echo", {"text": "hi"}), PreparedCall)
    assert "breaker_opened" not in [e.kind for e in started.events]


def test_the_breaker_alone() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(threshold=2, open_seconds=10, clock=clock)
    assert breaker.allow()
    assert breaker.record_failure() is False
    assert breaker.record_success() is False
    assert breaker.record_failure() is False
    assert breaker.record_failure() is True
    assert not breaker.allow()
    assert breaker.retry_after() == 10
    clock.advance(4)
    assert breaker.retry_after() == 6
    clock.advance(6)
    assert breaker.allow()
    assert not breaker.allow()
    assert breaker.record_success() is True
    assert breaker.allow()


# -- timeouts and redaction --------------------------------------------------------------


def test_a_call_that_does_not_answer_times_out(start_pool: StartPool) -> None:
    started = _echo(start_pool, behaviour="hang-call", call_timeout=0.3)
    assert _refusal(_forwarded(started)).text == "upstream standin failed: timeout"
    assert _refusal(_forwarded(started)).rule_id == "proxy.upstream_failed"


def test_an_upstream_error_text_never_reaches_a_refusal_or_an_event(start_pool: StartPool) -> None:
    started = _echo(start_pool, behaviour="error-call")
    refusal = _refusal(_forwarded(started))
    assert refusal.text == "upstream standin failed: error"
    assert ERROR_MARKER not in refusal.text
    assert ERROR_MARKER not in _event_text(started.pool.events)
    assert ERROR_MARKER not in _event_text(started.events)


def test_a_process_that_exits_is_a_transport_failure(start_pool: StartPool) -> None:
    started = _echo(start_pool, behaviour="exit-after-initialize")
    assert _refusal(_forwarded(started)).text == "upstream standin failed: transport"


def test_a_server_that_does_not_answer_initialize_is_unavailable(start_pool: StartPool) -> None:
    started = _echo(start_pool, behaviour="hang-initialize", start_timeout=0.5)
    assert [(e.kind, e.detail) for e in started.events] == [
        ("upstream_unavailable", "the server did not answer initialize")
    ]
    assert started.launcher.processes[0].wait(timeout=5) is not None


def test_a_line_that_is_not_json_is_skipped(start_pool: StartPool) -> None:
    started = _echo(start_pool, behaviour="garbage")
    assert [d["name"] for d in started.pool.tools()] == ["standin__echo"]


def test_a_line_over_the_cap_is_a_transport_failure_and_the_process_is_killed(
    start_pool: StartPool,
) -> None:
    started = _echo(start_pool, behaviour="huge-line")
    assert _refusal(_forwarded(started)).text == "upstream standin failed: transport"
    assert started.launcher.processes[0].wait(timeout=5) is not None


def test_a_request_from_the_server_is_answered_method_not_found(start_pool: StartPool) -> None:
    started = _echo(start_pool, behaviour="server-request")
    result = _forwarded(started)
    assert isinstance(result, dict)
    assert result["content"] == [{"type": "text", "text": "server-request-code:-32601"}]


def test_results_that_are_too_large_or_malformed_are_errors(start_pool: StartPool) -> None:
    big = _echo(start_pool, behaviour="big-result")
    assert _refusal(_forwarded(big)).text == "upstream standin failed: error"
    bare = _echo(start_pool, behaviour="no-content")
    assert _refusal(_forwarded(bare)).text == "upstream standin failed: error"


def test_only_content_and_is_error_are_returned(start_pool: StartPool) -> None:
    extra = _echo(start_pool, behaviour="extra-fields")
    assert _forwarded(extra) == {"content": [{"type": "text", "text": "fields"}], "isError": False}
    flagged = _echo(start_pool, behaviour="is-error")
    assert _forwarded(flagged) == {
        "content": [{"type": "text", "text": "tool said no"}],
        "isError": True,
    }
    assert "breaker_opened" not in [e.kind for e in flagged.events]
