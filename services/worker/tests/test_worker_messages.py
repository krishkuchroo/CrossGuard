"""What a workflow or activity message may hold: ids, digests and ints, never content."""

from __future__ import annotations

import dataclasses
import json
import typing
from pathlib import Path

import pytest
from temporalio.converter import DataConverter

from crossguard_worker import codec
from crossguard_worker.context import ContextDescriptor
from crossguard_worker.messages import (
    ACTIVITY_QUEUES,
    DIGEST_RE,
    REF_KEYS,
    RUN_ID_RE,
    STATUSES,
    ReviewWorkflowInput,
    StageCall,
    StageResult,
    parse_run_id,
)
from crossguard_worker.testing import run_by_hand, seeded_review

MARKER = "marker-4c1d09"
MESSAGE_TYPES = (ReviewWorkflowInput, StageCall, StageResult)
CONTENT_NAMES = ("body", "diff", "text", "content", "sarif", "prompt", "message", "path", "token")
ALLOWED = (int, str, str | None, dict[str, str])


def field_problems(cls: type) -> list[str]:
    """Why a dataclass could not be a message: a field type or name that can carry content."""
    hints = typing.get_type_hints(cls)
    problems: list[str] = []
    for field in dataclasses.fields(cls):
        if hints[field.name] not in ALLOWED:
            problems.append(f"{field.name}: type {hints[field.name]!r}")
        if any(part in field.name for part in CONTENT_NAMES):
            problems.append(f"{field.name}: a content-shaped name")
    return problems


def payload_bytes(message: object) -> bytes:
    return DataConverter.default.payload_converter.to_payloads([message])[0].data


def test_every_message_field_is_an_int_a_string_or_a_dict_of_strings() -> None:
    for cls in MESSAGE_TYPES:
        assert field_problems(cls) == [], cls.__name__


def test_the_shape_check_rejects_content_carrying_fields() -> None:
    @dataclasses.dataclass(frozen=True)
    class ListField:
        run_id: str
        findings: list[str]

    @dataclasses.dataclass(frozen=True)
    class DiffField:
        run_id: str
        body: str

    assert field_problems(ListField) != []
    assert field_problems(DiffField) != []


def test_recorded_messages_pass_the_value_checks(tmp_path: Path) -> None:
    messages = run_by_hand(seeded_review(tmp_path, marker=MARKER))
    assert any(isinstance(m, StageCall) for m in messages)
    assert any(isinstance(m, StageResult) for m in messages)
    for message in messages:
        if isinstance(message, StageCall):
            assert RUN_ID_RE.fullmatch(message.run_id)
            assert message.stage in ACTIVITY_QUEUES
            assert set(message.refs) <= set(REF_KEYS)
            assert all(DIGEST_RE.fullmatch(v) for v in message.refs.values())
        else:
            assert isinstance(message, StageResult)
            assert RUN_ID_RE.fullmatch(message.run_id)
            assert message.stage in ACTIVITY_QUEUES
            assert message.status in STATUSES
            assert message.ref is None or DIGEST_RE.fullmatch(message.ref)


def test_the_workflow_input_holds_ids_and_one_digest(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    pr = seeded.pr
    message = ReviewWorkflowInput(
        run_id=pr.run_id,
        repo=pr.repo,
        repo_id=pr.repo_id,
        pr_number=pr.pr_number,
        head_sha=pr.head_sha,
        attempt=pr.attempt,
        entry=str(pr.entry),
        trigger_ref=seeded.trigger_ref,
    )
    assert RUN_ID_RE.fullmatch(message.run_id)
    assert DIGEST_RE.fullmatch(message.trigger_ref)
    assert MARKER.encode() not in payload_bytes(message)


def test_the_marker_is_in_the_store_and_in_no_message(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)
    messages = run_by_hand(seeded)
    assert messages
    for message in messages:
        assert MARKER.encode() not in payload_bytes(message)
    # positive controls: the marker was seeded in the pull request body and a commit message,
    # both are in the store, and a message that held it would have been caught above
    assert MARKER in seeded.store.get(seeded.trigger_ref)
    first = next(m for m in messages if isinstance(m, StageResult) and m.stage == "prepare")
    assert first.ref is not None
    descriptor: ContextDescriptor = codec.load("context", seeded.store.get(first.ref))
    assert any(MARKER in seeded.store.get(ref) for ref in descriptor.commit_message_refs)

    @dataclasses.dataclass(frozen=True)
    class Leaky:
        run_id: str
        note: str

    assert MARKER.encode() in payload_bytes(Leaky("pr:x/y:1:" + "a" * 40 + ":1", MARKER))
    assert MARKER.encode() in json.dumps({"marker": MARKER}).encode()


def test_a_call_with_every_ref_and_a_long_repository_stays_under_4_kib() -> None:
    repo = "o" * 100 + "/" + "r" * 99
    run_id = f"pr:{repo}:123456:{'a' * 40}:12"
    assert RUN_ID_RE.fullmatch(run_id)
    refs = {key: f"{index:064x}" for index, key in enumerate(REF_KEYS)}
    assert len(refs) == 12
    size = len(payload_bytes(StageCall(run_id, "conclude", refs)))
    assert size < 4096
    big = ReviewWorkflowInput(run_id, repo, 10**9, 123456, "a" * 40, 12, "reconciler", "f" * 64)
    assert len(payload_bytes(big)) < 4096
    assert len(payload_bytes(StageResult(run_id, "conclude", "f" * 64, "completed"))) < 4096


def test_the_digest_and_run_id_patterns_refuse_other_shapes() -> None:
    assert DIGEST_RE.fullmatch("0" * 64)
    for bad in ("", "0" * 63, "0" * 65, "G" * 64, ("0" * 63) + "\n"):
        assert not DIGEST_RE.fullmatch(bad)
    with pytest.raises(ValueError, match="run id"):
        parse_run_id("pr:../etc:1:abc:1")
