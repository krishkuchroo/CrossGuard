"""Redaction table, key rule, SHA pass-through, draft purity and the known gap (D-14).

Every fake secret is assembled at runtime from pieces, so no literal in this file matches
a scanner rule.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import JsonValue

from crossguard_audit import (
    REDACTED,
    is_sensitive_key,
    redact_draft,
    redact_text,
    redact_value,
)
from crossguard_contracts import AuditEventDraft, Surface

_PEM_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
_PEM_END = "-----END " + "PRIVATE KEY-----"
_PEM_BODY = "MIIB" + "x" * 40

_CASES: list[tuple[str, str, str]] = [
    ("ghp", "see " + "ghp_" + "a" * 36 + " here", "see [REDACTED:github_token] here"),
    ("gho", "see " + "gho_" + "b" * 40 + " here", "see [REDACTED:github_token] here"),
    ("ghu", "see " + "ghu_" + "c" * 36 + " here", "see [REDACTED:github_token] here"),
    ("ghs", "see " + "ghs_" + "d" * 36 + " here", "see [REDACTED:github_token] here"),
    ("ghr", "see " + "ghr_" + "e" * 36 + " here", "see [REDACTED:github_token] here"),
    (
        "github_pat",
        "see " + "github_pat_" + "Ab1_" * 6 + " here",
        "see [REDACTED:github_token] here",
    ),
    ("anthropic", "key " + "sk-ant-" + "b" * 24 + " end", "key [REDACTED:anthropic_key] end"),
    ("api_key", "key " + "sk-" + "c" * 24 + " end", "key [REDACTED:api_key] end"),
    ("aws", "id " + "AKIA" + "Q" * 16 + " end", "id [REDACTED:aws_access_key_id] end"),
    ("aws_asia", "id " + "ASIA" + "Z9" * 8 + " end", "id [REDACTED:aws_access_key_id] end"),
    ("google", "k " + "AIza" + "d" * 35 + " end", "k [REDACTED:google_api_key] end"),
    ("stripe_live", "k " + "sk_" + "live_" + "e" * 20 + " end", "k [REDACTED:stripe_key] end"),
    ("stripe_rk", "k " + "rk_" + "test_" + "f" * 20 + " end", "k [REDACTED:stripe_key] end"),
    ("slack", "t " + "xox" + "b-" + "1234567890" + "ab" + " end", "t [REDACTED:slack_token] end"),
    (
        "pem_with_end",
        "before " + _PEM_BEGIN + "\n" + _PEM_BODY + "\n" + _PEM_END + " after",
        "before [REDACTED:private_key] after",
    ),
    (
        "pem_without_end",
        "before " + _PEM_BEGIN + "\n" + _PEM_BODY,
        "before [REDACTED:private_key]",
    ),
    (
        "jwt",
        "t " + "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10 + " end",
        "t [REDACTED:jwt] end",
    ),
    (
        "bearer",
        "Authorization: Bearer " + "A1b2" * 6,
        "Authorization: Bearer [REDACTED:authorization]",
    ),
    (
        "basic",
        "Authorization: Basic " + "Zm9v" * 6,
        "Authorization: Basic [REDACTED:authorization]",
    ),
    (
        "url_credentials",
        "postgresql://" + "svc" + ":" + "pw" + "x" * 6 + "@db.example/audit",
        "postgresql://[REDACTED:url_credentials]@db.example/audit",
    ),
]


@pytest.mark.parametrize(
    ("raw", "expected"), [(c[1], c[2]) for c in _CASES], ids=[c[0] for c in _CASES]
)
def test_pattern_table(raw: str, expected: str) -> None:
    once = redact_text(raw)
    assert once == expected
    assert redact_text(once) == once


@pytest.mark.parametrize(
    "text",
    [
        "1" * 40,
        "3f786850e387550fdab836ed7e6dc881de23001b",
        "a1b2c3d4" * 8,
        "commit " + "3f786850e387550fdab836ed7e6dc881de23001b" + " on main",
        "digest sha256:" + "0123456789abcdef" * 4 + " ok",
        "a risk-assessment-of-the-whole-pipeline-run was filed",
    ],
)
def test_shas_and_digests_survive(text: str) -> None:
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "api_key",
        "API-Key",
        "clientSecret",
        "private_key",
        "session_token",
        "cookies",
        "credentials",
        "dsn",
        "Authorization",
    ],
)
def test_sensitive_keys_replace_str_list_and_dict_values(key: str) -> None:
    assert is_sensitive_key(key)
    body: dict[str, JsonValue] = {key: "hunter", "other": "fine"}
    assert redact_value(body) == {key: REDACTED, "other": "fine"}
    assert redact_value({key: ["a", "b"]}) == {key: REDACTED}
    assert redact_value({key: {"inner": "x"}}) == {key: REDACTED}


def test_sensitive_keys_keep_numbers_booleans_and_null() -> None:
    body: dict[str, JsonValue] = {
        "input_tokens": 512,
        "token": True,
        "password": None,
        "secret": 1.5,
    }
    assert redact_value(body) == body


def test_other_keys_go_through_the_value_rule_and_nesting_is_walked() -> None:
    fake = "ghp_" + "a" * 36
    assert not is_sensitive_key("author")
    assert not is_sensitive_key("stage")
    body: dict[str, JsonValue] = {
        "author": "n " + fake,
        "stage": "scan",
        "nested": {"list": ["x " + fake, {"password": "p", "keep": 3}]},
    }
    assert redact_value(body) == {
        "author": "n [REDACTED:github_token]",
        "stage": "scan",
        "nested": {"list": ["x [REDACTED:github_token]", {"password": REDACTED, "keep": 3}]},
    }


def _draft(body: dict[str, JsonValue]) -> AuditEventDraft:
    return AuditEventDraft(
        ts=datetime.now(UTC),
        surface=Surface.COGNITIVE,
        trace_id="t" * 8,
        span_id="s" * 8,
        parent_span_id="p" * 8,
        run_id="run-1",
        repo="example-org/acme-ledger",
        pr_number=3,
        commit_sha="2" * 40,
        component="test.redaction",
        body=body,
        chain_id="run-1",
    )


def test_redact_draft_is_pure_and_touches_only_body() -> None:
    fake = "ghp_" + "a" * 36
    draft = _draft({"note": fake, "password": "x", "count": 2})
    before = draft.model_dump()
    out = redact_draft(draft)
    assert draft.model_dump() == before
    assert out is not draft
    assert out.body == {"note": "[REDACTED:github_token]", "password": REDACTED, "count": 2}
    for name in AuditEventDraft.model_fields:
        if name != "body":
            assert getattr(out, name) == getattr(draft, name)
    assert redact_draft(out).body == out.body


@pytest.mark.xfail(
    strict=True,
    reason="known gap (D-14): a secret in an unrecognised format inside free text is not caught",
)
def test_unrecognised_secret_in_free_text_is_caught() -> None:
    secret = "hunter" + "2-" + "q" * 6
    out = redact_draft(_draft({"note": "the db password is " + secret}))
    assert secret not in str(out.body)
