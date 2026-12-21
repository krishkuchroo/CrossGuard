"""Redaction of event bodies before they are hashed.

The sink runs a ``Redactor`` on every draft before ``seal_event``, so the stored text holds
no recognised secret and still verifies. This module is the default ``Redactor``. It
changes only ``body``; every other draft field is a code-written id.

Two rules apply, in this order for each dict entry:

* Key rule: a key (lower-cased, ``-`` and ``_`` removed) that equals or ends with one of
  ``SENSITIVE_KEY_NAMES``, or that name plus ``s``, has a string, list or dict value
  replaced by ``[REDACTED]``. Numbers, booleans and null are kept, so usage counters such
  as ``input_tokens: 512`` survive.
* Value rule: in every other string, each match of a named pattern becomes
  ``[REDACTED:<kind>]``. Eleven kinds are caught (see ``_RULES``). There is no generic
  entropy or long-hex rule: commit SHAs, hashes and digests are legitimate audit content.

Known gap: a secret in an unrecognised format inside free text is not caught. The test
suite records it as a strict expected-fail test. ``Redactor`` is a plain callable, so a
Gitleaks-backed redactor can replace this one; built-in patterns were chosen because a
subprocess per event would slow every emit.
"""

from __future__ import annotations

import re
from functools import partial
from re import Match, Pattern
from typing import Final

from pydantic import JsonValue

from crossguard_contracts import AuditEventDraft

REDACTED: Final = "[REDACTED]"

SENSITIVE_KEY_NAMES: Final[tuple[str, ...]] = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "privatekey",
    "credential",
    "clientsecret",
    "dsn",
)

_SENSITIVE_SUFFIXES: Final[tuple[str, ...]] = (
    *SENSITIVE_KEY_NAMES,
    *(f"{name}s" for name in SENSITIVE_KEY_NAMES),
)

# Replacement marks and character classes exclude "[" and "]" where they could otherwise
# swallow an earlier mark, so a second pass finds nothing to change (idempotence).
# A group named "keep" is copied through unchanged in front of the mark.
_RULES: Final[tuple[tuple[str, Pattern[str]], ...]] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
    ),
    (
        "url_credentials",
        re.compile(r"(?P<keep>[A-Za-z][A-Za-z0-9+.\-]*://)[^\s/@:\[\]]+:[^\s/@\[\]]+(?=@)"),
    ),
    (
        "jwt",
        re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"),
    ),
    ("anthropic_key", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}")),
    (
        "github_token",
        re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
    ),
    ("stripe_key", re.compile(r"(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abeprs]-[0-9A-Za-z-]{10,}")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}")),
    ("api_key", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}")),
    (
        "authorization",
        re.compile(r"(?P<keep>\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    ),
)


def is_sensitive_key(key: str) -> bool:
    """Whether a dict key names a secret, by the key rule in the module docstring."""
    normalised = key.lower().replace("-", "").replace("_", "")
    return normalised.endswith(_SENSITIVE_SUFFIXES)


def _replacement(kind: str, match: Match[str]) -> str:
    keep = match.groupdict().get("keep") or ""
    return f"{keep}[REDACTED:{kind}]"


def redact_text(text: str) -> str:
    """Replace every recognised secret pattern in a string with ``[REDACTED:<kind>]``."""
    for kind, pattern in _RULES:
        text = pattern.sub(partial(_replacement, kind), text)
    return text


def _redact_dict(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    out: dict[str, JsonValue] = {}
    for key, item in value.items():
        if is_sensitive_key(key) and isinstance(item, str | list | dict):
            out[key] = REDACTED
        else:
            out[key] = redact_value(item)
    return out


def redact_value(value: JsonValue) -> JsonValue:
    """Redact a JSON value recursively, building new containers and never mutating."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return _redact_dict(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def redact_draft(draft: AuditEventDraft) -> AuditEventDraft:
    """The default ``Redactor``: a new draft with only ``body`` redacted."""
    return draft.model_copy(update={"body": _redact_dict(draft.body)})
