"""The ledger entry: one ``AuditEvent`` on the reserved ledger chain per finished chain.

``build_ledger_entry`` has the ``LedgerSeal`` signature and is what the sink hands to
``ChainStore.finish``. It is the writer: it parses the head event's stored text to copy
ids. Verification never does this; it reads stored text with ``verify_stored_chain``.
Ledger entries hold only code-written values, so they do not pass through the redactor.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Final
from uuid import UUID

from crossguard_contracts import (
    AuditEvent,
    AuditEventDraft,
    ChainLink,
    Surface,
    seal_event,
)

from .errors import AuditError
from .store import LEDGER_CHAIN_ID, ChainHead

LEDGER_COMPONENT: Final = "audit.ledger"


def build_ledger_entry(
    head: ChainHead, head_stored: str, ledger_seq: int, ledger_prev_hash: str | None
) -> AuditEvent:
    """Seal the ledger entry that records ``head`` as the end of a finished chain."""
    parsed = AuditEvent.model_validate_json(head_stored)
    if (
        parsed.chain_id != head.chain_id
        or parsed.seq != head.seq
        or parsed.hash != head.hash
        or str(parsed.event_id) != head.event_id
    ):
        raise AuditError(f"stored head event of chain {head.chain_id!r} does not match its head")
    draft = AuditEventDraft(
        ts=datetime.now(UTC),
        surface=Surface.OPERATIONAL,
        trace_id=parsed.trace_id,
        span_id=secrets.token_hex(8),
        parent_span_id=parsed.span_id,
        run_id=parsed.run_id,
        repo=parsed.repo,
        pr_number=parsed.pr_number,
        commit_sha=parsed.commit_sha,
        component=LEDGER_COMPONENT,
        body={
            "kind": "chain_finished",
            "chain_id": head.chain_id,
            "head_seq": head.seq,
            "head_hash": head.hash,
            "event_count": head.seq + 1,
        },
        chain_id=LEDGER_CHAIN_ID,
        links=[ChainLink(chain_id=head.chain_id, event_id=UUID(head.event_id), hash=head.hash)],
    )
    return seal_event(draft, seq=ledger_seq, prev_hash=ledger_prev_hash)
