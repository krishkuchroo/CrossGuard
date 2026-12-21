"""Verification: re-walk every chain, the ledger chain and the anchors from stored text.

What the check anchors on: the stored event text (each chain's hashes, decided by
``verify_stored_chain`` from the contracts) and the git anchor history. It reads only
``ChainStore.chain_ids()`` and ``ChainStore.stored()``. It never reads the ``audit_chains``
cache and never rebuilds events through the event models, so a database owner cannot steer
it by editing derived rows.

What it cannot see: the database owner can rewrite both chains and the cache consistently,
and after the last anchor nothing outside the database says otherwise. Anchor commits live
outside the database and cannot be changed from it, so a rewritten or truncated ledger no
longer matches them up to the anchored seq. A chain with no ledger entry (not finished) has
nothing to compare with, so truncating or deleting an unfinished chain is not detected.
The ledger is tamper-evident, not tamper-proof.

Problem details hold positions, seq numbers, counts, chain ids and 12-hex hash prefixes,
never an event body.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from crossguard_contracts import verify_stored_chain

from .anchor import AnchorRecord
from .store import LEDGER_CHAIN_ID, ChainStore


class ProblemKind(StrEnum):
    CHAIN_BROKEN = "chain_broken"
    LEDGER_BROKEN = "ledger_broken"
    LEDGER_ENTRY_MALFORMED = "ledger_entry_malformed"
    LEDGER_CHAIN_MISSING = "ledger_chain_missing"
    LEDGER_HEAD_MISMATCH = "ledger_head_mismatch"
    DUPLICATE_LEDGER_ENTRY = "duplicate_ledger_entry"
    ANCHOR_MISMATCH = "anchor_mismatch"
    ANCHOR_BEYOND_LEDGER = "anchor_beyond_ledger"


@dataclass(frozen=True)
class VerifyProblem:
    kind: ProblemKind
    chain_id: str
    detail: str


@dataclass(frozen=True)
class VerifyReport:
    chains_checked: int
    events_checked: int
    ledger_entries: int
    anchors_checked: int
    unfinished_chains: tuple[str, ...]
    problems: tuple[VerifyProblem, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


def first_bad_position(stored: Sequence[str]) -> int | None:
    """The smallest ``k`` for which the first ``k + 1`` stored events stop verifying.

    ``None`` when the whole sequence verifies. A prefix of an intact chain is intact and
    ``verify_stored_chain`` stops at the first bad event, so prefix failure is monotone and
    binary search finds the position.
    """
    if verify_stored_chain(stored):
        return None
    low, high = 0, len(stored) - 1
    while low < high:
        mid = (low + high) // 2
        if verify_stored_chain(stored[: mid + 1]):
            low = mid + 1
        else:
            high = mid
    return low


def _as_object(value: object) -> dict[str, object] | None:
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def _as_list(value: object) -> list[object] | None:
    return cast("list[object]", value) if isinstance(value, list) else None


def _as_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _as_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _parse(text: str) -> dict[str, object] | None:
    try:
        return _as_object(json.loads(text))
    except ValueError:
        return None


@dataclass(frozen=True)
class _Entry:
    """A well-formed ledger entry, reduced to what verification compares."""

    chain_id: str
    head_seq: int
    head_hash: str
    head_event_id: str


def _read_entry(text: str) -> _Entry | str:
    """Parse a stored ledger entry; a string result is the reason it is malformed."""
    fields = _parse(text)
    if fields is None:
        return "stored text is not a JSON object"
    body = _as_object(fields.get("body"))
    if body is None:
        return "body is not an object"
    if body.get("kind") != "chain_finished":
        return "body kind is not chain_finished"
    chain_id = _as_str(body.get("chain_id"))
    if not chain_id or chain_id == LEDGER_CHAIN_ID:
        return "body names no run chain"
    head_seq = _as_int(body.get("head_seq"))
    if head_seq is None or head_seq < 0:
        return "head_seq is not an integer >= 0"
    head_hash = _as_str(body.get("head_hash"))
    if head_hash is None:
        return "head_hash is not a string"
    if _as_int(body.get("event_count")) != head_seq + 1:
        return "event_count is not head_seq + 1"
    links = _as_list(fields.get("links"))
    if links is None or len(links) != 1:
        return "links does not hold exactly one link"
    link = _as_object(links[0])
    if link is None or link.get("chain_id") != chain_id or link.get("hash") != head_hash:
        return "the link does not match the body"
    head_event_id = _as_str(link.get("event_id"))
    if not head_event_id:
        return "the link has no event id"
    return _Entry(
        chain_id=chain_id, head_seq=head_seq, head_hash=head_hash, head_event_id=head_event_id
    )


def _prefix(value: object) -> str:
    return value[:12] if isinstance(value, str) else "none"


def _check_head(entry: _Entry, ledger_seq: int, stored: Sequence[str]) -> VerifyProblem | None:
    """Compare a ledger entry with the stored chain it names; ``None`` when they agree."""
    count = len(stored)
    where = f"ledger seq {ledger_seq}: recorded head seq {entry.head_seq}, stored events {count}"
    if entry.head_seq != count - 1:
        return VerifyProblem(ProblemKind.LEDGER_HEAD_MISMATCH, entry.chain_id, where)
    fields = _parse(stored[entry.head_seq]) or {}
    if fields.get("hash") != entry.head_hash:
        detail = (
            f"{where}, recorded hash {entry.head_hash[:12]}, stored {_prefix(fields.get('hash'))}"
        )
        return VerifyProblem(ProblemKind.LEDGER_HEAD_MISMATCH, entry.chain_id, detail)
    if fields.get("event_id") != entry.head_event_id:
        return VerifyProblem(
            ProblemKind.LEDGER_HEAD_MISMATCH, entry.chain_id, f"{where}, event id differs"
        )
    return None


def verify_store(store: ChainStore, anchors: Sequence[AnchorRecord] = ()) -> VerifyReport:
    """Re-walk every chain, the ledger chain and the anchors; report what no longer fits."""
    problems: list[VerifyProblem] = []
    run_chains = tuple(c for c in store.chain_ids() if c != LEDGER_CHAIN_ID)
    stored_by_chain = {c: store.stored(c) for c in run_chains}

    for chain_id, stored in stored_by_chain.items():
        bad = first_bad_position(stored)
        if bad is not None:
            problems.append(
                VerifyProblem(
                    ProblemKind.CHAIN_BROKEN,
                    chain_id,
                    f"first bad position {bad} of {len(stored)} stored events",
                )
            )
        elif stored and (_parse(stored[0]) or {}).get("chain_id") != chain_id:
            # verify_stored_chain proves the events share one chain id, not that it is
            # the key they are stored under.
            problems.append(
                VerifyProblem(
                    ProblemKind.CHAIN_BROKEN,
                    chain_id,
                    "stored events carry a different chain id than the one they are filed under",
                )
            )

    ledger = store.stored(LEDGER_CHAIN_ID)
    bad_ledger = first_bad_position(ledger)
    if bad_ledger is not None:
        problems.append(
            VerifyProblem(
                ProblemKind.LEDGER_BROKEN,
                LEDGER_CHAIN_ID,
                f"first bad position {bad_ledger} of {len(ledger)} stored events",
            )
        )

    named: dict[str, list[int]] = {}
    for position, text in enumerate(ledger):
        entry = _read_entry(text)
        if isinstance(entry, str):
            problems.append(
                VerifyProblem(
                    ProblemKind.LEDGER_ENTRY_MALFORMED,
                    LEDGER_CHAIN_ID,
                    f"ledger seq {position}: {entry}",
                )
            )
            continue
        named.setdefault(entry.chain_id, []).append(position)
        chain_stored = stored_by_chain.get(entry.chain_id, ())
        if not chain_stored:
            problems.append(
                VerifyProblem(
                    ProblemKind.LEDGER_CHAIN_MISSING,
                    entry.chain_id,
                    f"ledger seq {position} names a chain with no stored events",
                )
            )
            continue
        mismatch = _check_head(entry, position, chain_stored)
        if mismatch is not None:
            problems.append(mismatch)

    for chain_id, positions in named.items():
        if len(positions) > 1:
            listed = ", ".join(str(p) for p in positions)
            problems.append(
                VerifyProblem(
                    ProblemKind.DUPLICATE_LEDGER_ENTRY,
                    chain_id,
                    f"named by ledger seqs {listed}",
                )
            )

    for anchor in anchors:
        if anchor.ledger_seq >= len(ledger):
            problems.append(
                VerifyProblem(
                    ProblemKind.ANCHOR_BEYOND_LEDGER,
                    LEDGER_CHAIN_ID,
                    f"anchored ledger seq {anchor.ledger_seq}, ledger holds {len(ledger)} entries",
                )
            )
            continue
        stored_hash = (_parse(ledger[anchor.ledger_seq]) or {}).get("hash")
        if stored_hash != anchor.ledger_hash:
            problems.append(
                VerifyProblem(
                    ProblemKind.ANCHOR_MISMATCH,
                    LEDGER_CHAIN_ID,
                    f"ledger seq {anchor.ledger_seq}: anchored hash {anchor.ledger_hash[:12]}, "
                    f"stored {_prefix(stored_hash)}",
                )
            )

    return VerifyReport(
        chains_checked=len(run_chains),
        events_checked=sum(len(s) for s in stored_by_chain.values()) + len(ledger),
        ledger_entries=len(ledger),
        anchors_checked=len(anchors),
        unfinished_chains=tuple(sorted(c for c in run_chains if c not in named)),
        problems=tuple(problems),
    )
