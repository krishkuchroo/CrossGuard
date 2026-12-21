"""``crossguard audit``: re-walk chains, the ledger and anchors; anchor the ledger head.

``verify`` reads every chain, the ledger chain and, when ``--anchors`` is given, the anchor
history, and prints counts and problems. ``anchor`` commits the ledger head, read from the
stored text, to a separate git repository. ``head`` prints that head. The store comes from
``--db`` or the environment (see ``config``); no option accepts a DSN and none is printed.

Exit codes: 0 intact, 1 problems found, 2 usage or configuration error. Output holds
counts, kinds, chain ids and positions, never an event body; text read from the database is
escaped before it is printed. The ledger is tamper-evident, not tamper-proof.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path
from typing import Final

import psycopg

from .anchor import GitAnchorRepo, ledger_head_from_stored
from .config import ENV_DB, ENV_DSN, ENV_DSN_FILE, ResolvedStore, resolve_store
from .errors import AnchorError, StoreConfigError, StoreUnavailableError
from .store import LEDGER_CHAIN_ID
from .verify import verify_store

EXIT_OK: Final = 0
EXIT_PROBLEMS: Final = 1
EXIT_USAGE: Final = 2


def add_arguments(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="audit_command", required=True)
    verify = commands.add_parser("verify", help="re-walk every chain, the ledger and the anchors")
    verify.add_argument("--db", type=Path, metavar="SQLITE_PATH", help="a SQLite audit database")
    verify.add_argument(
        "--anchors", type=Path, metavar="DIR", help="the anchors repository to check against"
    )
    anchor = commands.add_parser("anchor", help="commit the ledger head to the anchors repository")
    anchor.add_argument(
        "--anchors", type=Path, required=True, metavar="DIR", help="the anchors repository"
    )
    anchor.add_argument(
        "--push", action="store_true", help="push the anchors repository to its origin afterwards"
    )
    anchor.add_argument("--db", type=Path, metavar="SQLITE_PATH", help="a SQLite audit database")
    head = commands.add_parser("head", help="print the ledger head")
    head.add_argument("--db", type=Path, metavar="SQLITE_PATH", help="a SQLite audit database")


def _printable(text: str) -> str:
    """The text unchanged when it is printable, else its escaped form (no control codes)."""
    if text.isprintable():
        return text
    return text.encode("unicode_escape").decode("ascii")


def _error(message: str) -> None:
    print(f"crossguard audit: {message}", file=sys.stderr)


def _verify(resolved: ResolvedStore, anchors_dir: Path | None) -> int:
    try:
        anchors = GitAnchorRepo(anchors_dir).records() if anchors_dir is not None else ()
    except AnchorError as exc:
        _error(_printable(str(exc)))
        return EXIT_USAGE
    report = verify_store(resolved.store, anchors)
    print(f"crossguard audit verify: {_printable(resolved.description)}")
    print(f"chains:    {report.chains_checked} checked, {len(report.unfinished_chains)} unfinished")
    print(f"events:    {report.events_checked} checked")
    print(f"ledger:    {report.ledger_entries} entries")
    print(f"anchors:   {report.anchors_checked} checked")
    for problem in report.problems:
        chain_id = _printable(problem.chain_id)
        print(f"problem:   {problem.kind.value} {chain_id} {_printable(problem.detail)}")
    if report.ok:
        print("result:    intact")
        return EXIT_OK
    print(f"result:    {len(report.problems)} problems")
    return EXIT_PROBLEMS


def _anchor(resolved: ResolvedStore, anchors_dir: Path, *, push: bool) -> int:
    try:
        head = ledger_head_from_stored(resolved.store.stored(LEDGER_CHAIN_ID))
    except AnchorError:
        _error("the ledger chain does not verify; not anchoring")
        return EXIT_PROBLEMS
    if head is None:
        print("ledger is empty; nothing to anchor")
        return EXIT_OK
    repo = GitAnchorRepo(anchors_dir)
    try:
        repo.init()
        record = repo.anchor(head)
    except AnchorError as exc:
        _error(_printable(str(exc)))
        return EXIT_PROBLEMS
    if record is None:
        print(f"already anchored at ledger seq {head.seq}")
    else:
        print(f"anchored ledger seq {record.ledger_seq} {record.ledger_hash[:12]}")
    if push:
        try:
            repo.push()
        except AnchorError as exc:
            _error(f"push failed: {_printable(str(exc))}")
            return EXIT_USAGE
    return EXIT_OK


def _head(resolved: ResolvedStore) -> int:
    try:
        head = ledger_head_from_stored(resolved.store.stored(LEDGER_CHAIN_ID))
    except AnchorError as exc:
        _error(_printable(str(exc)))
        return EXIT_PROBLEMS
    if head is None:
        print("ledger is empty")
    else:
        print(f"ledger head: seq {head.seq} hash {head.hash} event {_printable(head.event_id)}")
    return EXIT_OK


def run(args: argparse.Namespace) -> int:
    db: Path | None = args.db
    try:
        resolved = resolve_store(db, os.environ, create=False)
        if resolved is None:
            _error(
                "no audit store configured; pass --db SQLITE_PATH or set "
                f"{ENV_DB} (SQLite), or {ENV_DSN_FILE} or {ENV_DSN} (Postgres)"
            )
            return EXIT_USAGE
        command: str = args.audit_command
        if command == "verify":
            anchors_dir: Path | None = args.anchors
            return _verify(resolved, anchors_dir)
        if command == "anchor":
            return _anchor(resolved, args.anchors, push=bool(args.push))
        return _head(resolved)
    except StoreConfigError as exc:
        _error(_printable(str(exc)))
        return EXIT_USAGE
    except StoreUnavailableError as exc:
        _error(_printable(str(exc)))
        return EXIT_USAGE
    except sqlite3.Error as exc:
        _error(f"cannot read the audit store: {_printable(str(exc))}")
        return EXIT_USAGE
    except psycopg.Error as exc:
        # The driver's message can echo connection settings, so only the class is printed.
        _error(f"cannot read the audit store: {type(exc).__name__}")
        return EXIT_USAGE
