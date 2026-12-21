"""The ``review`` subcommand adapter: the pipeline's one-shot driver on the testkit fakes.

When an audit store is configured through the environment (``CROSSGUARD_AUDIT_DB``,
``CROSSGUARD_AUDIT_DSN_FILE`` or ``CROSSGUARD_AUDIT_DSN``), the in-memory audit sink is
swapped for the ledger sink and the run's chain is finished afterwards, so ``crossguard audit
verify`` can walk it. With none set the call is exactly the previous one.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import sys

from crossguard_audit import AuditError, LedgerAuditSink, resolve_store, store_configured
from crossguard_pipeline import review
from crossguard_testkit import skeleton_ports

EXIT_USAGE = 2


def add_arguments(parser: argparse.ArgumentParser) -> None:
    review.add_arguments(parser)


def run(args: argparse.Namespace) -> int:
    if not store_configured(os.environ):
        return review.run(args, skeleton_ports)
    try:
        resolved = resolve_store(None, os.environ, create=True)
        if resolved is None:
            return review.run(args, skeleton_ports)
        sink = LedgerAuditSink(resolved.store)
        ports = dataclasses.replace(skeleton_ports(), audit=sink)
        code = review.run(args, lambda: ports)
        sink.finish_open_chains()
    except AuditError as exc:
        print(f"crossguard review: audit store: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return code
