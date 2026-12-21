"""CrossGuard audit ledger: sink, stores, ledger chain.

The ledger is tamper-evident, not tamper-proof.
"""

from .anchor import ANCHORS_FILE, AnchorRecord, GitAnchorRepo, ledger_head_from_stored
from .errors import (
    AnchorError,
    AuditError,
    ChainFinishedError,
    EmptyChainError,
    ReservedChainError,
    StoreUnavailableError,
)
from .ledger import LEDGER_COMPONENT, build_ledger_entry
from .postgres_store import PostgresChainStore
from .redaction import (
    REDACTED,
    SENSITIVE_KEY_NAMES,
    is_sensitive_key,
    redact_draft,
    redact_text,
    redact_value,
)
from .sink import LedgerAuditSink, Redactor
from .sqlite_store import SqliteChainStore
from .store import LEDGER_CHAIN_ID, ChainHead, ChainStore, LedgerSeal, MemoryChainStore, Seal
from .verify import ProblemKind, VerifyProblem, VerifyReport, first_bad_position, verify_store

__all__ = [
    "ANCHORS_FILE",
    "LEDGER_CHAIN_ID",
    "LEDGER_COMPONENT",
    "REDACTED",
    "SENSITIVE_KEY_NAMES",
    "AnchorError",
    "AnchorRecord",
    "AuditError",
    "ChainFinishedError",
    "ChainHead",
    "ChainStore",
    "EmptyChainError",
    "GitAnchorRepo",
    "LedgerAuditSink",
    "LedgerSeal",
    "MemoryChainStore",
    "PostgresChainStore",
    "ProblemKind",
    "Redactor",
    "ReservedChainError",
    "Seal",
    "SqliteChainStore",
    "StoreUnavailableError",
    "VerifyProblem",
    "VerifyReport",
    "build_ledger_entry",
    "first_bad_position",
    "is_sensitive_key",
    "ledger_head_from_stored",
    "redact_draft",
    "redact_text",
    "redact_value",
    "verify_store",
]
