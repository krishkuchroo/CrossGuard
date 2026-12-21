"""CrossGuard audit ledger: sink, stores, ledger chain.

The ledger is tamper-evident, not tamper-proof.
"""

from .errors import (
    AnchorError,
    AuditError,
    ChainFinishedError,
    EmptyChainError,
    ReservedChainError,
)
from .ledger import LEDGER_COMPONENT, build_ledger_entry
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

__all__ = [
    "LEDGER_CHAIN_ID",
    "LEDGER_COMPONENT",
    "REDACTED",
    "SENSITIVE_KEY_NAMES",
    "AnchorError",
    "AuditError",
    "ChainFinishedError",
    "ChainHead",
    "ChainStore",
    "EmptyChainError",
    "LedgerAuditSink",
    "LedgerSeal",
    "MemoryChainStore",
    "Redactor",
    "ReservedChainError",
    "Seal",
    "SqliteChainStore",
    "build_ledger_entry",
    "is_sensitive_key",
    "redact_draft",
    "redact_text",
    "redact_value",
]
