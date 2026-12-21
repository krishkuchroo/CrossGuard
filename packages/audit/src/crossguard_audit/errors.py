"""Errors raised by the audit package. Callers catch ``AuditError`` for any of them."""

from __future__ import annotations


class AuditError(Exception):
    """Base class for every error this package raises on purpose."""


class ReservedChainError(AuditError):
    """Raised when a draft, an append or a finish names the reserved ledger chain.

    Ledger entries are written only by ``ChainStore.finish``, from code-written values.
    """


class ChainFinishedError(AuditError):
    """Raised when an append targets a chain that already has a ledger entry."""


class EmptyChainError(AuditError):
    """Raised when ``finish`` is asked to finish a chain that is unknown or has no events."""


class AnchorError(AuditError):
    """Raised by the anchor when the ledger head is older than the last anchored head."""


class StoreUnavailableError(AuditError):
    """Raised when the Postgres store cannot connect. The message never holds settings."""


class StoreConfigError(AuditError):
    """Raised when the audit store setting is missing or unusable.

    The message names the setting or path, never a DSN.
    """
