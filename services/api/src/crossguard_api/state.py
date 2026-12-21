"""Durable service state: delivery de-duplication and, in later steps, attempt numbering."""

from __future__ import annotations

import threading
from typing import Protocol


class StateStore(Protocol):
    def record_delivery(self, delivery_id: str) -> bool:
        """``True`` only the first time ``delivery_id`` is seen; atomic."""
        ...


class MemoryStateStore:
    """A ``StateStore`` that lives and dies with the process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._deliveries: set[str] = set()

    def record_delivery(self, delivery_id: str) -> bool:
        with self._lock:
            if delivery_id in self._deliveries:
                return False
            self._deliveries.add(delivery_id)
            return True
