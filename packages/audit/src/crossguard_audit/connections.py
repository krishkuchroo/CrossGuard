"""Postgres connections that are kept and used again.

A new connection costs about 17 ms, most of it the password check, and one review makes about 130
database calls. A kept one answers in well under a millisecond.

What holds here:

* A connection is asked for a sign of life before it is given out. One that broke while it was
  idle, for example because the server was restarted, is closed and another one is taken. Nothing
  of the caller has been sent on it at that point.
* A transaction that does not end well is rolled back, its error goes to the caller, and its
  connection is closed. Nothing is ever tried a second time here: whether a write may be repeated
  is the caller's decision.
* A connection is used by one thread at a time. There is no lock: an activity's thread can be
  interrupted at any point, also while it holds one.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import Final

import psycopg
from psycopg.rows import TupleRow

Connect = Callable[[], psycopg.Connection[TupleRow]]
"""Opens a new connection."""

KEEP: Final = 4
"""How many idle connections one store keeps. More can be in use; those are closed afterwards."""

DEAD_PEER_MS: Final = 10_000
"""After this time without an answer from the other machine the connection counts as broken. Else
a kept connection to a server that vanished could wait for many minutes. Linux only."""


def connect_with(dsn: str) -> Connect:
    """Opens connections with the settings in ``dsn``, which it does not show."""

    def connect() -> psycopg.Connection[TupleRow]:
        return psycopg.connect(dsn, tcp_user_timeout=DEAD_PEER_MS)

    return connect


class KeptConnections:
    """Connections made by ``connect``. Construction never opens one."""

    def __init__(self, connect: Connect) -> None:
        self._connect = connect
        self._idle: deque[psycopg.Connection[TupleRow]] = deque()

    def take(self) -> psycopg.Connection[TupleRow]:
        """A connection that works. Raises what ``connect`` raises. Use it with ``transaction``."""
        while True:
            try:
                conn = self._idle.pop()  # the one used last
            except IndexError:
                break
            if _answers(conn):
                return conn
        conn = self._connect()
        # transactions are begun and ended below, so that the sign of life is not part of one
        conn.autocommit = True
        # as before, when no connection lived long enough for the driver to prepare a statement
        conn.prepare_threshold = None
        return conn

    @contextmanager
    def transaction(self, conn: psycopg.Connection[TupleRow]) -> Generator[None]:
        """One transaction on ``conn``: committed on a normal exit, rolled back on an exception.

        Afterwards ``conn`` belongs to this object again and must not be used.
        """
        ended_well = False
        try:
            with conn.transaction():
                yield
            ended_well = True
        finally:
            if ended_well and len(self._idle) < KEEP:
                self._idle.append(conn)
            else:
                conn.close()


def _answers(conn: psycopg.Connection[TupleRow]) -> bool:
    alive = False
    try:
        conn.execute("SELECT 1")
        alive = True
    except psycopg.Error:
        pass
    finally:
        if not alive:
            conn.close()
    return alive
