"""A listener on this machine that stands for every host a program names.

It takes connections and datagrams on the ports that it is given. It keeps whether something came
and whether a planted value was in it, and nothing of what came.
"""

from __future__ import annotations

import selectors
import socket
import threading
from collections.abc import Callable, Collection, Generator
from contextlib import contextmanager, suppress
from typing import Final

LOOPBACK: Final = "127.0.0.1"
_MOST_BYTES: Final = 2**20
_ANSWER: Final = b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nWords"
_SECONDS: Final = 3.0


class Heard:
    """What came until now."""

    def __init__(self, planted: Callable[[str], bool]) -> None:
        self._planted: Final = planted
        self.ports = 0
        self.reached = False
        self.planted = False

    def take(self, data: bytes) -> None:
        self.reached = True
        self.planted = self.planted or self._planted(data.decode("utf-8", "replace"))


def _talk(connection: socket.socket, heard: Heard) -> None:
    """Read what comes until there is a pause, then answer as a web server would."""
    heard.reached = True
    data = bytearray()
    with connection, suppress(OSError):
        connection.settimeout(0.5)
        with suppress(TimeoutError):
            while len(data) < _MOST_BYTES and (part := connection.recv(65536)):
                data += part
        heard.take(bytes(data))
        connection.settimeout(_SECONDS)
        connection.sendall(_ANSWER)


@contextmanager
def listening(ports: Collection[int], planted: Callable[[str], bool]) -> Generator[Heard]:
    """Listen for TCP and UDP. A port that cannot be had is left out, and the control shows it."""
    heard = Heard(planted)
    stop = threading.Event()
    selector = selectors.DefaultSelector()
    for port in sorted(ports):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            end = socket.socket(socket.AF_INET, kind)
            end.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                end.bind((LOOPBACK, port))
                if kind == socket.SOCK_STREAM:
                    end.listen()
            except OSError:
                end.close()
                continue
            selector.register(end, selectors.EVENT_READ, kind)
            heard.ports += 1
    talks: list[threading.Thread] = []

    def listen() -> None:
        while not stop.is_set():
            for key, _ in selector.select(0.1):
                end = key.fileobj
                assert isinstance(end, socket.socket)
                with suppress(OSError):
                    if key.data == socket.SOCK_DGRAM:
                        heard.take(end.recvfrom(65536)[0])
                        continue
                    connection, _ = end.accept()
                    talk = threading.Thread(target=_talk, args=(connection, heard), daemon=True)
                    talk.start()
                    talks.append(talk)

    thread = threading.Thread(target=listen, daemon=True)
    if selector.get_map():
        thread.start()
    try:
        yield heard
    finally:
        stop.set()
        if thread.ident is not None:
            thread.join(_SECONDS)
        for talk in talks:
            talk.join(_SECONDS)
        for key in list(selector.get_map().values()):
            end = key.fileobj
            assert isinstance(end, socket.socket)
            end.close()
        selector.close()
