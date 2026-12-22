"""Serve an ASGI app on 127.0.0.1, on a free port, for as long as a ``with`` block runs."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

import uvicorn

START_SECONDS = 10.0


@contextmanager
def loopback(app: Any) -> Generator[str]:
    """The address, such as ``http://127.0.0.1:50123``. The app's lifespan runs too."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        address = f"http://127.0.0.1:{listener.getsockname()[1]}"
        config = uvicorn.Config(app, lifespan="on", access_log=False, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [listener]}, name="loopback", daemon=True
        )
        thread.start()
        try:
            deadline = time.monotonic() + START_SECONDS
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("the app did not start on loopback")
                time.sleep(0.01)
            yield address
        finally:
            server.should_exit = True
            thread.join(30.0)
