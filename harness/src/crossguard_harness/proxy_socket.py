"""The proxy daemon's listener: ``<session dir>/proxy.sock``, one dispatcher, a few connections.

The socket is bound with the same rules as the policy decision point's (a 0700 directory
owned by this user, the socket mode 0600). Each connection gets its own ``McpConnection``;
at most ``MAX_CONNECTIONS`` are served at once and any further one is closed at once.
"""

from __future__ import annotations

import os
import socketserver
import threading
from collections.abc import Callable
from typing import cast

from .mcp_server import McpDispatcher, serve_stream
from .pdp import bind_socket

MAX_CONNECTIONS = 4


class _ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = cast(ProxySocketServer, self.server)
        if not server.slots.acquire(blocking=False):
            return
        try:
            with self.request.makefile("rb") as reader, self.request.makefile("wb") as writer:
                serve_stream(server.dispatcher.new_connection(), reader, writer)
        except OSError:
            return
        finally:
            server.slots.release()


class ProxySocketServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Serves MCP clients on a unix socket; there is no other listener."""

    daemon_threads = True

    def __init__(self, socket_path: str, dispatcher: McpDispatcher) -> None:
        self.dispatcher = dispatcher
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(socket_path, _ProxyHandler)

    def server_bind(self) -> None:
        bind_socket(self.socket, str(self.server_address))

    def handle_error(self, request: object, client_address: object) -> None:
        return None


def serve_proxy(
    socket_path: str,
    dispatcher: McpDispatcher,
    *,
    on_ready: Callable[[ProxySocketServer], None] | None = None,
) -> None:
    """Bind ``socket_path`` and serve until the server is shut down or an exception leaves."""
    server = ProxySocketServer(socket_path, dispatcher)
    try:
        if on_ready is not None:
            on_ready(server)
        server.serve_forever()
    finally:
        server.server_close()
        if os.path.lexists(socket_path):
            os.unlink(socket_path)
