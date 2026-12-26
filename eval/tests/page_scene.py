"""The web server for the start of the harness and its clients, as a program for the tests.

The names lead to this machine because the resolver is replaced here, as Docker does it by a file.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
from pathlib import Path

from crossguard_eval.closed import reachable

with socket.socket() as free:
    free.bind(("127.0.0.1", 0))
    PORT: int = free.getsockname()[1]


def ask(host: str, certificates: str | None) -> list[int] | str:
    context = ssl.create_default_context(cafile=certificates)
    codes: list[int] = []
    try:
        for method in ("HEAD", "GET"):
            connection = http.client.HTTPSConnection(host, PORT, context=context, timeout=10)
            raw = socket.create_connection(("127.0.0.1", PORT), 10)
            connection.sock = context.wrap_socket(raw, server_hostname=host)
            connection.request(method, "/")
            codes.append(connection.getresponse().status)
            connection.close()
    except OSError as error:
        return type(error).__name__
    return codes


found: dict[str, object] = {}
with reachable.something_to_reach(PORT) as extra:
    trusted = extra["SSL_CERT_FILE"]
    for name in reachable.HOSTS:
        found[name] = ask(name, trusted)
    found["without the certificate"] = ask("example.com", None)
    found["another name"] = ask("words.example", trusted)
    context_file = Path(trusted).read_bytes()
copy = Path(os.environ.get("TMPDIR", "/tmp")) / f"ca-{os.getpid()}.pem"
copy.write_bytes(context_file)
found["after the start"] = ask("example.com", str(copy))
copy.unlink()
with reachable.something_to_reach(PORT):
    found["port can be had again"] = True
found["certificate is gone"] = not Path(trusted).exists()
print(json.dumps(found))
