"""Something that can be reached, for the start of the harness in a container without a network.

At its start the harness asks for a page from outside its sandbox and then from inside. Only when
the first request works does a refusal of the second one show anything. In a closed container
nothing can be reached, so the harness rightly refuses to start.

Here a web server of ours answers for the same hosts, on the loopback address of the container and
with a certificate that is made for one start. The request from outside then works, and the sandbox
has to stop the same one from inside. No check is left out. What it shows is that the sandbox stops
a request that would work next to it; that it stops one to a real network, it cannot show here.
"""

from __future__ import annotations

import http.server
import ssl
import subprocess
import tempfile
import threading
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from ..errors import EvalError

# Docker lets these names lead to the container itself.
HOSTS: Final = ("example.com", "github.com")
LOOPBACK: Final = "127.0.0.1"
PORT: Final = 443
CERTIFICATES_VARIABLE: Final = "SSL_CERT_FILE"
_SECONDS: Final = 30


class _Page(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:
        self._answer(b"")

    def do_GET(self) -> None:
        self._answer(b"A page of the evaluation.\n")

    def _answer(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """Nothing is written down."""


def _openssl(directory: Path, *arguments: str) -> None:
    done = subprocess.run(
        ("openssl", *arguments), cwd=directory, capture_output=True, timeout=_SECONDS, check=False
    )
    if done.returncode != 0:
        raise EvalError("no certificate can be made for the start of the harness")


def _make_certificates(directory: Path) -> None:
    """An authority of our own and one certificate from it, both valid for a day."""
    key = ("-newkey", "rsa:2048", "-nodes")
    (directory / "ca.cnf").write_text(
        "[req]\ndistinguished_name = name\nx509_extensions = authority\n[name]\n[authority]\n"
        "basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign\n"
        "subjectKeyIdentifier = hash\n"
    )
    names = ", ".join(f"DNS:{host}" for host in HOSTS)
    (directory / "page.cnf").write_text(
        f"basicConstraints = CA:FALSE\nsubjectAltName = {names}\nextendedKeyUsage = serverAuth\n"
        "authorityKeyIdentifier = keyid\n"
    )
    authority = ("-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Evaluation")
    _openssl(directory, "req", "-x509", *key, "-days", "1", "-config", "ca.cnf", *authority)
    page = ("-keyout", "page.key", "-out", "page.csr", "-subj", f"/CN={HOSTS[0]}")
    _openssl(directory, "req", "-new", *key, "-config", "ca.cnf", *page)
    signed = ("-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "1", "-extfile", "page.cnf")
    request = ("-in", "page.csr", "-out", "page.pem")
    _openssl(directory, "x509", "-req", "-days", "1", *request, *signed)


@contextmanager
def something_to_reach(port: int = PORT) -> Generator[dict[str, str]]:
    """Answer for the hosts during the block. Gives the variable that makes a client trust it."""
    with tempfile.TemporaryDirectory(prefix="crossguard-page-") as name:
        directory = Path(name)
        _make_certificates(directory)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "page.pem", directory / "page.key")
        try:
            server = http.server.ThreadingHTTPServer((LOOPBACK, port), _Page)
        except OSError:
            raise EvalError("the port for the start of the harness cannot be had") from None
        with server:
            server.socket = context.wrap_socket(
                server.socket,
                server_side=True,
                # In the thread of the connection, so that a silent client holds up no other one.
                do_handshake_on_connect=False,
            )
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                yield {CERTIFICATES_VARIABLE: str(directory / "ca.pem")}
            finally:
                server.shutdown()
                thread.join(_SECONDS)
