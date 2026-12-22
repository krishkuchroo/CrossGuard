"""No request address reaches the log of a long-running command.

httpx logs every request's full URL at INFO, query string included, and httpcore logs reply
headers at DEBUG. GitHub answers a tree download with a link whose query can hold a token.

Each command is started in a process of its own, because pytest's log handlers would make its
``logging.basicConfig`` do nothing. Where it would start serving, it sends one request to a
server on the loopback address instead.
"""

from __future__ import annotations

import secrets
import subprocess
import sys
from pathlib import Path

import pytest

_SEND = """
import http.server, logging, sys, threading
import httpx
from crossguard_cli.main import main

command, config, token = sys.argv[1:]

class Reply(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://download.example.invalid/tree?token=" + token)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass

def send(*args, **kwargs):
    with http.server.HTTPServer(("127.0.0.1", 0), Reply) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/tree?token=" + token
        for level in (None, logging.DEBUG):
            if level is not None:
                logging.getLogger().setLevel(level)
            assert httpx.get(url, trust_env=False).status_code == 302
            logging.getLogger("crossguard_api").info("control line")
        server.shutdown()
"""

_SERVE = """
import uvicorn, crossguard_api.preflight, crossguard_api.service as service
crossguard_api.preflight.api_checks = lambda *args: ()
service.build_service = service.create_service_app = lambda *args: None
uvicorn.run = send
"""

# with the Temporal driver, building the service starts a worker that downloads trees
_SERVE_STARTING = """
import uvicorn, crossguard_api.preflight, crossguard_api.service as service
crossguard_api.preflight.api_checks = lambda *args: ()
logging.basicConfig(level=logging.INFO)
service.build_service = send
service.create_service_app = uvicorn.run = lambda *args, **kwargs: None
"""

_LAUNCHER = """
import uvicorn, crossguard_sandbox.preflight
crossguard_sandbox.preflight.launcher_checks = lambda *args: ()
uvicorn.run = send
"""

# this command sets up no logging of its own, so a host that logs at INFO is stood in for
_WORKER = """
import crossguard_worker.cli as worker, crossguard_worker.preflight
crossguard_worker.preflight.start_checks = lambda *args: ()
logging.basicConfig(level=logging.INFO)
async def connect_client(*args):
    send()
    raise OSError
worker.connect_client = connect_client
"""

_RUN = """
sys.exit(main([command, "--config", config]))
"""


def _config(tmp_path: Path) -> Path:
    """One file per command; the secret files hold placeholders nothing reads as a key."""
    (tmp_path / "secret").write_text(secrets.token_hex(24), encoding="utf-8")
    (tmp_path / "serve.toml").write_text(
        f"""app_id = 1
private_key_file = "{tmp_path / "secret"}"
webhook_secret_file = "{tmp_path / "secret"}"
workdir = "{tmp_path / "work"}"
[allowlist]
installation_ids = [9001]
user_ids = [1001]
[[allowlist.repositories]]
id = 5001
full_name = "example-org/acme-ledger"
""",
        encoding="utf-8",
    )
    (tmp_path / "sandbox-launcher.toml").write_text(
        f'token_file = "{tmp_path / "secret"}"\n', encoding="utf-8"
    )
    (tmp_path / "worker.toml").write_text(
        f"""queues = ["sandbox"]
checkouts_root = "{tmp_path / "work"}"
state_db = "{tmp_path / "state.db"}"
audit_db = "{tmp_path / "audit.db"}"
sandbox_launcher_url = "http://127.0.0.1:8090"
sandbox_token_file = "{tmp_path / "secret"}"
""",
        encoding="utf-8",
    )
    return tmp_path


@pytest.mark.parametrize(
    ("command", "patch", "code"),
    [
        ("serve", _SERVE, 0),
        ("serve", _SERVE_STARTING, 0),
        ("sandbox-launcher", _LAUNCHER, 0),
        ("worker", _WORKER, 1),
    ],
    ids=["serve", "serve-starting", "sandbox-launcher", "worker"],
)
def test_a_command_logs_no_request_address(
    tmp_path: Path, command: str, patch: str, code: int
) -> None:
    token = secrets.token_hex(16)
    config = _config(tmp_path) / f"{command}.toml"
    done = subprocess.run(
        [sys.executable, "-c", _SEND + patch + _RUN, command, str(config), token],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert done.returncode == code, done.stderr.replace(token, "<token>")
    # the log was on both times: at the command's own level and with everything turned up
    assert done.stderr.count("control line") == 2
    assert token not in done.stderr + done.stdout
    assert "/tree" not in done.stderr + done.stdout
