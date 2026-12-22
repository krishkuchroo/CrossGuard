"""What ``crossguard serve`` needs before it starts; ``crossguard doctor --role api`` asks the same.

A finding names the file, never its content, and an error by its class name only: a database
driver's message can hold a host or a user, and a key parser's message part of the file.

``store_check``, ``checkouts_check`` and ``scanner_checks`` are used by the worker too. The
Postgres and Temporal checks have never run against a server.
"""

from __future__ import annotations

import os
import shlex
import stat
import tempfile
from pathlib import Path
from typing import Final

import psycopg
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from crossguard_pipeline.scanning.model import TOOL_PINS
from crossguard_preflight.core import Check, Finding, as_warning, fail, ok, warn
from crossguard_preflight.machine import CHECKOUTS_FAIL, CHECKOUTS_WARN, disk_check
from crossguard_preflight.parts import command_version, reachable
from crossguard_preflight.probes import SYSTEM, Probes

from .config import ServiceConfig, ServiceSecrets

MIN_WEBHOOK_SECRET_BYTES: Final = 32
POSTGRES_SECONDS: Final = 5
TEMPORAL_FIX: Final = (
    "start the Temporal server (the `temporal` service of the compose file), or correct the "
    "address in the configuration file"
)

_VERSION_COMMANDS: Final = {
    "gitleaks": ("gitleaks", "version"),
    "semgrep": ("semgrep", "--version", "--disable-version-check"),
    "bandit": ("bandit", "--version"),
    "osv-scanner": ("osv-scanner", "--version"),
}
_INSTALL: Final = {
    "gitleaks": "install {pin} from https://github.com/gitleaks/gitleaks/releases",
    "semgrep": "uv tool install semgrep=={pin}",
    "bandit": "uv tool install 'bandit[sarif]=={pin}'",
    "osv-scanner": "install {pin} from https://github.com/google/osv-scanner/releases",
}


def scanner_checks(probes: Probes = SYSTEM) -> tuple[Check, ...]:
    """The four scanners, each in exactly the pinned version: a scan with another one fails."""
    return tuple(
        command_version(
            tool,
            _VERSION_COMMANDS[tool],
            exact=pin,
            fix=_INSTALL[tool].format(pin=pin),
            probes=probes,
        )
        for tool, pin in TOOL_PINS.items()
    )


def _ask_postgres(dsn: str) -> None:
    with psycopg.connect(dsn, connect_timeout=POSTGRES_SECONDS) as conn:
        conn.execute("SELECT 1")


def _postgres(dsn_file: Path) -> Finding:
    try:
        dsn = dsn_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        return fail(
            f"{dsn_file} cannot be read ({type(exc).__name__})",
            f"write the Postgres connection string to {dsn_file}",
        )
    if not dsn:
        return fail(f"{dsn_file} is empty", f"write the Postgres connection string to {dsn_file}")
    try:
        _ask_postgres(dsn)
    except Exception as exc:
        return fail(
            f"the Postgres server named in {dsn_file} does not answer ({type(exc).__name__})",
            f"start Postgres, and check host, user and password in {dsn_file}",
        )
    return ok(f"the Postgres server named in {dsn_file} answers")


def _can_be_made(path: Path) -> bool:
    parent = next((p for p in path.parents if p.exists()), None)
    return parent is not None and parent.is_dir() and os.access(parent, os.W_OK | os.X_OK)


def _sqlite(db: Path, may_create: bool) -> Finding:
    folder = db.parent
    quoted = shlex.quote(str(folder))
    if not folder.exists() and may_create and _can_be_made(folder):
        return ok(f"{folder} is made at the start")
    if not folder.is_dir():
        return fail(f"the directory {folder} does not exist", f"mkdir -p {quoted}")
    if not os.access(folder, os.W_OK | os.X_OK) or (db.exists() and not os.access(db, os.W_OK)):
        return fail(
            f"{db} cannot be written by this user",
            f"make this user the owner of {quoted} and of the files in it",
        )
    return ok(f"sqlite {db}")


def store_check(
    name: str, db: Path | None, dsn_file: Path | None, *, may_create: bool = False
) -> Check:
    """A state or audit store. ``may_create``: this process makes a missing directory itself."""

    def run() -> Finding:
        if db is not None:
            return _sqlite(db, may_create)
        if dsn_file is not None:
            return _postgres(dsn_file)
        return warn(
            "kept in memory: it is lost on restart",
            "name a file or a connection string file for it in the configuration",
        )

    return Check(name, run)


def _write_a_file(path: Path) -> bool:
    """Write one small file and remove it again; does it keep the executable bit?"""
    handle, name = tempfile.mkstemp(prefix=".crossguard-doctor-", dir=path)
    try:
        os.fchmod(handle, 0o700)
        os.write(handle, b"x")
        return bool(os.stat(name).st_mode & stat.S_IXUSR)
    finally:
        os.close(handle)
        os.unlink(name)


def checkouts_check(path: Path, *, writable: bool, may_create: bool = False) -> Check:
    """The directory of the review trees.

    ``writable`` is for a process that writes trees: files must keep the executable bit, because
    a tree is compared with its commit. Others only read; their volume may be read-only.
    """
    quoted = shlex.quote(str(path))

    def run() -> Finding:
        if not path.exists() and may_create and _can_be_made(path):
            return ok(f"{path} is made at the start")
        if not path.is_dir():
            return fail(
                f"the directory {path} does not exist",
                "mount the volume that `crossguard serve` writes to, or start that first; "
                f"on one machine: mkdir -p {quoted}",
            )
        if not writable:
            if os.access(path, os.R_OK | os.X_OK):
                return ok(f"{path} can be read")
            return fail(f"{path} cannot be read by this user", f"chmod u+rx {quoted}, as its owner")
        try:
            keeps = _write_a_file(path)
        except OSError as exc:
            return fail(
                f"{path} cannot be written ({type(exc).__name__})",
                f"make this user the owner of {quoted}, or mount the volume writable",
            )
        if not keeps:
            return fail(
                f"files in {path} lose the executable bit",
                "put it on a local Linux or macOS file system, not on a shared or FAT drive",
            )
        return ok(f"{path} can be written")

    return Check("checkouts writable" if writable else "checkouts readable", run)


def checkouts_disk(path: Path, probes: Probes = SYSTEM) -> Check:
    return disk_check(
        "checkouts disk", path, fail_below=CHECKOUTS_FAIL, warn_below=CHECKOUTS_WARN, probes=probes
    )


def _app_key(config: ServiceConfig, secrets: ServiceSecrets) -> Check:
    path = config.private_key_file
    fix = f"download a new private key on the GitHub App's settings page and put it at {path}"

    def run() -> Finding:
        try:
            key = load_pem_private_key(secrets.private_key_pem, password=None)
        except Exception as exc:
            return fail(f"{path} holds no usable private key ({type(exc).__name__})", fix)
        if not isinstance(key, RSAPrivateKey):
            return fail(f"{path} holds a key that is not an RSA key", fix)
        return ok(f"{path} holds an RSA private key")

    return Check("GitHub App key", run)


def _webhook_secret(config: ServiceConfig, secrets: ServiceSecrets) -> Check:
    path = config.webhook_secret_file

    def run() -> Finding:
        if len(secrets.webhook_secret) < MIN_WEBHOOK_SECRET_BYTES:
            return fail(
                f"the webhook secret in {path} is shorter than {MIN_WEBHOOK_SECRET_BYTES} bytes",
                f"umask 077 && openssl rand -hex 32 > {shlex.quote(str(path))}, then set the same "
                "secret on the GitHub App's settings page",
            )
        return ok(f"{path}")

    return Check("webhook secret", run)


def api_checks(
    config: ServiceConfig, secrets: ServiceSecrets, *, probes: Probes = SYSTEM
) -> tuple[Check, ...]:
    """The checks of ``crossguard serve``, which makes its own directories when it starts."""
    checks = [
        _app_key(config, secrets),
        _webhook_secret(config, secrets),
        store_check("state store", config.state_db, config.state_dsn_file, may_create=True),
        store_check("audit store", config.audit_db, config.audit_dsn_file, may_create=True),
        checkouts_check(config.workdir, writable=True, may_create=True),
        checkouts_disk(config.workdir, probes),
    ]
    if config.driver == "temporal":
        checks.append(
            reachable("temporal", config.temporal_address, fix=TEMPORAL_FIX, probes=probes)
        )
    else:
        # this driver scans in this process; without a scanner a review says so in its result
        checks += [as_warning(check) for check in scanner_checks(probes)]
    return tuple(checks)
