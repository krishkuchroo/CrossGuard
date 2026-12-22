"""What each worker queue needs; ``crossguard worker`` checks itself with this before it connects.

Never executed against a Temporal server, a Postgres server or a launcher.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from crossguard_api.preflight import (
    TEMPORAL_FIX,
    checkouts_check,
    checkouts_disk,
    scanner_checks,
    store_check,
)
from crossguard_preflight.core import Check, Finding, fail, ok, warn
from crossguard_preflight.parts import (
    OLLAMA_MODEL_ENV,
    OLLAMA_URL_ENV,
    command_version,
    local_model,
    reachable,
    secret_file,
    shown_address,
)
from crossguard_preflight.probes import SYSTEM, Probes

from .config import WorkerConfig

MODEL_TOKEN_ENV: Final = "CLAUDE_CODE_OAUTH_TOKEN_FILE"
MIN_CLAUDE: Final = (2, 1, 314)
"""The harness's floor, copied: this package does not depend on it. A test compares the two."""


def _scan(probes: Probes) -> tuple[Check, ...]:
    return (
        *scanner_checks(probes),
        command_version("git", ("git", "--version"), fix="install git", probes=probes),
    )


def _proxy(probes: Probes) -> Check:
    def run() -> Finding:
        value = probes.environ.get("HTTPS_PROXY") or probes.environ.get("https_proxy")
        fix = "set HTTPS_PROXY to the egress proxy, for example http://172.30.0.2:8888"
        if not value:
            return fail("HTTPS_PROXY is not set: model requests would go out directly", fix)
        where = shown_address(value)
        if where is None:
            return fail("HTTPS_PROXY is not an address", fix)
        return ok(f"model requests go through {where}")

    return Check("proxy", run)


def _llm(probes: Probes) -> tuple[Check, ...]:
    optional = local_model(
        probes.environ.get(OLLAMA_URL_ENV), probes.environ.get(OLLAMA_MODEL_ENV), probes
    )
    token_file = probes.environ.get(MODEL_TOKEN_ENV)
    if not token_file:
        missing = warn(
            "no model provider is configured: the model stages will answer `unavailable`",
            f"set {MODEL_TOKEN_ENV} to the file with the token of `claude setup-token` "
            "(no provider reads it yet)",
        )
        return (Check("model provider", lambda: missing), optional)
    return (
        secret_file(
            "model token",
            Path(token_file),
            make=f"run `claude setup-token` and write the token it prints to {token_file}",
            owner_only=False,
        ),
        command_version(
            "claude",
            ("claude", "--version"),
            minimum=MIN_CLAUDE,
            fix="npm install -g @anthropic-ai/claude-code, or `claude update`",
            probes=probes,
        ),
        _proxy(probes),
        optional,
    )


def _sandbox(config: WorkerConfig, probes: Probes) -> tuple[Check, ...]:
    checks: list[Check] = []
    if config.sandbox_token_file is not None:
        checks.append(
            secret_file(
                "launcher token",
                config.sandbox_token_file,
                make=f"write the launcher's bearer token to {config.sandbox_token_file}",
                owner_only=False,
            )
        )
    if config.sandbox_launcher_url is not None:
        checks.append(
            reachable(
                "launcher",
                shown_address(config.sandbox_launcher_url) or "",
                fix="start `crossguard sandbox-launcher`, or correct sandbox_launcher_url",
                probes=probes,
            )
        )
    return tuple(checks)


def worker_checks(
    config: WorkerConfig, queue: str, *, probes: Probes = SYSTEM
) -> tuple[Check, ...]:
    """The checks of a worker on ``queue``.

    Only ``scan`` needs to write to the checkouts root: the compose file gives the other two that
    volume read-only.
    """
    shared = (
        store_check("state store", config.state_db, config.state_dsn_file),
        store_check("audit store", config.audit_db, config.audit_dsn_file),
        reachable("temporal", config.temporal_address, fix=TEMPORAL_FIX, probes=probes),
        checkouts_check(config.checkouts_root, writable=queue == "scan"),
        checkouts_disk(config.checkouts_root, probes),
    )
    match queue:
        case "scan":
            return (*shared, *_scan(probes))
        case "llm":
            return (*shared, *_llm(probes))
        case "sandbox":
            return (*shared, *_sandbox(config, probes))
        case _:
            raise ValueError("not a worker queue")


def start_checks(config: WorkerConfig, *, probes: Probes = SYSTEM) -> tuple[Check, ...]:
    """The checks of every queue ``config`` serves, each name once."""
    by_name: dict[str, Check] = {}
    for queue in config.queues:
        for check in worker_checks(config, queue, probes=probes):
            by_name.setdefault(check.name, check)
    return tuple(by_name.values())
