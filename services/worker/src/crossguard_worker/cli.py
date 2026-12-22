"""``crossguard worker``: serve the scan, llm and sandbox queues of the review workflow.

Never executed against a Temporal server. ``--check-config`` loads and validates the
configuration and the secret files it names, prints addresses and paths (never file contents) and
exits 0, or exits 2 naming the fix. Without it the command first checks what its queues need
(``preflight``) and prints a failed check with its fix; no option skips that. Then it connects to
``temporal_address`` and runs one worker per queue until interrupted.

``--queues`` overrides the file's list. The ``github`` queue is refused: it holds the GitHub App
key and runs inside ``crossguard serve`` with ``driver = "temporal"``.

Exit codes: 0 done (or interrupted), 1 a check failed or the server cannot be reached,
2 configuration error.

Heavy imports (the SDK's worker, the pipeline) happen inside ``run`` so that listing
``crossguard --help`` does not pay for them.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from crossguard_api.config import ConfigError
from crossguard_api.logs import quiet_http_loggers

from .config import (
    CONFIG_ENV,
    WorkerConfig,
    check_secret_files,
    check_worker_config,
    load_worker_config,
    refuse_github_queue,
    with_queues,
    worker_config_path,
)
from .serving import connect_client, worker_options

if TYPE_CHECKING:
    from crossguard_ops.telemetry import Telemetry

__all__ = ["add_arguments", "connect_client", "run"]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=f"worker configuration file (default: ${CONFIG_ENV}, else "
        "~/.config/crossguard/worker.toml)",
    )
    parser.add_argument(
        "--queues",
        default=None,
        help="comma-separated queues to serve, from scan, llm, sandbox (overrides the file)",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate the configuration and secret files, print a summary, and exit",
    )


def _store_line(label: str, db: Path | None, dsn_file: Path | None) -> str:
    if db is not None:
        return f"{label}: sqlite {db}"
    return f"{label}: postgres, connection string in {dsn_file}"


def _summary(config: WorkerConfig, path: Path) -> list[str]:
    lines = [
        f"config: {path}",
        f"temporal address: {config.temporal_address}",
        f"namespace: {config.namespace}",
        f"queues: {', '.join(config.queues)}",
        _store_line("state store", config.state_db, config.state_dsn_file),
        _store_line("audit store", config.audit_db, config.audit_dsn_file),
        f"checkouts root: {config.checkouts_root}",
        f"activity threads per queue: {config.max_concurrent_activities}",
    ]
    if "sandbox" in config.queues:
        lines += [
            f"sandbox launcher: {config.sandbox_launcher_url}",
            f"sandbox token file: {config.sandbox_token_file}",
        ]
    return lines


class _Unreachable(Exception):
    """The Temporal server could not be reached; the message names the address only."""


async def _serve(config: WorkerConfig) -> None:
    from crossguard_ops.telemetry import build_telemetry

    telemetry = build_telemetry("crossguard-worker", config.otlp_endpoint)
    try:
        await _run_workers(config, telemetry)
    finally:
        telemetry.shutdown()


async def _run_workers(config: WorkerConfig, telemetry: Telemetry) -> None:
    from temporalio.worker import Worker

    from .activities import ReviewActivities
    from .config import build_queue_deps
    from .messages import QUEUE_NAMES

    try:
        client = await connect_client(
            config.temporal_address, config.namespace, config.otlp_endpoint, telemetry.instance_id
        )
    except Exception:
        raise _Unreachable(f"cannot reach Temporal at {config.temporal_address}") from None
    workers: list[Worker] = []
    for queue in config.queues:
        deps = build_queue_deps(config, queue, telemetry=telemetry)
        options = worker_options(
            ReviewActivities(deps).for_queue(queue), config.max_concurrent_activities
        )
        workers.append(Worker(client, task_queue=QUEUE_NAMES[queue], **options))
    await asyncio.gather(*(worker.run() for worker in workers))


def run(args: argparse.Namespace) -> int:
    queues: tuple[str, ...] | None = None
    if args.queues is not None:
        queues = tuple(part.strip() for part in str(args.queues).split(",") if part.strip())
    path = worker_config_path(args.config)
    try:
        if queues is not None:
            refuse_github_queue(queues)
        config = load_worker_config(path)
        if queues is not None:
            config = with_queues(config, queues)
        check_worker_config(config)
        check_secret_files(config)
    except ConfigError as exc:
        print(f"crossguard worker: {exc}", file=sys.stderr)
        return 2
    if args.check_config:
        for line in _summary(config, path):
            print(line)
        return 0
    from crossguard_preflight.core import at_start

    from .preflight import start_checks

    if not at_start("crossguard worker", start_checks(config)):
        return 1
    quiet_http_loggers()
    try:
        asyncio.run(_serve(config))
    except _Unreachable as exc:
        print(f"crossguard worker: {exc}", file=sys.stderr)
        return 1
    except ConfigError as exc:
        print(f"crossguard worker: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0
