"""``crossguard serve``: run the webhook API and the in-process review driver.

``--check-config`` loads and validates the configuration and the secret files, prints ids and
paths (never file contents) and exits 0, or exits 2 naming the fix. Without it the service
first checks what it needs (``preflight``): a failed check is printed with its fix and ends the
command with 1; no option skips that. Then it binds ``listen_host:listen_port`` (default
127.0.0.1:8080) and serves until stopped.

Heavy imports (uvicorn, the service wiring) happen inside ``run`` so that listing
``crossguard --help`` does not pay for them.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .config import ConfigError, ServiceConfig, config_path, load_config, load_secrets
from .logs import quiet_http_loggers


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="service configuration file (default: $CROSSGUARD_CONFIG, else "
        "~/.config/crossguard/service.toml)",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate the configuration and secret files, print a summary of ids and paths, "
        "and exit",
    )


def _store_line(label: str, db: Path | None, dsn_file: Path | None) -> str:
    if db is not None:
        return f"{label}: sqlite {db}"
    if dsn_file is not None:
        return f"{label}: postgres, connection string in {dsn_file}"
    return f"{label}: memory (lost on restart)"


def _summary(config: ServiceConfig, path: Path) -> list[str]:
    allow = config.allowlist
    lines = [
        f"config: {path}",
        f"app id: {config.app_id}",
        "allowlisted installation ids: "
        + (", ".join(str(i) for i in sorted(allow.installation_ids)) or "none"),
        "allowlisted repositories: "
        + (", ".join(f"{r.id} ({r.full_name})" for r in allow.repositories) or "none"),
        f"allowlisted user ids: {len(allow.user_ids)}",
        f"webhook secret file: {config.webhook_secret_file}",
        f"private key file: {config.private_key_file}",
        _store_line("state store", config.state_db, config.state_dsn_file),
        _store_line("audit store", config.audit_db, config.audit_dsn_file),
        f"anchors dir: {config.anchors_dir if config.anchors_dir is not None else 'none'}",
        f"workdir: {config.workdir}",
        f"listen: {config.listen_host}:{config.listen_port}",
    ]
    return lines


def run(args: argparse.Namespace) -> int:
    path = config_path(args.config)
    try:
        config = load_config(path)
        secrets = load_secrets(config)
        if args.check_config:
            for line in _summary(config, path):
                print(line)
            return 0
        from crossguard_preflight.core import at_start

        from .preflight import api_checks

        if not at_start("crossguard serve", api_checks(config, secrets)):
            return 1
        from .service import build_service, create_service_app

        # before the service is built: with the Temporal driver that starts a worker which
        # sends requests
        quiet_http_loggers()
        service = build_service(config, secrets)
    except ConfigError as exc:
        print(f"crossguard serve: {exc}", file=sys.stderr)
        return 2
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run(
        create_service_app(service, secrets),
        host=config.listen_host,
        port=config.listen_port,
        access_log=False,
        server_header=False,
        proxy_headers=False,
    )
    return 0
