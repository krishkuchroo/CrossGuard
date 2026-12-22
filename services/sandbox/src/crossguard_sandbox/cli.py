"""``crossguard sandbox-launcher``: run the sandbox launcher, the holder of the Docker socket.

The launcher builds and runs images through the Docker command line, which is a privileged
capability and a stated trade-off. ``--check-config`` loads and validates the configuration and
the token file, prints paths and limits (never the token) and exits 0, or exits 2 naming the fix.
Without it the launcher first checks what it needs (``preflight``): a failed check is printed with
its fix and ends the command with 1; no option skips that. Then it binds
``listen_host:listen_port`` (default 127.0.0.1:8090) and serves until stopped.

Heavy imports (uvicorn, the Docker runtime, the app) happen inside ``run`` so that listing
``crossguard --help`` does not pay for them.
"""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
from pathlib import Path

from .config import ConfigError, LauncherConfig, config_path, load_config, load_token


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="launcher configuration file (default: $CROSSGUARD_SANDBOX_CONFIG, else "
        "~/.config/crossguard/sandbox.toml)",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate the configuration and the token file, print a summary, and exit",
    )


def _summary(config: LauncherConfig, path: Path) -> list[str]:
    limits = config.limits
    found = shutil.which(config.docker_path)
    return [
        f"config: {path}",
        f"token file: {config.token_file}",
        f"listen: {config.listen_host}:{config.listen_port}",
        f"internal network: {config.internal_network or 'none'}",
        f"base image: {config.base_image}",
        f"limits: memory {limits.memory_mb} MB, cpus {limits.cpus}, pids {limits.pids}, "
        f"timeout {limits.timeout_seconds} s, per-command {limits.phase_timeout_seconds} s, "
        f"work {limits.work_mb} MB, output {limits.max_output_bytes} bytes",
        f"max context bytes: {config.max_context_bytes}",
        f"max concurrent runs: {config.max_concurrent_runs}",
        f"docker: {config.docker_path} ({'found' if found else 'not found on PATH'})",
    ]


def run(args: argparse.Namespace) -> int:
    path = config_path(args.config)
    try:
        config = load_config(path)
        token = load_token(config)
    except ConfigError as exc:
        print(f"crossguard sandbox-launcher: {exc}", file=sys.stderr)
        return 2
    if args.check_config:
        for line in _summary(config, path):
            print(line)
        return 0
    from crossguard_preflight.core import at_start

    from .preflight import launcher_checks

    if not at_start("crossguard sandbox-launcher", launcher_checks(config)):
        return 1
    import uvicorn

    from .launcher import LauncherDeps, Slots, create_launcher_app
    from .runtime import DockerCliRuntime

    deps = LauncherDeps(
        token=token,
        runtime=DockerCliRuntime(config.docker_path, limits=config.limits),
        limits=config.limits,
        internal_network=config.internal_network,
        max_context_bytes=config.max_context_bytes,
        base_image=config.base_image,
        slots=Slots(config.max_concurrent_runs),
    )
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # httpx logs full request URLs at INFO and httpcore logs reply headers at DEBUG
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    uvicorn.run(
        create_launcher_app(deps),
        host=config.listen_host,
        port=config.listen_port,
        access_log=False,
        server_header=False,
        proxy_headers=False,
    )
    return 0
