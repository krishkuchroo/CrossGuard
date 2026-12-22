"""What the sandbox launcher needs before it listens. Tested with fakes, never against Docker."""

from __future__ import annotations

import shlex

from crossguard_preflight.core import Check, Finding, fail, ok, warn
from crossguard_preflight.parts import COMMAND_SECONDS, docker_command, docker_daemon
from crossguard_preflight.probes import SYSTEM, Probes

from .config import MIN_TOKEN_BYTES, ConfigError, LauncherConfig, load_token


def _token(config: LauncherConfig) -> Check:
    def run() -> Finding:
        path = config.token_file
        try:
            load_token(config)
        except ConfigError:
            return fail(
                f"{path} holds no token of at least {MIN_TOKEN_BYTES} bytes",
                f"umask 077 && openssl rand -hex 32 > {shlex.quote(str(path))}, and give the "
                "sandbox worker the same file",
            )
        return ok(f"{path}")

    return Check("launcher token", run)


def _base_image(config: LauncherConfig, probes: Probes) -> Check:
    base = config.base_image

    def run() -> Finding:
        answer = probes.run(
            (config.docker_path, "image", "inspect", "--format", "{{.Id}}", base), COMMAND_SECONDS
        )
        if answer.code != 0:
            return warn(
                f"the base image {base} is not here: the first run has to fetch it",
                f"docker pull {base}",
            )
        return ok(f"{base} is here")

    return Check("base image", run)


def launcher_checks(config: LauncherConfig, *, probes: Probes = SYSTEM) -> tuple[Check, ...]:
    return (
        docker_command(probes, docker=config.docker_path),
        docker_daemon(probes, docker=config.docker_path),
        _token(config),
        _base_image(config, probes),
    )
