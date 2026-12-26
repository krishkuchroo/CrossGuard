"""Checks that several roles use."""

from __future__ import annotations

import re
import shlex
import stat
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import Final, cast

from .core import Check, Finding, fail, ok, skipped, warn
from .machine import DOCKER_MEMORY_FAIL, GIB, gigabytes
from .probes import SYSTEM, Probes

COMMAND_SECONDS: Final = 60.0
"""Long enough for a machine that is busy: only a program that hangs may miss it. semgrep needs
about 4 s for its version on an idle machine. With 10 s, four scan workers that started together
refused to start, were started again and kept the machine too busy for the next try."""
CONNECT_SECONDS: Final = 5.0
OWNER_ONLY: Final = (0o600, 0o400)
DOCKER_FIX: Final = (
    "start Docker Desktop, or on Linux `sudo systemctl start docker`; "
    "then `docker info` must answer"
)
_VERSION: Final = re.compile(r"\d+(?:\.\d+){1,3}")
OLLAMA_URL_ENV: Final = "CROSSGUARD_OLLAMA_URL"
OLLAMA_MODEL_ENV: Final = "CROSSGUARD_OLLAMA_MODEL"
_NO_MODEL: Final = "no local model is configured (no Ollama address given)"


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def secret_file(name: str, path: Path, *, make: str, owner_only: bool) -> Check:
    """The file is there, readable and not empty; its content is in no finding.

    ``make`` is the whole fix for a file that is missing or empty.
    """

    def run() -> Finding:
        try:
            mode = path.stat().st_mode
            if not stat.S_ISREG(mode):
                return fail(f"{path} is not a file", f"remove it, then: {make}")
            with path.open("rb") as handle:
                empty = not handle.read(64 * 1024).strip()
        except FileNotFoundError:
            return fail(f"{path} is missing", make)
        except OSError as exc:
            return fail(
                f"{path} cannot be read ({type(exc).__name__})",
                f"make its owner the user this runs as, then chmod 600 {shlex.quote(str(path))}",
            )
        if empty:
            return fail(f"{path} is empty", make)
        if owner_only and stat.S_IMODE(mode) not in OWNER_ONLY:
            return fail(
                f"{path} has mode {stat.S_IMODE(mode):04o}; only its owner may read it",
                f"chmod 600 {shlex.quote(str(path))}",
            )
        return ok(f"{path}")

    return Check(name, run)


def command_version(
    name: str,
    argv: Sequence[str],
    *,
    exact: str | None = None,
    minimum: tuple[int, ...] | None = None,
    fix: str,
    probes: Probes = SYSTEM,
) -> Check:
    """The command answers with a version, and with the right one."""
    wanted = ""
    if exact is not None:
        wanted = f", {exact} is needed"
    elif minimum is not None:
        wanted = f", at least {'.'.join(map(str, minimum))} is needed"

    def run() -> Finding:
        answer = probes.run(argv, COMMAND_SECONDS)
        if answer.missing:
            return fail(f"{argv[0]} is not found on PATH{wanted}", fix)
        if answer.timed_out:
            return fail(
                f"{argv[0]} did not answer within {COMMAND_SECONDS:g} s{wanted}",
                f"run `{shlex.join(argv)}` by hand: if it answers, this machine was too busy, "
                f"else {fix}",
            )
        found = _VERSION.search(answer.stdout)
        if answer.code != 0 or found is None:
            return fail(f"{argv[0]} does not tell its version{wanted}", fix)
        version = found[0]
        if exact is not None and version != exact:
            return fail(f"{argv[0]} is version {version}{wanted}", fix)
        if minimum is not None and _numbers(version) < minimum:
            return fail(f"{argv[0]} is version {version}{wanted}", fix)
        return ok(f"{argv[0]} {version}")

    return Check(name, run)


def _host_port(address: str) -> tuple[str, int] | None:
    try:
        parts = urllib.parse.urlsplit(f"//{address}")
        return (parts.hostname, parts.port) if parts.hostname and parts.port else None
    except ValueError:
        return None


def shown_address(url: str) -> str | None:
    """Host and port of a URL, without user info, path or query; None when it has no host."""
    try:
        parts = urllib.parse.urlsplit(url if "//" in url else f"//{url}")
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return host if port is None else f"{host}:{port}"


def reachable(name: str, address: str, *, fix: str, probes: Probes = SYSTEM) -> Check:
    """Something accepts a connection at ``host:port``. Nothing is sent to it."""

    def run() -> Finding:
        found = _host_port(address)
        if found is None:
            return fail("the configured address is not host:port", fix)
        host, port = found
        if not probes.connect(host, port, CONNECT_SECONDS):
            return fail(f"nothing answers at {host}:{port}", fix)
        return ok(f"{host}:{port} accepts connections")

    return Check(name, run)


def _size_of(document: object, model: str) -> int | None:
    """The size of ``model`` in Ollama's list, 0 when it states none, None when not listed."""
    models = cast("dict[str, object]", document).get("models")
    if not isinstance(models, list):
        raise ValueError("no list of models")
    names = {model, f"{model}:latest"}
    for item in cast("list[object]", models):
        if isinstance(item, dict):
            entry = cast("dict[str, object]", item)
            if entry.get("name") in names:
                size = entry.get("size")
                return size if isinstance(size, int) else 0
    return None


def local_model(url: str | None, model: str | None, probes: Probes = SYSTEM) -> Check:
    """The optional local model: only asked for when an address is given."""

    def run() -> Finding:
        if not url:
            return skipped(_NO_MODEL)
        if not model:
            return warn(
                "an Ollama address is given but no model",
                f"name one with --ollama-model or {OLLAMA_MODEL_ENV}",
            )
        where = shown_address(url) or "the given address"
        try:
            document = probes.get_json(f"{url.rstrip('/')}/api/tags", CONNECT_SECONDS)
            if not isinstance(document, dict):
                raise ValueError("not an object")
            size = _size_of(cast("object", document), model)
        except (OSError, ValueError) as exc:
            return warn(
                f"no list of models from Ollama at {where} ({type(exc).__name__})",
                "start it with `ollama serve`, or give the right address",
            )
        if size is None:
            return warn(f"Ollama at {where} has no model {model}", f"ollama pull {model}")
        free = probes.available_memory()
        if free is None or size == 0:
            return warn(
                f"whether the model {model} fits in memory cannot be told",
                "compare its size in `ollama list` with the free memory by hand",
            )
        # a fifth on top for the context and the server itself
        if size * 1.2 > free:
            return warn(
                f"the model {model} has {gigabytes(size)} and needs a fifth more; "
                f"{gigabytes(free)} are available",
                "use a smaller model, or free memory",
            )
        return ok(f"{model} at {where}, {gigabytes(size)}, fits in {gigabytes(free)}")

    return Check("local model", run)


def docker_command(probes: Probes = SYSTEM, *, docker: str = "docker") -> Check:
    return command_version(
        "docker command",
        (docker, "--version"),
        fix="install Docker (https://docs.docker.com/get-docker/) and put it on PATH",
        probes=probes,
    )


def docker_daemon(probes: Probes = SYSTEM, *, docker: str = "docker") -> Check:
    """The daemon answers and may use enough memory. It is only asked, never started."""

    def run() -> Finding:
        answer = probes.run((docker, "info", "--format", "{{.MemTotal}}"), COMMAND_SECONDS)
        text = answer.stdout.strip()
        memory = int(text) if re.fullmatch(r"[0-9]{1,18}", text) else 0
        if answer.code != 0 or memory == 0:
            return fail("the Docker daemon does not answer", DOCKER_FIX)
        what = f"the Docker daemon may use {memory / GIB:.1f} GiB of memory"
        if memory < DOCKER_MEMORY_FAIL:
            return fail(
                f"{what}, at least {DOCKER_MEMORY_FAIL / GIB:.1f} GiB are needed",
                "in Docker Desktop raise it to 6 GB or more: Settings, Resources, Memory; "
                "on Linux use a machine with more memory",
            )
        return ok(what)

    return Check("docker daemon", run)
