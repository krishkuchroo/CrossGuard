"""``crossguard doctor``: say what is missing here and what to type to fix it.

It only looks: it deletes nothing, starts nothing and installs nothing, and it never prints the
content of a file. The one thing it writes is a small file of its own in a checkouts directory,
to see that the directory can be written to; it removes that file again.

``--role`` picks what to check: ``host`` is this machine; ``api``, ``scan``, ``llm``, ``sandbox``
and ``launcher`` read the configuration file of that service and ask what the service asks itself
at its start; ``harness`` looks at the coding-agent harness in the current directory; ``all`` is
every role, without those whose configuration file does not exist.

Exit codes: 0 nothing failed (there may be warnings), 1 a check failed, 2 usage or configuration
error.

The checks of a service live in its package; heavy imports happen inside ``run``.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Final

from crossguard_preflight.core import Check, Finding, fail, ok, skipped
from crossguard_preflight.parts import OLLAMA_MODEL_ENV, OLLAMA_URL_ENV

if TYPE_CHECKING:
    from crossguard_preflight.probes import Probes

WITH_CONFIG: Final = ("api", "scan", "llm", "sandbox", "launcher")
ROLES: Final = ("host", *WITH_CONFIG, "harness")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--role",
        choices=(*ROLES, "all"),
        default="host",
        help="what to check (default: host, this machine)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="configuration file of the role; only with " + ", ".join(WITH_CONFIG),
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="print JSON")
    parser.add_argument(
        "--ollama-url",
        default=None,
        help=f"address of a local Ollama (default: ${OLLAMA_URL_ENV}; without one it is not asked)",
    )
    parser.add_argument(
        "--ollama-model",
        default=None,
        help=f"the local model to look for (default: ${OLLAMA_MODEL_ENV})",
    )


# ---------------------------------------------------------------- the harness


def _opa(environ: Mapping[str, str], workspace: str) -> Finding:
    from crossguard_harness.policy_engine import locate_opa

    path = locate_opa(environ, workspace)
    if path is None:
        return fail(
            "opa is not found on PATH outside this directory",
            "install OPA 1.x (macOS: brew install opa; else https://www.openpolicyagent.org)",
        )
    return ok(path)


def _claude(environ: Mapping[str, str], workspace: str) -> Finding:
    from crossguard_harness.base import HarnessError
    from crossguard_harness.claude import MIN_CLAUDE_VERSION, find_claude, read_claude_version

    try:
        path = find_claude(environ=environ, workspace=workspace)
        version = read_claude_version(path, environ=environ)
    except HarnessError as exc:
        # its message can quote the tool's output; its remedy is a fixed text
        return fail(
            "claude is not found on PATH outside this directory or does not tell its version",
            exc.remedy or "run `claude --version` by hand and install Claude Code again",
        )
    found = ".".join(map(str, version))
    if version < MIN_CLAUDE_VERSION:
        return fail(
            f"claude is version {found}, at least {'.'.join(map(str, MIN_CLAUDE_VERSION))} is "
            "needed",
            "run `claude update`, then `crossguard harness init --profile <name>` again",
        )
    return ok(f"{path} {found}")


def _install_record(environ: Mapping[str, str], user_home: str, workspace: str) -> Finding:
    from crossguard_harness.base import HarnessError
    from crossguard_harness.install import read_install_record, workspace_id
    from crossguard_harness.paths import resolve_harness_home

    init = "crossguard harness init --profile <name>"
    try:
        home = resolve_harness_home(explicit=None, environ=environ, user_home=user_home)
        folder = Path(home, "installs", workspace_id(workspace))
        names = sorted(path.stem for path in folder.glob("*.json"))
        found = [name for name in names if read_install_record(home, workspace, name)]
    except HarnessError as exc:
        return fail("an install record of the harness cannot be read", exc.remedy or init)
    if not found:
        return fail(f"the harness is not set up for {workspace}", f"{init}, in that directory")
    return ok(f"set up for {workspace}: {', '.join(found)}")


def harness_checks(environ: Mapping[str, str], user_home: str, workspace: str) -> tuple[Check, ...]:
    """What a harness session needs in ``workspace`` (a real path). The harness is only read."""
    return (
        Check("opa", lambda: _opa(environ, workspace)),
        Check("claude", lambda: _claude(environ, workspace)),
        Check("install record", lambda: _install_record(environ, user_home, workspace)),
    )


# ---------------------------------------------------------------- the roles


def _host(probes: Probes) -> Sequence[Check]:
    from crossguard_preflight.host import host_checks, secrets_dir

    return host_checks(
        secrets_dir(probes.environ, Path.home()),
        ollama_url=probes.environ.get(OLLAMA_URL_ENV),
        ollama_model=probes.environ.get(OLLAMA_MODEL_ENV),
        probes=probes,
    )


def _not_configured(path: Path) -> Sequence[Check]:
    return (Check("configuration", lambda: skipped(f"{path} does not exist")),)


def _api(config: Path | None, probes: Probes, every: bool) -> Sequence[Check]:
    from crossguard_api.config import config_path, load_config, load_secrets
    from crossguard_api.preflight import api_checks

    path = config_path(config)
    if every and not path.exists():
        return _not_configured(path)
    loaded = load_config(path)
    return api_checks(loaded, load_secrets(loaded), probes=probes)


def _worker(queue: str, config: Path | None, probes: Probes, every: bool) -> Sequence[Check]:
    from crossguard_worker.config import load_worker_config, with_queues, worker_config_path
    from crossguard_worker.preflight import worker_checks

    path = worker_config_path(config)
    if every and not path.exists():
        return _not_configured(path)
    loaded = load_worker_config(path)
    if every and queue not in loaded.queues:
        return (Check("configuration", lambda: skipped(f"{path} does not serve this queue")),)
    return worker_checks(with_queues(loaded, (queue,)), queue, probes=probes)


def _launcher(config: Path | None, probes: Probes, every: bool) -> Sequence[Check]:
    from crossguard_sandbox.config import config_path, load_config
    from crossguard_sandbox.preflight import launcher_checks

    path = config_path(config)
    if every and not path.exists():
        return _not_configured(path)
    return launcher_checks(load_config(path), probes=probes)


def _checks(role: str, config: Path | None, probes: Probes, *, every: bool) -> Sequence[Check]:
    match role:
        case "host":
            return _host(probes)
        case "api":
            return _api(config, probes, every)
        case "scan" | "llm" | "sandbox":
            return _worker(role, config, probes, every)
        case "launcher":
            return _launcher(config, probes, every)
        case "harness":
            return harness_checks(probes.environ, str(Path.home()), os.path.realpath(os.getcwd()))
        case _:
            raise ValueError("unknown role")


def run(args: argparse.Namespace) -> int:
    from crossguard_api.config import ConfigError
    from crossguard_preflight import probes as system
    from crossguard_preflight.core import as_json, failed, render, run_checks
    from crossguard_sandbox.config import ConfigError as LauncherConfigError

    role: str = args.role
    config: Path | None = args.config
    if config is not None and role not in WITH_CONFIG:
        print(f"crossguard doctor: --config has no meaning with --role {role}", file=sys.stderr)
        return 2
    environ = dict(os.environ)
    for name, value in ((OLLAMA_URL_ENV, args.ollama_url), (OLLAMA_MODEL_ENV, args.ollama_model)):
        if value is not None:
            environ[name] = value
    probes = replace(system.SYSTEM, environ=environ)
    try:
        if role == "all":
            checks = [
                Check(f"{each}: {check.name}", check.run)
                for each in ROLES
                for check in _checks(each, None, probes, every=True)
            ]
        else:
            checks = list(_checks(role, config, probes, every=False))
    except (ConfigError, LauncherConfigError) as exc:
        print(f"crossguard doctor: {exc}", file=sys.stderr)
        return 2
    results = run_checks(checks)
    print(as_json(results) if args.as_json else render(results))
    return 1 if failed(results) else 0
