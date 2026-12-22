"""``crossguard loadtest``: put the service under load on one machine and measure it.

``fake-github`` serves invented repositories, ``stub-worker`` replaces the model worker, ``run``
sends signed webhooks and writes a measurement with its report, ``report`` writes the report of a
saved measurement again. It has never run against real services. ``deploy/README.md`` says how.

Exit codes: 0 done, 1 something that was running stopped answering or a start check failed,
2 not started.
"""

from __future__ import annotations

import argparse
import asyncio
import math
import re
import sys
from pathlib import Path
from typing import Final

from .addresses import LOOPBACK, address_problem

PORT: Final = 8480
CONTAINER_MARK: Final = Path("/.dockerenv")
"""Docker puts this file into every container."""


def _seconds(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _rate(text: str) -> float:
    value = _seconds(text)
    if value == 0:
        raise argparse.ArgumentTypeError("must be more than 0")
    return value


def _commit(text: str) -> str:
    if re.fullmatch(r"[0-9a-f]{7,40}", text) is None:
        raise argparse.ArgumentTypeError("must be 7 to 40 characters of a commit id")
    return text


def _workers(text: str) -> dict[str, int]:
    found: dict[str, int] = {}
    for part in text.split(","):
        queue, _, count = part.partition("=")
        if queue not in ("scan", "llm", "sandbox") or not count.isdecimal() or queue in found:
            raise argparse.ArgumentTypeError("must look like scan=1,llm=1,sandbox=1")
        found[queue] = int(count)
    return found


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parts = parser.add_subparsers(dest="loadtest_command", required=True)

    fake = parts.add_parser("fake-github", help="serve invented repositories; accepts any token")
    fake.add_argument("--host", default="127.0.0.1")
    fake.add_argument("--port", type=int, default=PORT)
    fake.add_argument("--repositories", type=_positive, default=None)
    fake.add_argument("--pulls", type=_positive, default=None, help="for each repository")
    fake.add_argument("--seed", type=int, default=None, help="another seed gives other commits")
    fake.add_argument("--app-id", type=int, default=None, help="app_id of the service")
    fake.add_argument(
        "--container-network",
        action="store_true",
        help="allow another address than loopback; only inside a container",
    )

    stub = parts.add_parser("stub-worker", help="serve the llm queue with a fixed answer")
    stub.add_argument("--config", type=Path, default=None, help="worker configuration file")
    stub.add_argument("--delay", type=_seconds, required=True, help="seconds for each answer")
    stub.add_argument("--fake-url", default=None, help="the fake GitHub, which counts the calls")

    run_ = parts.add_parser("run", help="send signed webhooks and measure")
    run_.add_argument("--config", type=Path, required=True, help="the service's configuration")
    run_.add_argument("--api-url", required=True)
    run_.add_argument("--count", type=_positive, required=True)
    arrival = run_.add_mutually_exclusive_group(required=True)
    arrival.add_argument("--burst", action="store_true", help="all at once")
    arrival.add_argument("--rate", type=_rate, default=None, help="webhooks per second")
    run_.add_argument(
        "--deadline", type=_seconds, required=True, help="seconds each review has, from its webhook"
    )
    run_.add_argument("--out", type=Path, required=True, help="a directory outside any repository")
    run_.add_argument("--workers", type=_workers, default=None, help="scan=1,llm=1,sandbox=1")
    run_.add_argument("--stub-delay", type=_seconds, default=None)
    run_.add_argument("--commit", type=_commit, required=True, help="the commit under test")
    run_.add_argument("--note", default="", help="what else a reader has to know")

    again = parts.add_parser("report", help="write the report of a saved measurement")
    again.add_argument("--input", type=Path, required=True)
    again.add_argument("--out", type=Path, required=True)


def _stop(message: str, code: int = 2) -> int:
    print(f"crossguard loadtest: {message}", file=sys.stderr)
    return code


def _fake_github(args: argparse.Namespace) -> int:
    if args.host not in LOOPBACK:
        if not args.container_network:
            return _stop("the fake GitHub listens on 127.0.0.1 only (see --container-network)")
        if not CONTAINER_MARK.exists():
            return _stop("--container-network works inside a Docker container only")
    import uvicorn

    from .fake_github import create_fake_app
    from .synthetic import World

    given = {
        name: getattr(args, name)
        for name in ("repositories", "pulls", "seed", "app_id")
        if getattr(args, name) is not None
    }
    print("This is a FAKE GitHub for load tests. It accepts any token.", flush=True)
    app = create_fake_app(World(**given))
    uvicorn.run(app, host=args.host, port=args.port, access_log=False, server_header=False)
    return 0


def _stub_worker(args: argparse.Namespace) -> int:
    problem = None if args.fake_url is None else address_problem(args.fake_url)
    if problem is not None:
        return _stop(f"--fake-url {problem}")
    from crossguard_api.config import ConfigError
    from crossguard_api.logs import quiet_http_loggers
    from crossguard_preflight.core import at_start
    from crossguard_worker.config import check_secret_files, load_worker_config, with_queues
    from crossguard_worker.preflight import start_checks

    from .stub_model import StubModel, Unreachable, counter, serve

    try:
        config = with_queues(load_worker_config(args.config), ("llm",))
        check_secret_files(config)
    except ConfigError as exc:
        return _stop(str(exc))
    if not at_start("crossguard loadtest stub-worker", start_checks(config)):
        return 1
    print("This worker answers with a STUB. No model is asked.", flush=True)
    quiet_http_loggers()
    try:
        asyncio.run(serve(config, StubModel(args.delay, counter(args.fake_url))))
    except Unreachable as exc:
        return _stop(str(exc), 1)
    except KeyboardInterrupt:
        return 0
    return 0


def _run(args: argparse.Namespace) -> int:
    import httpx

    from crossguard_api.config import ConfigError, load_config

    from .report import output_problem, write_measurement, write_report
    from .send import Options, RunRefused, measure

    out: Path = args.out
    problem = output_problem(out)
    if problem is not None:
        return _stop(f"--out {problem}")
    if (out / "measurement.json").exists():
        return _stop("--out already holds a measurement: name another directory")
    try:
        config = load_config(args.config)
        if config.driver == "temporal" and (args.workers is None or args.stub_delay is None):
            return _stop("the Temporal driver needs --workers and --stub-delay for the report")
        out.mkdir(parents=True, exist_ok=True)
        options = Options(
            api_url=args.api_url,
            count=args.count,
            rate=args.rate,
            deadline=args.deadline,
            commit=args.commit,
            workers=args.workers or {},
            stub_delay=args.stub_delay,
            note=args.note,
        )
        measured = asyncio.run(measure(config, options))
        paths = (write_measurement(measured, out), write_report(measured, out))
    except (ConfigError, RunRefused) as exc:
        return _stop(str(exc))
    except httpx.HTTPError as exc:
        return _stop(f"the fake GitHub stopped answering ({type(exc).__name__})", 1)
    except OSError as exc:
        return _stop(f"--out cannot be written ({type(exc).__name__})")
    ended = measured.outcomes
    print(
        f"{measured.n} webhooks: {sum(ended.finished.values())} finished, "
        f"{sum(ended.without_result.values())} ended without a result, "
        f"{len(ended.unfinished)} unfinished, {sum(ended.refused.values())} refused, "
        f"{ended.unanswered} without an answer"
    )
    for path in paths:
        print(path)
    return 0


def _report(args: argparse.Namespace) -> int:
    from pydantic import ValidationError

    from .report import Measurement, output_problem, write_report

    problem = output_problem(args.out)
    if problem is not None:
        return _stop(f"--out {problem}")
    try:
        measured = Measurement.model_validate_json(args.input.read_bytes())
        args.out.mkdir(parents=True, exist_ok=True)
        print(write_report(measured, args.out))
    except ValidationError:
        return _stop("--input is not a measurement of this version")
    except OSError as exc:
        return _stop(f"a file cannot be read or written ({type(exc).__name__})")
    return 0


def run(args: argparse.Namespace) -> int:
    commands = {
        "fake-github": _fake_github,
        "stub-worker": _stub_worker,
        "run": _run,
        "report": _report,
    }
    return commands[args.loadtest_command](args)
