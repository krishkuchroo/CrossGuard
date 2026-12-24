"""``crossguard why <id>``: print a recorded decision from the session audit chains.

The id is an audit event id or a subject id. The command reads ``audit.jsonl`` and
``proxy-audit.jsonl`` of the sessions under the harness home and prints the person's copy of
each matching decision, with its place on its chain and whether that chain verifies.

The stored JSON is read as plain data and never passes through a contracts model, so a record
written by an older version is still shown (D-05). Every stored string is escaped before it
reaches the terminal: a stored value cannot drive it (D-04). The wording is "recorded": the
command reports what the files hold and does not describe a decision as right. It writes nothing.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol, TextIO, cast
from uuid import UUID

from crossguard_contracts import verify_stored_chain

from .audit_sink import AUDIT_MAX_BYTES
from .base import HarnessError
from .decision_store import AUDIT_LOG_NAMES
from .paths import resolve_harness_home

EXIT_FOUND = 0
EXIT_NOT_FOUND = 1
EXIT_USAGE = 2
EXIT_CHAIN_BROKEN = 3

PREFIX = "crossguard why"
SESSION_ID_PATTERN = re.compile(r"^[0-9a-f]{12}$")
MAX_ID_LENGTH = 256
NOT_RECORDED = "not recorded"


class WhyDeps(Protocol):
    """What ``run`` needs from its caller; ``cli.HarnessDeps`` satisfies it."""

    @property
    def environ(self) -> Mapping[str, str]: ...

    @property
    def user_home(self) -> str: ...

    @property
    def harness_home(self) -> str | None: ...

    @property
    def stdout(self) -> TextIO: ...

    @property
    def stderr(self) -> TextIO: ...


@dataclass(frozen=True)
class Match:
    """One stored event that holds the wanted decision, and where it sits."""

    session_id: str
    log_name: str
    index: int
    total: int
    event: Mapping[str, object]
    chain_intact: bool


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("id", help="an audit event id or a subject id of a recorded decision")
    parser.add_argument("--session", default=None, help="a session directory id to look in")
    parser.add_argument("--home", default=None, help="the harness home to read")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print each stored event as one line of ASCII JSON",
    )


def plain(value: object) -> str:
    """``value`` as text that cannot drive a terminal.

    A value that is not a string is first written as ASCII JSON. A backslash becomes two, and
    every character that is not printable becomes ``\\xNN``, ``\\uNNNN`` or ``\\UNNNNNNNN``.
    """
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)
    out: list[str] = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char.isprintable():
            out.append(char)
        else:
            code = ord(char)
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
    return "".join(out)


def _object(value: object) -> dict[str, object] | None:
    if isinstance(value, dict):
        return {str(key): item for key, item in cast("dict[object, object]", value).items()}
    return None


def _list(value: object) -> list[object] | None:
    return cast("list[object]", value) if isinstance(value, list) else None


def read_audit_lines(path: str, warn: Callable[[str], None]) -> list[str] | None:
    """The non-empty lines of one audit file; ``None`` when it is absent or not a plain file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(AUDIT_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > AUDIT_MAX_BYTES:
        warn(f"{PREFIX}: {os.path.basename(path)} is larger than {AUDIT_MAX_BYTES} bytes; skipped")
        return None
    return [raw.decode("utf-8", errors="replace") for raw in data.split(b"\n") if raw]


def chain_is_intact(lines: list[str]) -> bool:
    try:
        return verify_stored_chain(lines)
    except (ValueError, UnicodeError, RecursionError):
        return False


def session_ids(home: str, session: str | None) -> list[str]:
    """Session directory ids under ``<home>/sessions``, newest first; links are skipped."""
    root = os.path.join(home, "sessions")
    try:
        if not stat.S_ISDIR(os.lstat(root).st_mode):
            return []
        names = os.listdir(root)
    except OSError:
        return []
    found: list[tuple[float, str]] = []
    for name in names:
        if SESSION_ID_PATTERN.fullmatch(name) is None:
            continue
        if session is not None and name != session:
            continue
        try:
            info = os.lstat(os.path.join(root, name))
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode):
            found.append((info.st_mtime, name))
    found.sort(key=lambda item: (-item[0], item[1]))
    return [name for _, name in found]


def _wanted(identifier: str) -> set[str]:
    wanted = {identifier}
    with contextlib.suppress(ValueError):
        wanted.add(str(UUID(identifier)))
    return wanted


def _event_matches(event: Mapping[str, object], wanted: set[str]) -> bool:
    body = _object(event.get("body"))
    record = None if body is None else _object(body.get("decision_record"))
    if record is None:
        return False
    event_id = event.get("event_id")
    if isinstance(event_id, str):
        if event_id in wanted:
            return True
        try:
            if str(UUID(event_id)) in wanted:
                return True
        except ValueError:
            pass
    subject = _object(record.get("subject"))
    subject_id = None if subject is None else subject.get("id")
    return isinstance(subject_id, str) and subject_id in wanted


def _time_key(event: Mapping[str, object]) -> tuple[int, float]:
    stamp = event.get("ts")
    if isinstance(stamp, str):
        try:
            parsed = datetime.fromisoformat(stamp)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return (0, -parsed.timestamp())
        except (ValueError, OverflowError, OSError):
            pass
    return (1, 0.0)


def _ignore(message: str) -> None:
    del message


def find_decisions(
    home: str,
    identifier: str,
    *,
    session: str | None = None,
    warn: Callable[[str], None] | None = None,
) -> list[Match]:
    """Every recorded decision with this event id or subject id, newest first."""
    emit: Callable[[str], None] = warn if warn is not None else _ignore
    wanted = _wanted(identifier)
    matches: list[Match] = []
    for session_id in session_ids(home, session):
        for log_name in AUDIT_LOG_NAMES:
            lines = read_audit_lines(os.path.join(home, "sessions", session_id, log_name), emit)
            if not lines:
                continue
            intact = chain_is_intact(lines)
            for index, line in enumerate(lines):
                try:
                    event = _object(json.loads(line))
                except (ValueError, RecursionError):
                    continue
                if event is None or not _event_matches(event, wanted):
                    continue
                matches.append(
                    Match(
                        session_id=session_id,
                        log_name=log_name,
                        index=index,
                        total=len(lines),
                        event=event,
                        chain_intact=intact,
                    )
                )
    matches.sort(key=lambda match: _time_key(match.event))
    return matches


def _shown(value: object) -> str:
    return NOT_RECORDED if value is None else plain(value)


def _fact(value: object) -> str:
    if isinstance(value, str):
        return f'"{plain(value)}"'
    return plain(value)


def _facts(request: Mapping[str, object] | None) -> str:
    args = None if request is None else _object(request.get("args"))
    if args is None:
        return NOT_RECORDED
    parts = [
        f"{plain(key)}={_fact(item)}" for key, item in sorted(args.items()) if item is not None
    ]
    return "; ".join(parts) if parts else NOT_RECORDED


def _joined(value: object) -> str:
    items = _list(value)
    if items is None:
        return NOT_RECORDED
    return ", ".join(plain(item) for item in items) if items else "none"


def _checks(record: Mapping[str, object]) -> str:
    items = _list(record.get("checks"))
    if items is None:
        return NOT_RECORDED
    parts: list[str] = []
    for item in items:
        check = _object(item)
        if check is None:
            parts.append(plain(item))
            continue
        passed = check.get("passed")
        state = "passed" if passed is True else "failed" if passed is False else plain(passed)
        parts.append(f"{plain(check.get('name'))}={state}")
    return ", ".join(parts) if parts else "none"


def _mode(body: Mapping[str, object]) -> str:
    mode = body.get("mode")
    if mode is None:
        return NOT_RECORDED
    headless = body.get("headless")
    if headless is True:
        return f"{plain(mode)}, headless"
    if headless is False:
        return f"{plain(mode)}, interactive"
    return plain(mode)


def _links(event: Mapping[str, object]) -> str | None:
    items = _list(event.get("links"))
    if not items:
        return None
    parts: list[str] = []
    for item in items:
        link = _object(item)
        if link is None:
            parts.append(plain(item))
            continue
        target = link.get("event_id")
        parts.append(
            f"{plain(link.get('chain_id'))}" + ("" if target is None else f" {plain(target)}")
        )
    return "; ".join(parts)


def render(match: Match) -> list[str]:
    """The person's copy of one match, one escaped line per fact."""
    event = match.event
    body = _object(event.get("body")) or {}
    record = _object(body.get("decision_record")) or {}
    request = _object(body.get("request"))
    subject = _object(record.get("subject")) or {}
    tool = None if request is None else request.get("tool")
    if tool is None:
        tool = body.get("tool")
    lines = [
        f"recorded decision {_shown(event.get('event_id'))}",
        f"decision: {_shown(record.get('decision'))}",
        f"effective decision: {_shown(body.get('effective_decision'))}",
        f"rule: {_shown(record.get('rule_id'))}",
        f"reason: {_shown(body.get('reason'))}",
        f"would change if: {_shown(record.get('would_change_if'))}",
        f"subject: {_shown(subject.get('kind'))} {_shown(subject.get('id'))}",
        f"tool: {_shown(tool)}",
        f"facts: {_facts(request)}",
    ]
    tokens = None if request is None else request.get("argv_tokens")
    if tokens is not None:
        lines.append(f"argv tokens: {plain(tokens)}")
    lines.extend(
        [
            f"arg labels: {_joined(None if request is None else request.get('arg_labels'))}",
            f"session labels: {_joined(body.get('session_labels'))}",
            f"checks: {_checks(record)}",
            f"policy bundle: {_shown(body.get('policy_bundle_version'))}",
            f"mode: {_mode(body)}",
            f"time: {_shown(event.get('ts'))}",
            f"session: {plain(match.session_id)} (chain {_shown(event.get('chain_id'))})",
        ]
    )
    links = _links(event)
    if links is not None:
        lines.append(f"links: {links}")
    state = "chain verifies" if match.chain_intact else "chain does not verify"
    lines.append(
        f"chain: {plain(match.log_name)} event {match.index + 1} of {match.total} "
        f"(seq {_shown(event.get('seq'))}); {state}"
    )
    return lines


def _usable(identifier: str) -> bool:
    return (
        bool(identifier)
        and identifier == identifier.strip()
        and len(identifier) <= MAX_ID_LENGTH
        and identifier.isprintable()
    )


def _strict_json(event: object) -> str:
    """The event as JSON a strict parser accepts; a stored NaN or infinity becomes a string."""
    try:
        return json.dumps(event, sort_keys=True, ensure_ascii=True, allow_nan=False)
    except ValueError:
        return json.dumps(_without_non_finite(event), sort_keys=True, ensure_ascii=True)


def _without_non_finite(value: object) -> object:
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        return repr(value)
    if isinstance(value, dict):
        return {
            str(key): _without_non_finite(item)
            for key, item in cast("dict[object, object]", value).items()
        }
    if isinstance(value, list):
        return [_without_non_finite(item) for item in cast("list[object]", value)]
    return value


def run(args: argparse.Namespace, deps: WhyDeps | None = None) -> int:
    if deps is None:
        # The dispatcher's registry calls ``run(args)``; the default dependencies live in
        # ``cli``, which imports this module, so the import is made here.
        from .cli import default_deps

        deps = default_deps()
    identifier: str = args.id
    session: str | None = args.session
    as_json: bool = bool(getattr(args, "as_json", False))
    if not _usable(identifier):
        print(
            f"{PREFIX}: the id must be 1 to {MAX_ID_LENGTH} printable characters "
            "with no space around it",
            file=deps.stderr,
        )
        return EXIT_USAGE
    if session is not None and SESSION_ID_PATTERN.fullmatch(session) is None:
        print(
            f"{PREFIX}: --session must be a session directory id (12 hex digits)", file=deps.stderr
        )
        return EXIT_USAGE
    try:
        home = resolve_harness_home(
            explicit=args.home or deps.harness_home,
            environ=deps.environ,
            user_home=deps.user_home,
        )
    except HarnessError as error:
        print(f"{PREFIX}: {error.message}", file=deps.stderr)
        return EXIT_USAGE

    def warn(message: str) -> None:
        print(message, file=deps.stderr)

    matches = find_decisions(home, identifier, session=session, warn=warn)
    if not matches:
        print(
            f"{PREFIX}: no recorded decision {plain(identifier)} under {plain(home)}",
            file=deps.stderr,
        )
        return EXIT_NOT_FOUND
    reported: set[tuple[str, str]] = set()
    for position, match in enumerate(matches):
        if as_json:
            print(_strict_json(match.event), file=deps.stdout)
            key = (match.session_id, match.log_name)
            if not match.chain_intact and key not in reported:
                reported.add(key)
                print(
                    f"{PREFIX}: chain {plain(match.log_name)} of session "
                    f"{plain(match.session_id)} does not verify",
                    file=deps.stderr,
                )
            continue
        if position:
            print(file=deps.stdout)
        for line in render(match):
            print(line, file=deps.stdout)
    return EXIT_FOUND if all(match.chain_intact for match in matches) else EXIT_CHAIN_BROKEN
