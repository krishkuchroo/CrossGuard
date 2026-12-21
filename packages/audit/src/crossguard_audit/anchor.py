"""The git anchor: a copy of the ledger head kept in a repository outside the database.

A database owner who rewrites or truncates the ledger chain no longer matches a hash that
was committed here, so ``verify_store`` can see the change up to the anchored seq. Pushing
this repository to another place is a later, owner-approved step: no remote or credential
exists, nothing in this phase calls ``GitAnchorRepo.push``, and this module holds no
secret. The ledger is tamper-evident, not tamper-proof.

Every git call is a fixed argv list run with the shell disabled. Identity and signing are
pinned on the command line and in the environment, hooks are switched off, and the user's
global and system git configuration is ignored, so no personal identity is written and no
repository hook runs. The anchors file is read as committed at ``HEAD``, never from the
working tree, so an edit that was never committed is neither trusted nor committed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, cast

from crossguard_contracts import canonical_json, verify_stored_chain

from .errors import AnchorError
from .store import LEDGER_CHAIN_ID, ChainHead

ANCHORS_FILE: Final = "anchors.jsonl"

_GIT_NAME: Final = "crossguard-audit"
_GIT_EMAIL: Final = "audit@crossguard.invalid"
_GIT_CONFIG: Final[tuple[str, ...]] = (
    f"user.name={_GIT_NAME}",
    f"user.email={_GIT_EMAIL}",
    "commit.gpgsign=false",
    "core.hooksPath=/dev/null",
)
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_REMOTE_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_RECORD_KEYS: Final = ("ledger_seq", "ledger_hash", "event_id", "anchored_at")


@dataclass(frozen=True)
class AnchorRecord:
    """One anchored ledger head: a line of ``anchors.jsonl``."""

    ledger_seq: int
    ledger_hash: str
    event_id: str
    anchored_at: str
    """ISO-8601 UTC, to the second."""

    def to_json_line(self) -> str:
        return canonical_json(
            {
                "ledger_seq": self.ledger_seq,
                "ledger_hash": self.ledger_hash,
                "event_id": self.event_id,
                "anchored_at": self.anchored_at,
            }
        )

    @classmethod
    def from_json_line(cls, line: str) -> AnchorRecord:
        try:
            raw: object = json.loads(line)
        except ValueError:
            raise AnchorError("an anchor line is not valid JSON") from None
        if not isinstance(raw, dict):
            raise AnchorError("an anchor line is not a JSON object")
        fields = cast("dict[str, object]", raw)
        if sorted(fields) != sorted(_RECORD_KEYS):
            raise AnchorError("an anchor line does not have exactly the four anchor keys")
        seq = fields["ledger_seq"]
        ledger_hash = fields["ledger_hash"]
        event_id = fields["event_id"]
        anchored_at = fields["anchored_at"]
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise AnchorError("an anchor line has a ledger_seq that is not an integer >= 0")
        if not isinstance(ledger_hash, str) or _HEX64.fullmatch(ledger_hash) is None:
            raise AnchorError("an anchor line has a ledger_hash that is not 64 lower-case hex")
        if not isinstance(event_id, str) or not event_id:
            raise AnchorError("an anchor line has an empty event_id")
        if not isinstance(anchored_at, str) or not anchored_at:
            raise AnchorError("an anchor line has an empty anchored_at")
        return cls(
            ledger_seq=seq, ledger_hash=ledger_hash, event_id=event_id, anchored_at=anchored_at
        )


def ledger_head_from_stored(stored: Sequence[str]) -> ChainHead | None:
    """The head of the ledger chain read from its stored text, or ``None`` when empty.

    It decides with ``verify_stored_chain`` on the text, not with the ``audit_chains``
    cache, so a broken ledger is refused here and is never anchored.
    """
    if not stored:
        return None
    if not verify_stored_chain(stored):
        raise AnchorError("the ledger chain does not verify, so it is not anchored")
    try:
        last: object = json.loads(stored[-1])
    except ValueError:
        raise AnchorError("the last ledger entry is not valid JSON") from None
    if not isinstance(last, dict):
        raise AnchorError("the last ledger entry is not a JSON object")
    fields = cast("dict[str, object]", last)
    seq = fields.get("seq")
    ledger_hash = fields.get("hash")
    event_id = fields.get("event_id")
    if fields.get("chain_id") != LEDGER_CHAIN_ID:
        raise AnchorError("the stored chain is not the ledger chain")
    if (
        not isinstance(seq, int)
        or isinstance(seq, bool)
        or not isinstance(ledger_hash, str)
        or not isinstance(event_id, str)
    ):
        raise AnchorError("the last ledger entry lacks a seq, hash or event id")
    return ChainHead(
        chain_id=LEDGER_CHAIN_ID, seq=seq, hash=ledger_hash, event_id=event_id, finished=False
    )


def _pinned_env() -> dict[str, str]:
    """The process environment minus every ``GIT_*`` variable, plus a fixed identity.

    Identity variables override ``-c user.name``, and global configuration can add signing
    or hooks, so both are pinned here as well.
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_AUTHOR_NAME": _GIT_NAME,
            "GIT_COMMITTER_NAME": _GIT_NAME,
            "GIT_AUTHOR_EMAIL": _GIT_EMAIL,
            "GIT_COMMITTER_EMAIL": _GIT_EMAIL,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def _argv(args: Sequence[str]) -> list[str]:
    argv = ["git"]
    for setting in _GIT_CONFIG:
        argv += ["-c", setting]
    return [*argv, *args]


class GitAnchorRepo:
    """A local git repository that holds ``anchors.jsonl``, one commit per anchored head."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)

    def __repr__(self) -> str:
        return f"GitAnchorRepo({str(self._path)!r})"

    def _run(self, *args: str) -> str:
        """Run git, raising ``AnchorError`` that names only the subcommand and exit status."""
        try:
            done = subprocess.run(
                _argv(args),
                cwd=self._path,
                shell=False,
                check=True,
                capture_output=True,
                text=True,
                env=_pinned_env(),
            )
        except subprocess.CalledProcessError as exc:
            raise AnchorError(f"git {args[0]} failed with exit status {exc.returncode}") from None
        except OSError:
            raise AnchorError(f"git {args[0]} could not be run") from None
        return done.stdout

    def _succeeds(self, *args: str) -> bool:
        """Whether a git query exits 0; used for yes/no questions, never to change anything."""
        try:
            done = subprocess.run(
                _argv(args),
                cwd=self._path,
                shell=False,
                check=False,
                capture_output=True,
                text=True,
                env=_pinned_env(),
            )
        except OSError:
            raise AnchorError(f"git {args[0]} could not be run") from None
        return done.returncode == 0

    def _has_repo(self) -> bool:
        return (self._path / ".git").is_dir()

    def init(self) -> None:
        """Create the repository when it is missing. Safe to call again."""
        if self._has_repo():
            return
        self._path.mkdir(parents=True, exist_ok=True)
        self._run("init", "-q", "-b", "main")

    def _committed_text(self) -> str:
        """The text of ``anchors.jsonl`` at ``HEAD``; empty when there is none."""
        if not self._succeeds("rev-parse", "--verify", "-q", f"HEAD:{ANCHORS_FILE}"):
            return ""
        return self._run("show", f"HEAD:{ANCHORS_FILE}")

    def records(self) -> tuple[AnchorRecord, ...]:
        """Every anchored head, read as committed at ``HEAD``; the working tree is not read."""
        if not self._has_repo():
            raise AnchorError(f"{self._path} is not an anchors repository")
        lines = [line for line in self._committed_text().splitlines() if line.strip()]
        return tuple(AnchorRecord.from_json_line(line) for line in lines)

    def last(self) -> AnchorRecord | None:
        found = self.records()
        return found[-1] if found else None

    def anchor(self, head: ChainHead) -> AnchorRecord | None:
        """Commit ``head`` as a new anchor; ``None`` when that head is already the last one.

        Raises ``AnchorError`` for a head that is not the ledger's, a head older than the
        last anchor, or the last anchored seq carrying a different hash (a rewritten ledger).
        """
        if head.chain_id != LEDGER_CHAIN_ID:
            raise AnchorError("only the ledger chain head is anchored")
        last = self.last()
        if last is not None:
            if head.seq < last.ledger_seq:
                raise AnchorError(
                    f"ledger head seq {head.seq} is older than the last anchored seq "
                    f"{last.ledger_seq}"
                )
            if head.seq == last.ledger_seq:
                if head.hash == last.ledger_hash:
                    return None
                raise AnchorError(
                    f"ledger seq {head.seq} has a different hash than the one anchored"
                )
        record = AnchorRecord(
            ledger_seq=head.seq,
            ledger_hash=head.hash,
            event_id=head.event_id,
            anchored_at=datetime.now(UTC).isoformat(timespec="seconds"),
        )
        # Start from the committed text so a working-tree edit is never committed.
        text = self._committed_text() + record.to_json_line() + "\n"
        (self._path / ANCHORS_FILE).write_text(text, encoding="utf-8")
        self._run("add", ANCHORS_FILE)
        self._run("commit", "-q", "-m", f"anchor: ledger seq {head.seq} {head.hash[:12]}")
        return record

    def push(self, remote: str = "origin") -> None:
        """Push ``HEAD`` to a named remote. Nothing in this phase calls it."""
        if _REMOTE_NAME.fullmatch(remote) is None:
            raise AnchorError("the remote name is not a plain name")
        self._run("push", remote, "HEAD")
