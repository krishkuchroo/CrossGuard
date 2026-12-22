"""The directory each try of ``prepare`` downloads into.

Every try gets a directory of its own, ``<16 hex of the run id's hash>.<12 random hex>`` under
``checkouts_root``. Its name goes into the stored descriptor, and later stages read that directory
and no other. Nothing is ever moved into it or out of it, so a try that runs on past its time
limit cannot touch what the next one downloaded.

Who removes it:

* the try itself, when it fails, is refused, is late or finds its attempt ended;
* ``finish``, for every try of its attempt, after the attempt was ended. ``finish`` starts only
  when ``prepare`` is over for Temporal, so each try has then answered or is past its time limit;
* ``remove_abandoned``, for what a killed worker left, once it is older than ``KEPT_SECONDS``.

A removal that fails is logged by type and changes no result.
"""

from __future__ import annotations

import logging
import re
import shutil
import time
from pathlib import Path
from typing import Final
from uuid import uuid4

from crossguard_api.context import attempt_dir

NAME_RE: Final = re.compile(r"[0-9a-f]{16}\.[0-9a-f]{12}")

KEPT_SECONDS: Final = 3600.0
"""Longer than a workflow and its last activity can run (a test compares it with their limits),
so nothing that is older belongs to an attempt that still runs."""

_LOG = logging.getLogger(__name__)


def new_checkout(checkouts_root: Path, run_id: str) -> Path:
    """The path of a directory for one try; it is not created here."""
    return checkouts_root / f"{attempt_dir(checkouts_root, run_id).name}.{uuid4().hex[:12]}"


def checkout_path(checkouts_root: Path, run_id: str, name: str) -> Path | None:
    """The directory ``name`` of ``run_id``, or ``None`` when it is not a name of that run."""
    own = attempt_dir(checkouts_root, run_id).name
    if NAME_RE.fullmatch(name) is None or name.partition(".")[0] != own:
        return None
    return checkouts_root / name


def remove_checkout(path: Path) -> None:
    """Remove as much of ``path`` as can be removed. Never raises an ``Exception``."""
    failed: list[str] = []

    def note(_function: object, _path: str, exc: BaseException) -> None:
        if not isinstance(exc, FileNotFoundError):
            failed.append(type(exc).__name__)

    try:
        shutil.rmtree(path, onexc=note)
    except Exception as exc:
        failed.append(type(exc).__name__)
    if failed:
        _LOG.error("checkout not removed error=%s", failed[0])


def remove_checkouts(checkouts_root: Path, run_id: str) -> None:
    """Remove every try's directory of ``run_id``. Only for an attempt that has ended."""
    own = attempt_dir(checkouts_root, run_id).name
    for path in _checkouts(checkouts_root):
        if path.name.partition(".")[0] == own:
            remove_checkout(path)


def remove_abandoned(checkouts_root: Path) -> None:
    """Remove the directories in which nothing was created for ``KEPT_SECONDS``."""
    oldest = time.time() - KEPT_SECONDS
    for path in _checkouts(checkouts_root):
        try:
            abandoned = path.lstat().st_mtime < oldest
        except OSError:
            continue  # another worker removed it
        if abandoned:
            remove_checkout(path)


def _checkouts(checkouts_root: Path) -> list[Path]:
    try:
        return [path for path in checkouts_root.iterdir() if NAME_RE.fullmatch(path.name)]
    except FileNotFoundError:
        return []
    except OSError as exc:
        _LOG.error("checkouts not listed error=%s", type(exc).__name__)
        return []
