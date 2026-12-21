"""Test doubles for the launcher: a recording runtime and a build-context tar builder."""

from __future__ import annotations

import io
import json
import tarfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from .config import RunLimits
from .runtime import RunOutput, run_argv

FAKE_IMAGE_ID = "sha256:" + "ab" * 32
FAKE_NAME = "crossguard-run-" + "0" * 32


@dataclass(frozen=True)
class RunCall:
    image_id: str
    stdin: bytes
    network: str
    limits: RunLimits
    argv: list[str]


@dataclass
class RecordingRuntime:
    """A ``ContainerRuntime`` that records its calls and never touches Docker."""

    builds: list[tuple[bytes, str]] = field(default_factory=lambda: [])
    runs: list[RunCall] = field(default_factory=lambda: [])
    image_id: str = FAKE_IMAGE_ID
    fail_build: bool = False
    fail_run: bool = False

    def build(self, context_tar: bytes, *, tag: str) -> str:
        self.builds.append((context_tar, tag))
        if self.fail_build:
            raise RuntimeError("build failed")
        return self.image_id

    def run(self, image_id: str, *, stdin: bytes, network: str, limits: RunLimits) -> RunOutput:
        argv = run_argv(
            docker="docker", image_id=image_id, name=FAKE_NAME, network=network, limits=limits
        )
        self.runs.append(RunCall(image_id, stdin, network, limits, argv))
        if self.fail_run:
            raise RuntimeError("run failed")
        return RunOutput(0, b"CROSSGUARD_RESULT {}\n", False)

    @property
    def calls(self) -> int:
        return len(self.builds) + len(self.runs)


# A tar member: file bytes, ``None`` for a directory, or ``(kind, target)`` where kind is
# ``"symlink"``, ``"hardlink"`` or ``"fifo"`` (the target is ignored for a fifo).
Member = bytes | None | tuple[str, str]


def make_tar(members: Iterable[tuple[str, Member]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, member in members:
            info = tarfile.TarInfo(name)
            if member is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            elif isinstance(member, tuple):
                kind, target = member
                info.type = {
                    "symlink": tarfile.SYMTYPE,
                    "hardlink": tarfile.LNKTYPE,
                    "fifo": tarfile.FIFOTYPE,
                }[kind]
                info.linkname = target
                tar.addfile(info)
            else:
                info.size = len(member)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(member))
    return buffer.getvalue()


def valid_members(
    build_json: Mapping[str, object] | None = None,
) -> list[tuple[str, Member]]:
    """The smallest archive the launcher accepts, optionally with a ``build.json``."""
    members: list[tuple[str, Member]] = [
        ("src", None),
        ("src/app.py", b"print('head')\n"),
        ("src/requirements.txt", b"example==1.0\n"),
        ("default", None),
        ("default/app.py", b"print('default')\n"),
        ("default/requirements.txt", b"example==1.0\n"),
    ]
    if build_json is not None:
        members.append(("build.json", json.dumps(build_json).encode()))
    return members
