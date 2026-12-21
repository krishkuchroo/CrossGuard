"""The Dockerfile the launcher builds with, rendered from a fixed template.

The caller never supplies a Dockerfile, a base image or a build instruction. The only variable
parts are the base image (launcher configuration, validated here) and the dependency files
named in ``build.json`` (validated here), each reduced to a fixed character set before it is
placed in the text. No request byte can change the ``FROM`` line.

Stated residual: the dependency installs run during the build, with network access, as root in
the build container, and execute whatever the named requirements files select. The bearer
token and the validation in ``buildspec.py`` are the boundary; the build holds no secret and
runs only for pull requests the pipeline found eligible. Nothing here is described as secure.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict

BASE_IMAGE: Final = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,254}$")
DEPENDENCY_PATH: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*$")
DEPENDENCY_NAME: Final = re.compile(r"^requirements[A-Za-z0-9_.-]*\.txt$")
MAX_DEPENDENCY_FILES: Final = 10
DEFAULT_BASE_IMAGE: Final = "python:3.12-slim"

# Where each tree lands in the image (the build context's ``src/`` and ``default/``).
TREE_ROOTS: Final = {"default": "/default", "head": "/src"}


class DependencyFile(BaseModel):
    """One requirements file to install: which tree it comes from and its relative path."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tree: Literal["default", "head"]
    path: str


def check_dependency_path(path: str) -> None:
    """Raise ``ValueError`` unless ``path`` is a plain relative path to a requirements file."""
    if DEPENDENCY_PATH.fullmatch(path) is None or ".." in path.split("/"):
        raise ValueError("dependency path")
    if "" in path.split("/"):
        raise ValueError("dependency path")
    if DEPENDENCY_NAME.fullmatch(path.rsplit("/", 1)[-1]) is None:
        raise ValueError("dependency file name")


_TEMPLATE_HEAD: Final = """FROM {base_image}
RUN apt-get update \\
    && apt-get install -y --no-install-recommends git \\
    && rm -rf /var/lib/apt/lists/*
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
COPY src/ /src/
COPY default/ /default/
COPY runner.py /opt/crossguard/runner.py
"""

_TEMPLATE_TAIL: Final = "USER 65534:65534\n"


def render_dockerfile(base_image: str, dependency_files: Sequence[DependencyFile]) -> str:
    """The Dockerfile text for ``base_image`` and the dependency files, in the given order."""
    if BASE_IMAGE.fullmatch(base_image) is None:
        raise ValueError("base_image does not match the allowed pattern")
    if len(dependency_files) > MAX_DEPENDENCY_FILES:
        raise ValueError("too many dependency files")
    lines: list[str] = []
    for dependency in dependency_files:
        check_dependency_path(dependency.path)
        target = f"{TREE_ROOTS[dependency.tree]}/{dependency.path}"
        command = ["pip", "install", "--no-cache-dir", "-r", target]
        lines.append(f"RUN {json.dumps(command)}\n")
    return _TEMPLATE_HEAD.format(base_image=base_image) + "".join(lines) + _TEMPLATE_TAIL
