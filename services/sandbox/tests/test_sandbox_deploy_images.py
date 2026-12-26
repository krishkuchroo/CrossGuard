"""The image files: pinned sources, no root user, nothing private in the build context.

This checks the text of the files. It builds no image.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

import pytest
import yaml

from crossguard_pipeline.scanning.model import TOOL_PINS

DEPLOY: Final = Path(__file__).resolve().parents[3] / "deploy"
IMAGES: Final = DEPLOY / "images"
DOCKERFILES: Final = ("images/Dockerfile", "smee/Dockerfile", "egress-proxy/Dockerfile")
CREDENTIAL_NAME: Final = re.compile(
    r"token|secret|password|passwd|credential|api_?key|private_?key|dsn", re.IGNORECASE
)
DIGEST: Final = re.compile(r".+@sha256:[0-9a-f]{64}")


def instructions(text: str) -> list[list[str]]:
    """The instructions as lists of words, comments dropped and continued lines joined."""
    kept = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    return [line.split() for line in kept.replace("\\\n", " ").splitlines() if line.strip()]


def stages(text: str) -> dict[str, tuple[str, str | None]]:
    """Stage name -> (what it starts from, its last ``USER``)."""
    found: dict[str, tuple[str, str | None]] = {}
    name = ""
    for words in instructions(text):
        if words[0] == "FROM":
            name = words[3] if len(words) > 3 else "final"
            found[name] = (words[1], None)
        elif words[0] == "USER":
            found[name] = (found[name][0], words[1])
    return found


def user_of(text: str, target: str) -> str | None:
    found = stages(text)
    while target in found:
        source, user = found[target]
        if user is not None:
            return user
        target = source
    return None


def unpinned(text: str) -> list[str]:
    """The outside images without a digest, in ``FROM`` and in ``COPY --from``."""
    own = set(stages(text))
    sources: list[str] = []
    for words in instructions(text):
        if words[0] == "FROM":
            sources.append(words[1])
        elif words[0] == "COPY":
            sources += [w.removeprefix("--from=") for w in words if w.startswith("--from=")]
    # a source with ${TARGETARCH} is one of this file's own stages, one per architecture
    return [
        source
        for source in sources
        if source not in own
        and source.replace("${TARGETARCH}", "arm64") not in own
        and DIGEST.fullmatch(source) is None
    ]


@pytest.fixture(scope="module")
def dockerfile() -> str:
    return (IMAGES / "Dockerfile").read_text()


@pytest.mark.parametrize("name", DOCKERFILES)
def test_every_outside_image_has_a_digest(name: str) -> None:
    text = (DEPLOY / name).read_text()
    assert unpinned(text) == []
    assert unpinned(re.sub(r"@sha256:[0-9a-f]{64}", "", text)) != []


def test_every_target_of_the_compose_file_exists_and_is_not_root(dockerfile: str) -> None:
    services = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())["services"]
    builds = [spec["build"] for spec in services.values() if "build" in spec]
    targets = {build["target"] for build in builds if "target" in build}
    assert targets == {"api", "worker-scan", "worker-llm", "worker-sandbox", "sandbox-launcher"}
    for target in targets:
        assert user_of(dockerfile, target) == "1000:1000", target


def test_the_smee_image_is_not_root() -> None:
    assert user_of((DEPLOY / "smee" / "Dockerfile").read_text(), "final") == "node"


def test_the_scanner_versions_are_the_pinned_ones(dockerfile: str) -> None:
    arguments = dict(re.findall(r"^ARG (\w+)=(\S+)$", dockerfile, re.MULTILINE))
    # A name can ask for an extra, such as "bandit[sarif]".
    wanted = dict(
        re.findall(
            r"^([\w-]+)(?:\[\w+\])?==(\S+)$", (IMAGES / "scanners.in").read_text(), re.MULTILINE
        )
    )
    locked = dict(
        re.findall(r"^(\S+)==(\S+) \\$", (IMAGES / "scanners.txt").read_text(), re.MULTILINE)
    )
    assert dict(TOOL_PINS) == {
        "gitleaks": arguments["GITLEAKS_VERSION"],
        "osv-scanner": arguments["OSV_SCANNER_VERSION"],
        **wanted,
    }
    assert {name: locked[name] for name in wanted} == wanted


def test_bandit_can_write_the_report_that_the_pipeline_reads() -> None:
    # Without these two it knows no format "sarif", ends with an error, and no review is complete.
    locked = re.findall(r"^(\S+)==\S+ \\$", (IMAGES / "scanners.txt").read_text(), re.MULTILINE)
    assert {"sarif-om", "jschema-to-python"} <= set(locked)


def test_every_download_has_a_checksum(dockerfile: str) -> None:
    lines = instructions(dockerfile)
    for index, words in enumerate(lines):
        if words[0] == "ADD":
            checked = words[1].startswith("--checksum=sha256:")
            assert checked or "sha512sum" in lines[index + 1], " ".join(words)
    assert sum(words[0] == "ADD" for words in lines) == 6


@pytest.mark.parametrize("name", DOCKERFILES)
def test_no_build_argument_or_variable_is_named_like_a_credential(name: str) -> None:
    for words in instructions((DEPLOY / name).read_text()):
        if words[0] in ("ARG", "ENV"):
            assert not any(CREDENTIAL_NAME.search(w.partition("=")[0]) for w in words[1:])


def test_the_build_context_lets_in_named_paths_only() -> None:
    lines = [
        line
        for line in (IMAGES / "Dockerfile.dockerignore").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert lines[0] == "*"
    assert {line[1:] for line in lines if line.startswith("!")} == {
        "pyproject.toml",
        "uv.lock",
        "packages",
        "services",
        "cli",
        "harness",
        "action",
        "eval",
        "deploy/images/scanners.txt",
    }
    assert lines[-4:] == ["**/.venv", "**/__pycache__", "**/.env*", "eval/.cache"]
