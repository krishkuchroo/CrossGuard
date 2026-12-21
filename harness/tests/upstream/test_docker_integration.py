"""Starts a real image through docker. Needs a running daemon, so it is an integration test."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from crossguard_contracts import McpServer
from crossguard_harness.upstream_client import UpstreamClient
from crossguard_harness.upstream_launcher import DockerLauncher

IMAGE_VARIABLE = "CROSSGUARD_TEST_MCP_IMAGE"


def _daemon_is_reachable(docker: str) -> bool:
    try:
        done = subprocess.run([docker, "info"], capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


@pytest.mark.integration
def test_docker_launcher_starts_an_image_that_answers_initialize() -> None:
    reference = os.environ.get(IMAGE_VARIABLE, "")
    image, _, digest = reference.partition("@")
    if not image or not digest.startswith("sha256:"):
        pytest.skip(f"{IMAGE_VARIABLE} is not set to image@sha256:<digest>")
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("the docker binary was not found")
    if not _daemon_is_reachable(docker):
        pytest.skip("no docker daemon is reachable")
    server = McpServer(name="image", image=image, image_digest=digest, tools={})
    launcher = DockerLauncher(docker, forbidden_roots=(), environ=os.environ)
    client = UpstreamClient(launcher.start(server))
    try:
        client.initialize(timeout=60)
    finally:
        client.close()
