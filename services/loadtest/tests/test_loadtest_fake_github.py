"""The fake GitHub, asked by the service's real client over loopback HTTP."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import httpx
import pytest

from crossguard_api.github_auth import AppAuth
from crossguard_api.github_client import GitHubAppClient, build_http_client
from crossguard_api.signature import sign
from crossguard_contracts import Manifest
from crossguard_loadtest.fake_github import create_fake_app
from crossguard_loadtest.gitobjects import EXECUTABLE, SYMLINK, GitFile, blob_id, tree_of
from crossguard_loadtest.loopback import loopback
from crossguard_loadtest.synthetic import World
from crossguard_loadtest.testing import new_app_key, running
from crossguard_ops.names import GITHUB_ENDPOINTS


def test_the_ids_are_the_ones_git_computes() -> None:
    assert blob_id(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"
    assert tree_of({})[0] == "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_a_nested_tree_has_the_id_of_git_write_tree(tmp_path: Path) -> None:
    files = {
        "a.txt": GitFile(b"a\n"),
        # git sorts the folder `lib` as `lib/`, so between the two files
        "lib-x.py": GitFile(b"x = 1\n"),
        "lib/deep/er/run.sh": GitFile(b"#!/bin/sh\n", EXECUTABLE),
        "lib/__init__.py": GitFile(b""),
        "lib0": GitFile(b"0\n"),
        "link": GitFile(b"lib/__init__.py", SYMLINK),
    }
    for path, file in files.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if file.mode == SYMLINK:
            target.symlink_to(file.data.decode())
        else:
            target.write_bytes(file.data)
            target.chmod(0o755 if file.mode == EXECUTABLE else 0o644)
    own = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env = {**own, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*words: str) -> str:
        done = subprocess.run(
            ["git", "-C", str(tmp_path), *words], capture_output=True, text=True, env=env
        )
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    git("init", "-q")
    git("add", "-A")
    assert git("write-tree") == tree_of(files)[0]


def test_the_synthetic_manifest_is_valid_and_a_new_seed_gives_new_heads() -> None:
    one = World(repositories=1, pulls=2).by_name["crossguard-loadtest/repo-1"]
    other = World(repositories=1, pulls=2, seed=2).by_name["crossguard-loadtest/repo-1"]
    Manifest.from_yaml(one.commits[one.default_sha].files["security-arch.yaml"].data.decode())
    assert len({*one.commits, *other.commits}) == 6


def test_one_signed_webhook_ends_in_a_completed_check_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = tmp_path / "no-programs"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))  # a developer's own scanners must not run
    with running(World(repositories=1, pulls=1, hidden_files=1), tmp_path) as rig:
        (entry,) = rig.fake("pulls")
        pull = entry["pull_request"]
        with httpx.Client(trust_env=False) as http:
            opened = {"repo": entry["repository"]["full_name"], "number": pull["number"]}
            http.post(f"{rig.fake_url}/_fake/open", json=opened).raise_for_status()
            payload = {
                "action": "opened",
                "number": pull["number"],
                "pull_request": pull,
                "repository": entry["repository"],
                "installation": entry["installation"],
            }
            body = json.dumps(payload).encode()
            headers = {
                "X-Hub-Signature-256": sign(rig.secret_path.read_bytes(), body),
                "X-GitHub-Delivery": str(uuid.uuid4()),
                "X-GitHub-Event": "pull_request",
            }
            answer = http.post(f"{rig.api_url}/webhooks/github", content=body, headers=headers)
        assert answer.status_code == 202, answer.text
        deadline = time.monotonic() + 15
        runs = rig.fake("check-runs")
        while time.monotonic() < deadline and not (runs and runs[0]["status"] == "completed"):
            time.sleep(0.05)
            runs = rig.fake("check-runs")
        (run,) = runs
        assert run["status"] == "completed"
        assert run["external_id"] == answer.json()["run_id"]
        assert run["head_sha"] == pull["head"]["sha"]
        # the service gave a result of its own; which one is not this test's business
        assert not run["summary"].startswith("CrossGuard "), run["summary"]
        seen = rig.fake("identity")
    assert seen["unknown"] == 0
    assert seen["tokens_on_archives"] == 0
    assert seen["requests"]["tarball download"] >= 3
    assert seen["requests"]["/repos/{repo}/git/blobs/{sha}"] >= 1  # the hidden file
    assert set(seen["requests"]) <= set(GITHUB_ENDPOINTS)


def test_the_real_client_reads_two_pages_and_the_archive_refuses_a_token(tmp_path: Path) -> None:
    world = World(repositories=1, pulls=101)
    ((name, repository),) = world.by_name.items()
    with loopback(create_fake_app(world)) as address, build_http_client(address) as http:
        client = GitHubAppClient(AppAuth(world.app_id, new_app_key(), http), http, app_id=1)
        assert client.open_pull_requests(name) == ()
        for number in repository.pulls:
            http.post("/_fake/open", json={"repo": name, "number": number}).raise_for_status()
        found = client.open_pull_requests(name)
        assert [(p.number, p.head_sha) for p in found] == [
            (n, repository.pulls[n].head_sha) for n in range(1, 102)
        ]
        tree = client.download_tree(name, "main", tmp_path / "default")
        assert (tree / "latest.py").is_symlink()

        archive = f"/_archive/{name}/{repository.default_sha}.tar.gz"
        assert http.get(archive).status_code == 200
        assert http.get(archive, headers={"Authorization": "Bearer x"}).status_code == 400
        assert http.get(f"/repos/{name}").status_code == 401
        assert http.get("/no/such/path").status_code == 404
        seen = http.get("/_fake/identity").json()
    assert (seen["unknown"], seen["tokens_on_archives"]) == (1, 1)


def test_the_fake_serves_every_endpoint_of_the_client() -> None:
    """The list is the client's own; a test of the API compares it with the client's source."""
    assert create_fake_app(World(1, 1)).state.templates == set(GITHUB_ENDPOINTS)
