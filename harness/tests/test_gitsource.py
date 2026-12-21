"""Manifest source failure modes and git directory resolution, on throwaway repositories."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.gitsource import (
    DEFAULT_MANIFEST_REF,
    check_manifest_ref,
    load_manifest,
    resolve_git_dirs,
)
from crossguard_testkit.fixtures import EXAMPLE_MANIFEST

GitRunner = Callable[..., str]
EXPECTED_BYTES = EXAMPLE_MANIFEST.read_bytes()


def _refusal(workspace: str, environ: Mapping[str, str], ref: str | None = None) -> HarnessError:
    with pytest.raises(HarnessError) as caught:
        load_manifest(workspace, ref=ref, environ=environ)
    return caught.value


def test_reads_the_committed_blob_not_the_working_tree(
    git_workspace: str, base_environ: dict[str, str]
) -> None:
    (Path(git_workspace) / "security-arch.yaml").write_text("tampered: true\n", encoding="utf-8")
    loaded = load_manifest(git_workspace, ref=None, environ=base_environ)
    assert loaded.source.data == EXPECTED_BYTES
    assert loaded.source.digest == hashlib.sha256(EXPECTED_BYTES).hexdigest()
    assert loaded.source.ref == DEFAULT_MANIFEST_REF


def test_unset_origin_head_names_both_remedies(
    git_workspace: str, git: GitRunner, base_environ: dict[str, str]
) -> None:
    git(git_workspace, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
    error = _refusal(git_workspace, base_environ)
    assert error.remedy is not None
    assert "git remote set-head origin --auto" in error.remedy
    assert "--manifest-ref" in error.remedy


def test_dangling_origin_head_names_the_ref(
    git_workspace: str, git: GitRunner, base_environ: dict[str, str]
) -> None:
    git(git_workspace, "update-ref", "-d", "refs/remotes/origin/main")
    error = _refusal(git_workspace, base_environ)
    assert DEFAULT_MANIFEST_REF in error.message
    assert error.remedy is not None


def test_manifest_ref_reads_a_branch_and_a_tag(
    git_workspace: str, git: GitRunner, base_environ: dict[str, str]
) -> None:
    git(git_workspace, "tag", "v1")
    git(git_workspace, "checkout", "-q", "-b", "other")
    (Path(git_workspace) / "security-arch.yaml").write_text("not: the manifest\n", encoding="utf-8")
    git(git_workspace, "commit", "-q", "-am", "diverge")
    by_tag = load_manifest(git_workspace, ref="v1", environ=base_environ)
    by_branch = load_manifest(git_workspace, ref="main", environ=base_environ)
    assert by_tag.source.data == EXPECTED_BYTES
    assert by_branch.source.commit == by_tag.source.commit
    assert by_tag.source.ref == "v1"


@pytest.mark.parametrize("ref", ["", "-x", "--upload-pack=x", "a b", "a\tb", "a\nb", "a\x01b"])
def test_option_like_or_unclean_refs_are_refused_before_git_runs(
    git_workspace: str, ref: str
) -> None:
    # PATH is empty: if git were looked up first the error would be about git, not the ref.
    error = _refusal(git_workspace, {"PATH": ""}, ref=ref)
    assert "manifest ref" in error.message
    with pytest.raises(HarnessError):
        check_manifest_ref(ref)


def test_a_ref_that_does_not_resolve_names_the_ref(
    git_workspace: str, base_environ: dict[str, str]
) -> None:
    error = _refusal(git_workspace, base_environ, ref="no-such-branch")
    assert "no-such-branch" in error.message
    assert error.remedy is not None and "fetch" in error.remedy


def test_a_commit_without_the_manifest_names_ref_commit_and_file(
    git_workspace: str, git: GitRunner, base_environ: dict[str, str]
) -> None:
    git(git_workspace, "rm", "-q", "security-arch.yaml")
    git(git_workspace, "commit", "-q", "-m", "drop")
    git(git_workspace, "tag", "bare")
    error = _refusal(git_workspace, base_environ, ref="bare")
    short = git(git_workspace, "rev-parse", "--short=12", "bare").strip()
    assert "bare" in error.message
    assert short in error.message
    assert "security-arch.yaml" in error.message
    assert error.remedy is not None and "default branch" in error.remedy


@pytest.mark.parametrize(
    "content", ["a: [unclosed\n", "just a string\n", "version: 1\nunknown_key: 3\n"]
)
def test_an_invalid_manifest_names_the_commit_and_one_error_line(
    git_workspace: str, git: GitRunner, base_environ: dict[str, str], content: str
) -> None:
    (Path(git_workspace) / "security-arch.yaml").write_text(content, encoding="utf-8")
    git(git_workspace, "commit", "-q", "-am", "bad")
    git(git_workspace, "tag", "bad")
    error = _refusal(git_workspace, base_environ, ref="bad")
    short = git(git_workspace, "rev-parse", "--short=12", "bad").strip()
    assert short in error.message
    assert "\n" not in error.message
    assert error.remedy is not None and "default branch" in error.remedy


def test_a_directory_that_is_not_a_work_tree_is_refused(
    real_tmp: Path, base_environ: dict[str, str]
) -> None:
    plain = real_tmp / "plain"
    plain.mkdir()
    error = _refusal(str(plain), base_environ)
    assert "work tree" in error.message
    assert error.remedy is not None and "--workspace" in error.remedy


def test_a_git_directory_itself_is_not_a_work_tree(
    git_workspace: str, base_environ: dict[str, str]
) -> None:
    error = _refusal(os.path.join(git_workspace, ".git"), base_environ)
    assert "work tree" in error.message


def test_there_is_no_fallback_to_the_working_tree(
    git_workspace: str, git: GitRunner, base_environ: dict[str, str]
) -> None:
    git(git_workspace, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
    assert (Path(git_workspace) / "security-arch.yaml").is_file()
    with pytest.raises(HarnessError):
        load_manifest(git_workspace, ref=None, environ=base_environ)


def test_git_dir_and_config_parameters_do_not_reach_git(
    git_workspace: str, real_tmp: Path, base_environ: dict[str, str]
) -> None:
    environ = {
        **base_environ,
        "GIT_DIR": str(real_tmp / "elsewhere"),
        "GIT_WORK_TREE": str(real_tmp / "elsewhere"),
        "GIT_CONFIG_PARAMETERS": "'core.bare=true'",
    }
    loaded = load_manifest(git_workspace, ref=None, environ=environ)
    assert loaded.source.data == EXPECTED_BYTES
    dirs = resolve_git_dirs(git_workspace, environ=environ)
    assert dirs.git_dir == os.path.join(git_workspace, ".git")


def test_no_git_on_a_trusted_path_entry_is_refused(
    git_workspace: str, base_environ: dict[str, str]
) -> None:
    for path in ("", ".", "relative/bin", os.path.join(git_workspace, "bin")):
        error = _refusal(git_workspace, {**base_environ, "PATH": path})
        assert "git" in error.message
        assert error.remedy is not None


def test_a_git_inside_the_workspace_is_never_run(
    git_workspace: str, base_environ: dict[str, str]
) -> None:
    bin_dir = Path(git_workspace) / "bin"
    bin_dir.mkdir()
    marker = Path(git_workspace) / "ran"
    fake = bin_dir / "git"
    fake.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n", encoding="utf-8")
    fake.chmod(0o755)
    path = f"{bin_dir}{os.pathsep}{base_environ['PATH']}"
    loaded = load_manifest(git_workspace, ref=None, environ={**base_environ, "PATH": path})
    assert loaded.source.data == EXPECTED_BYTES
    assert not marker.exists()


def test_plain_clone_git_dirs_are_the_dot_git_directory(
    git_workspace: str, base_environ: dict[str, str]
) -> None:
    dirs = resolve_git_dirs(git_workspace, environ=base_environ)
    assert dirs.git_dir == os.path.join(git_workspace, ".git")
    assert dirs.common_dir == dirs.git_dir


def test_linked_worktree_git_dirs_point_into_the_main_git_directory(
    git_workspace: str, git: GitRunner, real_tmp: Path, base_environ: dict[str, str]
) -> None:
    linked = real_tmp / "linked-wt"
    git(git_workspace, "worktree", "add", "-q", str(linked), "-b", "wt")
    dirs = resolve_git_dirs(str(linked), environ=base_environ)
    main_git = os.path.realpath(os.path.join(git_workspace, ".git"))
    assert dirs.git_dir == os.path.join(main_git, "worktrees", "linked-wt")
    assert dirs.common_dir == main_git
    loaded = load_manifest(str(linked), ref=None, environ=base_environ)
    assert loaded.source.data == EXPECTED_BYTES
