"""Bundle version, policy directory checks and the private snapshot."""

from __future__ import annotations

import os
import re
import shutil
import stat
from pathlib import Path

import pytest

from crossguard_harness.base import HarnessError
from crossguard_harness.policy_bundle import (
    bundle_version,
    check_policy_dir,
    default_policy_dir,
    rego_files,
    snapshot_bundle,
)

VERSION_FORM = re.compile(r"^0\.1\.0\+sha256\.[0-9a-f]{12}$")


@pytest.fixture
def pack(tmp_path: Path, policy_dir: str) -> Path:
    copy = Path(os.path.realpath(tmp_path)) / "pack"
    shutil.copytree(policy_dir, copy)
    return copy


def test_the_default_policy_dir_is_the_repository_pack(policy_dir: str) -> None:
    assert default_policy_dir() == os.path.realpath(policy_dir)


def test_bundle_version_has_the_documented_form(policy_dir: str) -> None:
    assert VERSION_FORM.match(bundle_version(policy_dir))


def test_bundle_version_changes_when_one_rego_byte_changes(pack: Path) -> None:
    before = bundle_version(str(pack))
    target = pack / "crossguard" / "always.rego"
    target.write_bytes(target.read_bytes() + b"\n")
    assert bundle_version(str(pack)) != before


def test_bundle_version_changes_when_a_rego_file_is_added(pack: Path) -> None:
    before = bundle_version(str(pack))
    (pack / "crossguard" / "extra.rego").write_text("package crossguard\n", encoding="utf-8")
    assert bundle_version(str(pack)) != before


def test_the_readme_does_not_affect_the_version(pack: Path) -> None:
    before = bundle_version(str(pack))
    (pack / "README.md").write_text("changed\n", encoding="utf-8")
    assert bundle_version(str(pack)) == before


def test_a_symlinked_rego_file_is_refused(pack: Path) -> None:
    (pack / "crossguard" / "link.rego").symlink_to(pack / "crossguard" / "git.rego")
    with pytest.raises(HarnessError, match="symlink"):
        rego_files(str(pack))


def test_a_policy_dir_inside_the_workspace_is_refused(pack: Path) -> None:
    with pytest.raises(HarnessError, match=re.escape(str(pack))):
        check_policy_dir(str(pack), workspace_root=str(pack.parent))


def test_a_policy_dir_without_version_is_refused(pack: Path, tmp_path: Path) -> None:
    (pack / "VERSION").unlink()
    with pytest.raises(HarnessError, match=re.escape(str(pack))):
        check_policy_dir(str(pack), workspace_root=str(tmp_path / "elsewhere"))


def test_a_policy_dir_without_rego_files_is_refused(tmp_path: Path) -> None:
    empty = Path(os.path.realpath(tmp_path)) / "empty"
    empty.mkdir()
    (empty / "VERSION").write_text("0.1.0\n", encoding="utf-8")
    with pytest.raises(HarnessError, match=re.escape(str(empty))):
        check_policy_dir(str(empty), workspace_root="/nonexistent-workspace")


def test_a_policy_dir_outside_the_workspace_is_accepted(policy_dir: str, tmp_path: Path) -> None:
    assert check_policy_dir(policy_dir, workspace_root=str(tmp_path)) == os.path.realpath(
        policy_dir
    )


def test_the_snapshot_is_private_and_keeps_the_version(policy_dir: str, tmp_path: Path) -> None:
    dest = Path(os.path.realpath(tmp_path)) / "policy-bundle"
    version = snapshot_bundle(policy_dir, str(dest))
    assert version == bundle_version(policy_dir)
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert stat.S_IMODE((dest / "crossguard").stat().st_mode) == 0o700
    copied = sorted(p for p in dest.rglob("*") if p.is_file())
    assert copied
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in copied)
    assert (dest / "VERSION").is_file()
    assert rego_files(str(dest)) == rego_files(policy_dir)
