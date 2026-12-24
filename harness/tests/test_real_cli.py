"""``init`` with the real ``claude`` executable and the real sandbox, without a login."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from crossguard_harness.cli import EXIT_OK

if TYPE_CHECKING:
    from conftest import RealCli


@pytest.mark.integration
def test_init_passes_with_the_real_executable_and_sandbox(real_cli: RealCli) -> None:
    """Every probe is observed, also those that name a path under a ``Read`` deny rule."""
    status = real_cli.harness("init", "--profile", "default", "--workspace", real_cli.workspace)
    assert status == EXIT_OK, real_cli.err.getvalue()
    report = real_cli.out.getvalue()
    for probe in ("credential-stores", "secret-paths", "harness-home", "home"):
        assert f"probe read-deny.{probe}: observed blocked" in report
    assert "probe control.env-names: observed blocked" in report
    assert "install record: " in report
