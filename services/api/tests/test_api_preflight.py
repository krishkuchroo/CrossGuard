"""The checks of ``crossguard serve``, and that it checks itself before it builds anything."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from crossguard_api import preflight
from crossguard_api.config import ServiceConfig, ServiceSecrets
from crossguard_cli.main import main
from crossguard_pipeline.scanning.model import TOOL_PINS
from crossguard_preflight.core import Check, Finding, as_json, fail, ok, render, run_checks
from crossguard_preflight.machine import GB
from crossguard_preflight.probes import CommandResult
from crossguard_preflight.testing import fake_probes


def pem(key: rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@pytest.fixture(scope="module")
def app_key() -> bytes:
    return pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))


def service_config(tmp_path: Path, **changes: object) -> ServiceConfig:
    values: dict[str, object] = {
        "app_id": 1,
        "private_key_file": tmp_path / "key.pem",
        "webhook_secret_file": tmp_path / "webhook",
        "workdir": tmp_path / "work",
        "state_db": tmp_path / "state.db",
        "audit_db": tmp_path / "audit.db",
    }
    return ServiceConfig.model_validate(values | changes)


def findings(checks: tuple[Check, ...]) -> dict[str, Finding]:
    return {result.name: result.finding for result in run_checks(checks)}


def test_a_complete_service_has_no_problem_and_makes_nothing(
    tmp_path: Path, app_key: bytes
) -> None:
    given = ServiceSecrets(secrets.token_bytes(32), app_key)
    probes = fake_probes(versions=TOOL_PINS)
    found = findings(preflight.api_checks(service_config(tmp_path), given, probes=probes))
    assert {finding.status for finding in found.values()} == {"ok"}
    assert set(TOOL_PINS) <= set(found)
    assert list(tmp_path.iterdir()) == []


def test_bad_secrets_and_an_unreachable_store_are_failures_that_show_no_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = secrets.token_hex(8)
    dsn_file = tmp_path / "dsn"
    dsn_file.write_text(f"postgresql://u:{marker}@db.example/x", encoding="utf-8")

    def refuse(dsn: str) -> None:
        assert marker in dsn
        raise ConnectionError(dsn)

    monkeypatch.setattr(preflight, "_ask_postgres", refuse)
    config = service_config(tmp_path, state_db=None, state_dsn_file=dsn_file)
    given = ServiceSecrets(marker.encode(), f"no key {marker}".encode())
    results = run_checks(
        preflight.api_checks(config, given, probes=fake_probes(versions=TOOL_PINS))
    )
    found = {result.name: result.finding for result in results}
    for name in ("GitHub App key", "webhook secret", "state store"):
        assert found[name].status == "fail", name
    shown = render(results) + as_json(results)
    assert marker not in shown
    for path in (dsn_file, config.private_key_file, config.webhook_secret_file):
        assert str(path) in shown


def test_a_key_of_another_kind_is_refused(tmp_path: Path) -> None:
    given = ServiceSecrets(secrets.token_bytes(32), pem(ed25519.Ed25519PrivateKey.generate()))
    found = findings(preflight.api_checks(service_config(tmp_path), given, probes=fake_probes()))
    assert "not an RSA key" in found["GitHub App key"].what


def test_only_the_temporal_driver_asks_temporal(tmp_path: Path, app_key: bytes) -> None:
    asked: list[tuple[str, int]] = []

    def connect(host: str, port: int, seconds: float) -> bool:
        asked.append((host, port))
        return False

    given = ServiceSecrets(secrets.token_bytes(32), app_key)
    probes = fake_probes(connect=connect)
    findings(preflight.api_checks(service_config(tmp_path), given, probes=probes))
    assert asked == []
    config = service_config(tmp_path, driver="temporal", temporal_address="temporal:7233")
    found = findings(preflight.api_checks(config, given, probes=probes))
    assert asked == [("temporal", 7233)]
    assert found["temporal"].status == "fail"
    assert not set(TOOL_PINS) & set(found)


def test_scanners_are_a_warning_and_memory_stores_too(tmp_path: Path, app_key: bytes) -> None:
    given = ServiceSecrets(secrets.token_bytes(32), app_key)
    config = service_config(tmp_path, state_db=None, audit_db=None)
    missing = fake_probes(run=lambda argv, seconds: CommandResult(None, "", missing=True))
    found = findings(preflight.api_checks(config, given, probes=missing))
    for name in (*TOOL_PINS, "state store", "audit store"):
        assert found[name].status == "warn", name
    assert "lost on restart" in found["state store"].what


def test_a_sqlite_store_needs_a_directory_that_can_be_written(tmp_path: Path) -> None:
    missing = tmp_path / "gone" / "state.db"
    assert preflight.store_check("s", missing, None).run().status == "fail"
    assert preflight.store_check("s", missing, None, may_create=True).run().status == "ok"
    closed = tmp_path / "closed"
    closed.mkdir(mode=0o500)
    found = preflight.store_check("s", closed / "state.db", None).run()
    assert found.status == "fail"


def test_a_checkouts_directory_is_tried_and_left_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "work"
    assert preflight.checkouts_check(folder, writable=True).run().status == "fail"
    folder.mkdir()
    assert preflight.checkouts_check(folder, writable=True).run().status == "ok"
    assert list(folder.iterdir()) == []

    with monkeypatch.context() as patch:
        # the file then stays as it was made: without the executable bit
        patch.setattr("os.fchmod", lambda handle, mode: None)  # pyright: ignore[reportUnknownArgumentType,reportUnknownLambdaType]
        found = preflight.checkouts_check(folder, writable=True).run()
    assert "executable bit" in found.what
    assert list(folder.iterdir()) == []
    folder.chmod(0o500)
    assert preflight.checkouts_check(folder, writable=True).run().status == "fail"
    assert preflight.checkouts_check(folder, writable=False).run().status == "ok"


def test_a_checkouts_disk_that_is_nearly_full_is_a_failure(tmp_path: Path) -> None:
    probes = fake_probes(disk_free=lambda path: 1 * GB)
    assert preflight.checkouts_disk(tmp_path, probes).run().status == "fail"


# ---------------------------------------------------------------- at start


def write_config(tmp_path: Path, key: bytes) -> Path:
    (tmp_path / "key.pem").write_bytes(key)
    (tmp_path / "webhook").write_text(secrets.token_hex(32), encoding="utf-8")
    path = tmp_path / "service.toml"
    path.write_text(
        f'app_id = 1\nprivate_key_file = "{tmp_path / "key.pem"}"\n'
        f'webhook_secret_file = "{tmp_path / "webhook"}"\nworkdir = "{tmp_path / "work"}"\n',
        encoding="utf-8",
    )
    return path


def test_serve_checks_itself_before_it_builds_or_listens(
    tmp_path: Path,
    app_key: bytes,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = write_config(tmp_path, app_key)
    done: list[str] = []
    finding = fail("something is gone", "put it back")

    def checks(config: ServiceConfig, given: ServiceSecrets) -> tuple[Check, ...]:
        done.append("checked")
        return (Check("part", lambda: finding),)

    def build(*args: object) -> None:
        done.append("built")

    def serve(*args: object, **kwargs: object) -> None:
        done.append("listening")

    monkeypatch.setattr(preflight, "api_checks", checks)
    monkeypatch.setattr("crossguard_api.service.build_service", build)
    monkeypatch.setattr("crossguard_api.service.create_service_app", build)
    monkeypatch.setattr("uvicorn.run", serve)
    assert main(["serve", "--config", str(path)]) == 1
    assert done == ["checked"]
    err = capsys.readouterr().err
    assert "[FAIL] part: something is gone" in err
    assert "fix: put it back" in err
    finding = ok("there")
    assert main(["serve", "--config", str(path)]) == 0
    assert done == ["checked", "checked", "built", "built", "listening"]
    done.clear()
    assert main(["serve", "--config", str(path), "--check-config"]) == 0
    assert done == []
