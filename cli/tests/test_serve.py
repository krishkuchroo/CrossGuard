"""``crossguard serve``: registered, validated with --check-config, never binding a port here."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crossguard_cli.main import main
from crossguard_cli.registry import SUBCOMMANDS, load

SECRET = "not-a-real-secret-0123456789abcdef"


def _write_config(tmp_path: Path, secret_text: str = SECRET) -> Path:
    secret_file = tmp_path / "webhook_secret"
    secret_file.write_text(secret_text, encoding="utf-8")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file = tmp_path / "app_key.pem"
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    config = tmp_path / "service.toml"
    config.write_text(
        "\n".join(
            [
                "app_id = 123456",
                f'private_key_file = "{key_file}"',
                f'webhook_secret_file = "{secret_file}"',
                f'workdir = "{tmp_path / "work"}"',
                "[allowlist]",
                "installation_ids = [9001]",
                "user_ids = [1001]",
                "[[allowlist.repositories]]",
                "id = 5001",
                'full_name = "example-org/acme-ledger"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    return config


def test_serve_is_registered_and_loads_as_a_real_module() -> None:
    serve = next(subcommand for subcommand in SUBCOMMANDS if subcommand.name == "serve")
    assert serve.module == "crossguard_api.cli"
    assert not isinstance(load(serve), str)


def test_check_config_prints_ids_and_paths_but_not_secret_contents(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _write_config(tmp_path)
    assert main(["serve", "--config", str(config), "--check-config"]) == 0
    out = capsys.readouterr().out
    assert "123456" in out
    assert str(tmp_path / "webhook_secret") in out
    assert "5001" in out
    assert "127.0.0.1:8080" in out
    assert SECRET not in out
    assert "PRIVATE KEY" not in out


def test_an_empty_secret_file_exits_2_naming_the_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _write_config(tmp_path, secret_text="\n")
    assert main(["serve", "--config", str(config), "--check-config"]) == 2
    captured = capsys.readouterr()
    assert "webhook_secret_file" in captured.err
    assert captured.out == ""


def test_a_missing_config_exits_2_naming_the_fix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["serve", "--config", str(tmp_path / "absent.toml"), "--check-config"]) == 2
    assert "service.example.toml" in capsys.readouterr().err


def test_serve_help_lists_its_options(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["serve", "--help"])
    assert raised.value.code == 0
    assert "--check-config" in capsys.readouterr().out
