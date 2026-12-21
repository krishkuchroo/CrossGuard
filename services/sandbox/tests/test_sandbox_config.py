"""``LauncherConfig``, the token file and ``crossguard sandbox-launcher --check-config``."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest

from crossguard_cli.main import main
from crossguard_sandbox.config import (
    CONFIG_ENV,
    ConfigError,
    LauncherConfig,
    RunLimits,
    config_path,
    load_config,
    load_token,
)

EXAMPLE = Path(__file__).resolve().parents[1] / "sandbox.example.toml"


def write_config(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "sandbox.toml"
    path.write_text(body)
    return path


def token_file(tmp_path: Path, token: bytes) -> Path:
    path = tmp_path / "token"
    path.write_bytes(token)
    return path


def test_the_example_loads_and_matches_the_defaults() -> None:
    config = load_config(EXAMPLE)
    defaults = LauncherConfig(token_file=config.token_file)
    assert config == defaults
    assert config.limits == RunLimits()
    assert config.internal_network is None


@pytest.mark.parametrize(
    ("body", "field"),
    [
        ('mystery = 1\ntoken_file = "t"\n', "mystery"),
        ('token_file = "t"\n[limits]\nmemory_mb = -1\n', "limits.memory_mb"),
        ('token_file = "t"\n[limits]\nbonus = 1\n', "limits.bonus"),
        ('token_file = "t"\ninternal_network = "host"\n', "internal_network"),
        ('token_file = "t"\ninternal_network = "none"\n', "internal_network"),
        ('token_file = "t"\ninternal_network = "a;b"\n', "internal_network"),
        ('token_file = "t"\nbase_image = "Evil\\nRUN x"\n', "base_image"),
        ('token_file = "t"\nmax_concurrent_runs = 0\n', "max_concurrent_runs"),
        ('token_file = "t"\nlisten_port = 70000\n', "listen_port"),
        ('token_file = "t"\n[limits]\ntimeout_seconds = 600\n', "limits"),
        ('token_file = "t"\n[limits]\nphase_timeout_seconds = 200\n', "limits"),
        ("listen_port = 8090\n", "token_file"),
    ],
)
def test_bad_configurations_name_the_field_and_not_the_value(
    tmp_path: Path, body: str, field: str
) -> None:
    path = write_config(tmp_path, body)
    with pytest.raises(ConfigError) as raised:
        load_config(path)
    # the message names the file, and pytest numbers its directories: "pytest-10" holds "-1"
    message = str(raised.value).replace(str(path), "")
    assert field in message
    for value in ("Evil", "a;b", "70000", "-1"):
        assert value not in message


def test_the_phase_budget_must_fit_in_the_run_budget() -> None:
    with pytest.raises(ValueError):
        RunLimits(timeout_seconds=600, phase_timeout_seconds=150)
    assert RunLimits(timeout_seconds=601, phase_timeout_seconds=150).timeout_seconds == 601


def test_a_valid_internal_network_is_accepted(tmp_path: Path) -> None:
    body = 'token_file = "t"\ninternal_network = "crossguard-internal"\n'
    assert load_config(write_config(tmp_path, body)).internal_network == "crossguard-internal"


def test_an_unreadable_or_invalid_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "absent.toml")
    with pytest.raises(ConfigError):
        load_config(write_config(tmp_path, "not = [valid"))


def test_config_path_order(tmp_path: Path) -> None:
    explicit = tmp_path / "a.toml"
    assert config_path(explicit, {CONFIG_ENV: "/elsewhere"}) == explicit
    assert config_path(None, {CONFIG_ENV: "/elsewhere/b.toml"}) == Path("/elsewhere/b.toml")
    assert config_path(None, {}) == Path("~/.config/crossguard/sandbox.toml").expanduser()


def test_load_token_returns_the_stripped_token(tmp_path: Path) -> None:
    token = secrets.token_hex(24).encode()
    config = LauncherConfig(token_file=token_file(tmp_path, token + b"\n"))
    assert load_token(config) == token


@pytest.mark.parametrize("token", [b"", b"  \n", secrets.token_hex(15).encode()[:31]])
def test_load_token_refuses_a_missing_empty_or_short_token(tmp_path: Path, token: bytes) -> None:
    config = LauncherConfig(token_file=token_file(tmp_path, token))
    with pytest.raises(ConfigError) as raised:
        load_token(config)
    message = str(raised.value)
    assert "token_file" in message
    assert str(config.token_file) in message
    if token.strip():
        assert token.decode() not in message
    missing = LauncherConfig(token_file=tmp_path / "absent")
    with pytest.raises(ConfigError) as raised_missing:
        load_token(missing)
    assert "token_file" in str(raised_missing.value)


def test_check_config_prints_a_summary_without_the_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = secrets.token_hex(24)
    body = f'token_file = "{token_file(tmp_path, token.encode())}"\n'
    path = write_config(tmp_path, body)
    assert main(["sandbox-launcher", "--config", str(path), "--check-config"]) == 0
    out = capsys.readouterr()
    assert token not in out.out
    assert token not in out.err
    assert "listen: 127.0.0.1:8090" in out.out
    assert "internal network: none" in out.out


def test_check_config_with_the_example_names_the_token_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["sandbox-launcher", "--config", str(EXAMPLE), "--check-config"]) == 2
    err = capsys.readouterr().err
    assert "token_file" in err
    assert err.startswith("crossguard sandbox-launcher:")


def test_check_config_with_a_short_token_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    short = secrets.token_hex(8)
    body = f'token_file = "{token_file(tmp_path, short.encode())}"\n'
    path = write_config(tmp_path, body)
    assert main(["sandbox-launcher", "--config", str(path), "--check-config"]) == 2
    captured = capsys.readouterr()
    assert short not in captured.err
    assert short not in captured.out
