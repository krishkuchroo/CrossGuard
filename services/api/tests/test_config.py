"""Configuration loading and secret files."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_api.config import (
    CONFIG_ENV,
    ConfigError,
    ServiceConfig,
    ServiceSecrets,
    load_config,
    load_secrets,
)

EXAMPLE = Path(__file__).parent.parent / "service.example.toml"


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "service.toml"
    path.write_text(text, encoding="utf-8")
    return path


MINIMAL = """
app_id = 1
private_key_file = "key.pem"
webhook_secret_file = "secret.txt"
workdir = "work"
"""


def test_minimal_file_loads_with_defaults(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, MINIMAL), {})
    assert config.max_payload_bytes == 2_097_152
    assert config.reconcile_interval_seconds == 300
    assert config.run_timeout_seconds == 960
    assert config.max_concurrent_runs == 1
    assert config.listen_host == "127.0.0.1"
    assert config.listen_port == 8080
    assert config.github_api_url == "https://api.github.com"
    assert config.state_db is None
    assert config.to_service_allowlist().installation_ids == frozenset()


def test_example_file_loads_and_builds_the_allowlist() -> None:
    config = load_config(EXAMPLE, {})
    allowlist = config.to_service_allowlist()
    assert allowlist.installation_ids == frozenset({9001})
    assert allowlist.repository_ids == frozenset({5001})
    assert allowlist.user_ids == frozenset({1001})


def test_path_comes_from_the_environment_variable(tmp_path: Path) -> None:
    path = _write(tmp_path, MINIMAL)
    assert load_config(None, {CONFIG_ENV: str(path)}).app_id == 1


def test_unknown_key_names_the_field_and_not_the_value(tmp_path: Path) -> None:
    marker = "marker-value-0042"
    path = _write(tmp_path, MINIMAL + f'surprise = "{marker}"\n')
    with pytest.raises(ConfigError) as caught:
        load_config(path, {})
    assert "surprise" in str(caught.value)
    assert marker not in str(caught.value)


def test_wrong_type_names_the_field_and_not_the_value(tmp_path: Path) -> None:
    marker = "marker-value-0043"
    path = _write(tmp_path, MINIMAL.replace("app_id = 1", f'app_id = "{marker}"'))
    with pytest.raises(ConfigError) as caught:
        load_config(path, {})
    assert "app_id" in str(caught.value)
    assert marker not in str(caught.value)


def test_unreadable_and_invalid_files_are_config_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "absent.toml", {})
    with pytest.raises(ConfigError, match="not valid TOML"):
        load_config(_write(tmp_path, "app_id = = 1"), {})


def test_both_database_and_dsn_file_are_refused(tmp_path: Path) -> None:
    both = MINIMAL + 'state_db = "a.db"\nstate_dsn_file = "dsn"\n'
    with pytest.raises(ConfigError, match="state_db and state_dsn_file"):
        load_config(_write(tmp_path, both), {})
    both = MINIMAL + 'state_db = "a.db"\naudit_db = "b.db"\naudit_dsn_file = "dsn"\n'
    with pytest.raises(ConfigError, match="audit_db and audit_dsn_file"):
        load_config(_write(tmp_path, both), {})


def test_durable_audit_needs_a_durable_state_store(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="durable state store"):
        load_config(_write(tmp_path, MINIMAL + 'audit_db = "b.db"\n'), {})
    assert load_config(_write(tmp_path, MINIMAL + 'state_db = "a.db"\naudit_db = "b.db"\n'), {})


def _config(tmp_path: Path) -> ServiceConfig:
    text = MINIMAL.replace('"key.pem"', f'"{tmp_path / "key.pem"}"').replace(
        '"secret.txt"', f'"{tmp_path / "secret.txt"}"'
    )
    return load_config(_write(tmp_path, text), {})


def test_secrets_are_read_stripped_and_hidden_from_repr(tmp_path: Path) -> None:
    secret_text = "s-" + "x" * 12
    key_text = "k-" + "y" * 12
    (tmp_path / "secret.txt").write_text(f"  {secret_text}\n", encoding="utf-8")
    (tmp_path / "key.pem").write_text(key_text, encoding="utf-8")
    secrets_loaded = load_secrets(_config(tmp_path))
    assert isinstance(secrets_loaded, ServiceSecrets)
    assert secrets_loaded.webhook_secret == secret_text.encode()
    assert secrets_loaded.private_key_pem == key_text.encode()
    shown = repr(secrets_loaded)
    assert secret_text not in shown
    assert key_text not in shown


@pytest.mark.parametrize("content", ["", "  \n\t"])
def test_empty_webhook_secret_is_refused(tmp_path: Path, content: str) -> None:
    (tmp_path / "secret.txt").write_text(content, encoding="utf-8")
    (tmp_path / "key.pem").write_text("k", encoding="utf-8")
    with pytest.raises(ConfigError, match="webhook_secret_file"):
        load_secrets(_config(tmp_path))


def test_missing_key_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "secret.txt").write_text("s", encoding="utf-8")
    with pytest.raises(ConfigError, match="private_key_file"):
        load_secrets(_config(tmp_path))


@pytest.mark.parametrize(
    "address", ["ftp://collector-9f", "http://user-9f@host:4318", "http://host-9f?a=1", "http://"]
)
def test_an_unfit_otlp_endpoint_is_refused_without_quoting_it(tmp_path: Path, address: str) -> None:
    with pytest.raises(ConfigError, match="otlp_endpoint must be") as caught:
        load_config(_write(tmp_path, MINIMAL + f'otlp_endpoint = "{address}"\n'), {})
    assert "9f" not in str(caught.value)
    good = 'otlp_endpoint = "http://otel-collector:4318"\n'
    config = load_config(_write(tmp_path, MINIMAL + good), {})
    assert config.otlp_endpoint == "http://otel-collector:4318"
