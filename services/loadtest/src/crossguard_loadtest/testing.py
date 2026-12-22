"""The fake GitHub and the real service in this process, both on 127.0.0.1, for the tests.

The App key and the webhook secret are made at each start. Reviews run in the service's
in-process driver; nothing here needs Temporal, Docker or a scanner.
"""

from __future__ import annotations

import secrets
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crossguard_api.config import load_config, load_secrets
from crossguard_api.service import build_service, create_service_app

from .fake_github import create_fake_app
from .loopback import loopback
from .synthetic import AUTHOR_ID, INSTALLATION_ID, World


@dataclass(frozen=True)
class Rig:
    fake_url: str
    api_url: str
    config_path: Path
    secret_path: Path

    def fake(self, path: str) -> Any:
        """The answer of a control endpoint of the fake."""
        with httpx.Client(trust_env=False) as http:
            return http.get(f"{self.fake_url}/_fake/{path}").raise_for_status().json()


def new_app_key() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def write_config(folder: Path, world: World, github_api_url: str) -> Path:
    """A service configuration for ``world`` and the two secret files it names."""
    (folder / "app.pem").write_bytes(new_app_key())
    (folder / "webhook-secret").write_text(secrets.token_hex(32), encoding="utf-8")
    lines = [
        f"app_id = {world.app_id}",
        f'private_key_file = "{folder / "app.pem"}"',
        f'webhook_secret_file = "{folder / "webhook-secret"}"',
        f'workdir = "{folder / "work"}"',
        f'github_api_url = "{github_api_url}"',
        'driver = "inprocess"',
        "reconcile_interval_seconds = 86400",
        "[allowlist]",
        f"installation_ids = [{INSTALLATION_ID}]",
        f"user_ids = [{AUTHOR_ID}]",
    ]
    for repository in world.by_name.values():
        lines += [
            "[[allowlist.repositories]]",
            f"id = {repository.id}",
            f'full_name = "{repository.full_name}"',
        ]
    path = folder / "service.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@contextmanager
def running(world: World, folder: Path) -> Generator[Rig]:
    with loopback(create_fake_app(world)) as fake_url:
        path = write_config(folder, world, fake_url)
        config = load_config(path)
        given = load_secrets(config)
        service = build_service(config, given)
        with loopback(create_service_app(service, given)) as api_url:
            yield Rig(fake_url, api_url, path, config.webhook_secret_file)
