"""The egress proxy files: the checker accepts the real ones and rejects loosened variants.

This checks the text of the files. It does not run tinyproxy.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path

import pytest
import yaml

PROXY_DIR = Path(__file__).resolve().parents[3] / "deploy" / "egress-proxy"
ALLOWED_HOST = r"^api\.anthropic\.com$"


def active_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def directives(conf: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for line in active_lines(conf):
        name, _, value = line.partition(" ")
        found.append((name.lower(), value.strip()))
    return found


def values(conf: str, name: str) -> list[str]:
    return [value for key, value in directives(conf) if key == name.lower()]


def copy_destination(dockerfile: str, filename: str) -> str | None:
    for line in active_lines(dockerfile):
        parts = line.split()
        if parts[0].upper() != "COPY" or len(parts) < 3:
            continue
        sources, destination = parts[1:-1], parts[-1]
        if filename in sources:
            return destination + filename if destination.endswith("/") else destination
    return None


def final_user(dockerfile: str) -> str | None:
    users = [
        line.split()[1] for line in active_lines(dockerfile) if line.upper().startswith("USER ")
    ]
    return users[-1] if users else None


def proxy_config_problems(conf: str, allowlist: str, dockerfile: str) -> list[str]:
    problems: list[str] = []
    if values(conf, "FilterDefaultDeny") != ["Yes"]:
        problems.append("FilterDefaultDeny must be Yes")
    if values(conf, "FilterExtended") != ["On"]:
        problems.append("FilterExtended must be On")
    if values(conf, "ConnectPort") != ["443"]:
        problems.append("ConnectPort must be exactly 443")
    if values(conf, "Allow") != ["172.30.0.0/24"]:
        problems.append("Allow must be exactly the subnet of the model network")
    if values(conf, "Upstream"):
        problems.append("no Upstream")
    if values(conf, "DisableViaHeader") != ["Yes"]:
        problems.append("DisableViaHeader must be Yes")
    filters = [value.strip('"') for value in values(conf, "Filter")]
    if len(filters) != 1 or filters[0] != copy_destination(dockerfile, "allowlist"):
        problems.append("Filter must point at the allowlist the Dockerfile copies")
    if final_user(dockerfile) in (None, "root", "0"):
        problems.append("the image must not run as root")
    patterns = active_lines(allowlist)
    if any(not (p.startswith("^") and p.endswith("$")) for p in patterns):
        problems.append("every allowlist pattern must be anchored")
    if patterns != [ALLOWED_HOST]:
        problems.append("the allowlist must be exactly the Anthropic API host")
    return problems


@pytest.fixture(scope="module")
def files() -> tuple[str, str, str]:
    return (
        (PROXY_DIR / "tinyproxy.conf").read_text(),
        (PROXY_DIR / "allowlist").read_text(),
        (PROXY_DIR / "Dockerfile").read_text(),
    )


def test_the_real_files_pass_the_checker(files: tuple[str, str, str]) -> None:
    assert proxy_config_problems(*files) == []


def test_the_addresses_are_those_of_the_compose_network(files: tuple[str, str, str]) -> None:
    doc = yaml.safe_load((PROXY_DIR.parent / "docker-compose.yml").read_text())
    address = doc["services"]["egress-proxy"]["networks"]["model"]["ipv4_address"]
    subnets = [entry["subnet"] for entry in doc["networks"]["model"]["ipam"]["config"]]
    assert values(files[0], "Listen") == [address]
    assert values(files[0], "Allow") == subnets


def test_the_real_pattern_matches_only_the_allowed_host(files: tuple[str, str, str]) -> None:
    patterns = active_lines(files[1])
    assert patterns
    for pattern in patterns:
        assert re.fullmatch(pattern, "api.anthropic.com")
        for other in ("api.anthropic.com.evil.example", "xapi.anthropic.com", "apixanthropic.com"):
            assert re.search(pattern, other) is None, other


def test_the_dockerfile_copies_the_allowlist_where_the_filter_points(
    files: tuple[str, str, str],
) -> None:
    assert posixpath.dirname(copy_destination(files[2], "tinyproxy.conf") or "") == "/etc/tinyproxy"
    assert copy_destination(files[2], "allowlist") == "/etc/tinyproxy/allowlist"


def test_the_ollama_line_is_commented_out(files: tuple[str, str, str]) -> None:
    assert r"host\.docker\.internal" in files[1]
    assert not any("docker" in line for line in active_lines(files[1]))


def hostile(name: str, files: tuple[str, str, str]) -> tuple[str, str, str]:
    conf, allowlist, dockerfile = files
    if name == "extra_connect_port":
        return conf + "\nConnectPort 22\n", allowlist, dockerfile
    if name == "wide_allow":
        return conf.replace("Allow 172.30.0.0/24", "Allow 0.0.0.0/0"), allowlist, dockerfile
    if name == "second_allow":
        return conf + "\nAllow 10.0.0.0/8\n", allowlist, dockerfile
    if name == "upstream":
        return conf + "\nUpstream http proxy.example:3128\n", allowlist, dockerfile
    if name == "default_allow":
        return conf.replace("FilterDefaultDeny Yes", "FilterDefaultDeny No"), allowlist, dockerfile
    if name == "no_default_deny":
        return conf.replace("FilterDefaultDeny Yes\n", ""), allowlist, dockerfile
    if name == "not_extended":
        return conf.replace("FilterExtended On", "FilterExtended Off"), allowlist, dockerfile
    if name == "via_header":
        return conf.replace("DisableViaHeader Yes", "DisableViaHeader No"), allowlist, dockerfile
    if name == "filter_elsewhere":
        return conf.replace("/etc/tinyproxy/allowlist", "/tmp/allowlist"), allowlist, dockerfile
    if name == "unanchored":
        return conf, ALLOWED_HOST.replace("^", "").replace("$", "") + "\n", dockerfile
    if name == "domain_wide":
        return conf, r"^.*\.anthropic\.com$" + "\n", dockerfile
    if name == "unescaped_dots":
        return conf, "^api.anthropic.com$\n", dockerfile
    if name == "second_host":
        return conf, allowlist + r"^example\.com$" + "\n", dockerfile
    if name == "empty_allowlist":
        return conf, "# nothing\n", dockerfile
    if name == "root_user":
        return conf, allowlist, dockerfile.replace("USER nobody", "USER root")
    if name == "no_user":
        return conf, allowlist, dockerfile.replace("USER nobody\n", "")
    raise AssertionError(name)


HOSTILE = [
    "extra_connect_port",
    "wide_allow",
    "second_allow",
    "upstream",
    "default_allow",
    "no_default_deny",
    "not_extended",
    "via_header",
    "filter_elsewhere",
    "unanchored",
    "domain_wide",
    "unescaped_dots",
    "second_host",
    "empty_allowlist",
    "root_user",
    "no_user",
]


@pytest.mark.parametrize("name", HOSTILE)
def test_the_checker_rejects_a_loosened_variant(name: str, files: tuple[str, str, str]) -> None:
    assert proxy_config_problems(*hostile(name, files)) != []


def test_the_unescaped_dot_pattern_would_have_matched_a_wrong_host() -> None:
    # Why the escaping rule exists: the unescaped pattern matches a host the escaped one refuses.
    assert re.search("^api.anthropic.com$", "apixanthropic.com")
    assert re.search(ALLOWED_HOST, "apixanthropic.com") is None
