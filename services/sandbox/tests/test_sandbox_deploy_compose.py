"""The compose files: who may publish a port, hold a secret, join a network or mount the socket.

``compose_problems`` accepts the real files and refuses loosened variants. It reads a whole file,
an override file or the output of ``docker compose config``. Nothing here starts a container.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Final, cast

import pytest
import yaml
from pydantic import BaseModel

from crossguard_api.config import ServiceConfig, check_driver
from crossguard_loadtest.synthetic import AUTHOR_ID, INSTALLATION_ID, World
from crossguard_sandbox.config import LauncherConfig
from crossguard_worker.config import WorkerConfig, check_worker_config

DEPLOY: Final = Path(__file__).resolve().parents[3] / "deploy"
BASE: Final = DEPLOY / "docker-compose.yml"
OFFLINE: Final = DEPLOY / "docker-compose.offline.yml"
LOADTEST: Final = DEPLOY / "docker-compose.loadtest.yml"
SOCKET: Final = "/var/run/docker.sock"
API_CONFIG_TARGET: Final = "/etc/crossguard/api.toml"
RESULTS_TARGET: Final = "/results"

Table = dict[str, tuple[set[str], set[str]]]

# service -> (networks it may join, secrets it may hold)
SERVICES: Final[Table] = {
    "api": (
        {"backend", "outside"},
        {"github_app_private_key", "github_webhook_secret", "postgres_dsn"},
    ),
    "temporal": ({"backend", "ui"}, set()),
    "worker-scan": ({"backend", "outside"}, {"postgres_dsn"}),
    "worker-llm": ({"backend", "model"}, {"postgres_dsn", "claude_code_oauth_token"}),
    "worker-sandbox": ({"backend", "launcher"}, {"postgres_dsn", "sandbox_launcher_token"}),
    "sandbox-launcher": ({"launcher"}, {"sandbox_launcher_token"}),
    "egress-proxy": ({"model", "outside"}, set()),
    "postgres": ({"backend"}, {"postgres_password"}),
    "otel-collector": ({"backend", "outside"}, {"grafana_otlp_auth"}),
    "smee": ({"outside"}, {"smee_url"}),
    "lgtm": ({"backend", "ui"}, set()),
}
# The load test's file only: with these rows a service gets no more than in its own row, and the
# services that would need a way out or a real credential may have neither.
LOADTEST_SERVICES: Final[Table] = {
    **SERVICES,
    "api": ({"backend"}, SERVICES["api"][1]),
    "worker-scan": ({"backend"}, {"postgres_dsn"}),
    "worker-llm": ({"backend"}, {"postgres_dsn"}),
    "otel-collector": ({"backend"}, set()),
    "fake-github": ({"backend"}, set()),
    "loadtest": ({"backend"}, {"github_webhook_secret"}),
}
# A service this table does not know gets the internal network, no secret and no port.
UNKNOWN: Final[tuple[set[str], set[str]]] = ({"backend"}, set())
PORT_SERVICES: Final = {"temporal", "api", "lgtm"}
INTERNAL_NETWORKS: Final = {"backend", "model", "launcher"}

# Settings a service may leave out, with the reason. A setting that is present is always checked.
MAY_OMIT: Final[dict[str, set[str]]] = {
    "temporal": {"user"},  # the image runs as uid 1000, the owner of /home/temporal
    "egress-proxy": {"user"},  # the image runs as nobody
    # starts as root to read the password file and to change the owner of its data
    "postgres": {"user", "cap_drop"},
    # several servers in one image that write all over its file system
    "lgtm": {"read_only", "cap_drop"},
}

# Any of these takes away a wall, or brings in settings this file cannot see.
REFUSED_KEYS: Final = (
    "network_mode",
    "pid",
    "ipc",
    "uts",
    "userns_mode",
    "cgroup",
    "privileged",
    "cap_add",
    "devices",
    "device_cgroup_rules",
    "volumes_from",
    "env_file",
    "extends",
)
CREDENTIAL_NAME: Final = re.compile(
    r"token|secret|password|passwd|credential|api_?key|private_?key|dsn", re.IGNORECASE
)
NOT_ROOT: Final = re.compile(r"(\$\{CROSSGUARD_UID:-1000\}|[1-9][0-9]*):.+")
LOCAL_PORT: Final = re.compile(r"127\.0\.0\.1:[0-9]+:[0-9]+(/tcp)?")
DIGEST: Final = re.compile(r".+@sha256:[0-9a-f]{64}")
MAX_MEMORY_MB: Final = 6144


class ComposeLoader(yaml.SafeLoader):
    """Knows the two merge tags of compose override files."""


def _tagged(loader: ComposeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    assert isinstance(node, yaml.ScalarNode)
    return None if node.value in ("", "null", "~") else node.value


ComposeLoader.add_constructor("!reset", _tagged)
ComposeLoader.add_constructor("!override", _tagged)


def load(text: str) -> dict[str, Any]:
    return yaml.load(text, Loader=ComposeLoader)


def block(parent: dict[str, Any], key: str) -> dict[str, dict[str, Any]]:
    """A mapping of named entries; an entry without a body counts as an empty one."""
    found: dict[str, dict[str, Any] | None] = parent.get(key) or {}
    return {name: body or {} for name, body in found.items()}


def listed(spec: dict[str, Any], key: str) -> list[Any]:
    found: list[Any] = spec.get(key) or []
    return found


def fields_of(entry: Any) -> dict[str, Any] | None:
    """The entry when it is a mapping (compose's long form), else ``None``."""
    return cast("dict[str, Any]", entry) if isinstance(entry, dict) else None


def names(value: Any) -> list[str]:
    """The names in a list of names, a mapping by name, or a list of ``{"source": name}``."""
    entries: list[Any] = list(value or [])
    return [str((fields_of(entry) or {"source": entry})["source"]) for entry in entries]


def variables(value: Any) -> dict[str, str]:
    """``environment``, ``args`` or ``labels``, written as a mapping or as ``NAME=value``."""
    mapping = fields_of(value)
    if mapping is not None:
        return {str(k): "" if v is None else str(v) for k, v in mapping.items()}
    entries: list[Any] = value or []
    pairs = [str(entry).partition("=") for entry in entries]
    return {name: text for name, _, text in pairs}


def mount(entry: Any) -> tuple[str, str]:
    """``(source, target)`` of a volume entry; the source is empty when there is none."""
    fields = fields_of(entry)
    if fields is not None:
        return str(fields.get("source", "")), str(fields.get("target", ""))
    source, _, target = re.sub(r":(ro|rw)$", "", str(entry)).rpartition(":")
    return source, target


def _mount_problem(service: str, source: str, target: str, table: Table) -> str | None:
    if "docker.sock" in source or "docker.sock" in target:
        if service == "sandbox-launcher" and source == target == SOCKET:
            return None
        return "the Docker socket belongs in sandbox-launcher only"
    if re.fullmatch(r"[A-Za-z0-9_-]*", source):  # a named volume, or none
        return None
    if service == "api" and target == API_CONFIG_TARGET:
        return None
    if service == "loadtest" and service in table and target == RESULTS_TARGET:
        return None  # the directory the user names for the report
    inside = source.startswith(("./", f"{DEPLOY}/")) and ".." not in source.split("/")
    return None if inside else f"mounts {source}, which is not in deploy/"


def _port_problem(entry: Any) -> str | None:
    fields = fields_of(entry)
    if fields is not None:
        local = fields.get("host_ip") == "127.0.0.1"
    else:
        local = LOCAL_PORT.fullmatch(str(entry)) is not None
    return None if local else f"publishes {entry} on another address than 127.0.0.1"


def _setting_problems(service: str, spec: dict[str, Any]) -> list[str]:
    tmpfs = [str(t).partition(":")[0] for t in listed(spec, "tmpfs")]
    held = {
        "user": NOT_ROOT.fullmatch(str(spec.get("user"))) is not None,
        "read_only": spec.get("read_only") is True,
        "cap_drop": spec.get("cap_drop") == ["ALL"],
        "security_opt": spec.get("security_opt") == ["no-new-privileges:true"],
        "tmpfs": "/tmp" in tmpfs or spec.get("read_only") is not True,
    }
    # an override of a service names neither an image nor a build, and may leave settings out
    whole = "image" in spec or "build" in spec
    return [
        f"{setting} is missing or loosened"
        for setting, ok in held.items()
        if not ok and (setting in spec or (whole and setting not in MAY_OMIT.get(service, set())))
    ]


def service_problems(service: str, spec: dict[str, Any], table: Table = SERVICES) -> list[str]:
    networks, secrets = table.get(service, UNKNOWN)
    problems = [f"{key} is not allowed" for key in REFUSED_KEYS if spec.get(key)]
    if spec.get("group_add") and service != "sandbox-launcher":
        problems.append("group_add is not allowed")
    whole = "image" in spec or "build" in spec

    ports = listed(spec, "ports")
    if ports and service not in PORT_SERVICES:
        problems.append("publishes a port")
    problems += [p for p in map(_port_problem, ports) if p]

    joined = set(names(spec.get("networks")))
    problems += [f"must not join {name}" for name in sorted(joined - networks)]
    if whole and not joined:
        problems.append("names no network, so it joins the default one")

    problems += [f"must not hold {n}" for n in sorted(set(names(spec.get("secrets"))) - secrets)]
    build = spec.get("build")
    args = (fields_of(build) or {}).get("args")
    declared: list[Any] = [spec.get("environment"), spec.get("labels"), args]
    for where in declared:
        for name, value in variables(where).items():
            by_file = name.endswith("_FILE") and value.startswith("/run/secrets/")
            if CREDENTIAL_NAME.search(name) and not by_file:
                problems.append(f"{name} looks like a credential")

    mounts = [mount(entry) for entry in listed(spec, "volumes")]
    problems += [p for p in (_mount_problem(service, *m, table) for m in mounts) if p]
    if "image" in spec and not build and DIGEST.fullmatch(str(spec["image"])) is None:
        problems.append("the image has no digest")
    if whole and not spec.get("mem_limit"):
        problems.append("has no memory limit")
    return problems + _setting_problems(service, spec)


def compose_problems(doc: dict[str, Any], table: Table = SERVICES) -> list[str]:
    problems = [
        f"{service}: {problem}"
        for service, spec in block(doc, "services").items()
        for problem in service_problems(service, spec, table)
    ]
    for name, network in block(doc, "networks").items():
        if name in INTERNAL_NETWORKS and network.get("internal") is not True:
            problems.append(f"network {name} is not internal")
    for name, volume in block(doc, "volumes").items():
        if volume.get("driver_opts"):
            problems.append(f"volume {name} has driver options, which can mount a host path")
    for name, secret in block(doc, "secrets").items():
        if set(secret) - {"file", "name"}:
            problems.append(f"secret {name} does not come from a file")
    return problems


def megabytes(limit: Any) -> float:
    text = str(limit)
    return int(text[:-1]) if text.endswith("m") else int(text) / 1024**2


def memory_mb(doc: dict[str, Any]) -> float:
    return sum(
        megabytes(s["mem_limit"]) for s in block(doc, "services").values() if "mem_limit" in s
    )


@pytest.fixture(scope="module")
def base_text() -> str:
    return BASE.read_text()


def test_the_real_file_passes_and_has_the_ten_services(base_text: str) -> None:
    doc = load(base_text)
    assert compose_problems(doc) == []
    assert set(doc["services"]) == set(SERVICES) - {"lgtm"}


def test_each_service_holds_exactly_the_secrets_and_networks_of_the_table(base_text: str) -> None:
    services = block(load(base_text), "services")
    held = {
        n: (set(names(s["networks"])), set(names(s.get("secrets")))) for n, s in services.items()
    }
    assert held == {name: row for name, row in SERVICES.items() if name != "lgtm"}


def test_the_checkouts_are_writable_for_the_api_and_the_scan_worker_only(base_text: str) -> None:
    services = block(load(base_text), "services")
    mounted = {
        (name, str(entry).endswith(":ro"))
        for name, spec in services.items()
        for entry in listed(spec, "volumes")
        if str(entry).startswith("checkouts:")
    }
    assert mounted == {
        ("api", False),
        ("worker-scan", False),
        ("worker-llm", True),
        ("worker-sandbox", True),
    }


@pytest.mark.parametrize("path", sorted(DEPLOY.glob("docker-compose*.yml")), ids=lambda p: p.name)
def test_every_compose_file_passes(path: Path) -> None:
    table = LOADTEST_SERVICES if path == LOADTEST else SERVICES
    assert compose_problems(load(path.read_text()), table) == []


def test_the_rows_of_the_load_test_are_for_its_own_file_only() -> None:
    problems = compose_problems(load(LOADTEST.read_text()))
    assert "loadtest: must not hold github_webhook_secret" in problems
    assert any("which is not in deploy/" in problem for problem in problems)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("  fake-github:\n", '  fake-github:\n    ports: ["127.0.0.1:8480:8480"]\n'),
        ("networks: !override [backend]", "networks: !override [backend, outside]"),
        ("networks: [backend]", "networks: [backend, ui]"),
        ("secrets: [github_webhook_secret]", "secrets: [github_app_private_key]"),
        ("secrets: !override [postgres_dsn]", "secrets: [postgres_dsn, claude_code_oauth_token]"),
        (":/results", ":/host"),
    ],
)
def test_a_loosened_load_test_is_refused(old: str, new: str) -> None:
    text = LOADTEST.read_text()
    assert old in text
    assert compose_problems(load(text.replace(old, new)), LOADTEST_SERVICES) != []


def test_the_load_test_shares_no_volume_and_no_secret_file_with_the_deployment() -> None:
    doc = load(LOADTEST.read_text())
    assert doc["name"] != load(BASE.read_text())["name"]
    base_secrets = set(block(load(BASE.read_text()), "secrets"))
    given = block(doc, "secrets")
    # the offline file takes the Grafana credential away
    assert set(given) == base_secrets - {"grafana_otlp_auth"}
    files = {name: str(s["file"]) for name, s in given.items() if s}
    assert set(given) - set(files) == {"claude_code_oauth_token", "smee_url"}
    assert all(f.startswith("${CROSSGUARD_LOADTEST_SECRETS_DIR:?") for f in files.values())


def test_the_load_test_image_is_a_target_of_its_own() -> None:
    services = block(load(LOADTEST.read_text()), "services")
    targets = {name: s["build"]["target"] for name, s in services.items() if "build" in s}
    assert targets == dict.fromkeys(("worker-llm", "fake-github", "loadtest"), "loadtest")
    text = (DEPLOY / "images" / "Dockerfile").read_text()
    assert "\nFROM base AS loadtest\n" in text
    assert text.count("crossguard-loadtest") == 1  # in no other target


def test_the_memory_limits_fit(base_text: str) -> None:
    base = memory_mb(load(base_text))
    offline = memory_mb(load(OFFLINE.read_text()))  # a new service only, so the two add up
    assert 0 < base < base + offline <= MAX_MEMORY_MB


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("docker") is None, reason="needs the docker command line")
@pytest.mark.parametrize("files", [(BASE,), (BASE, OFFLINE)], ids=["base", "offline"])
def test_the_merged_files_parse_and_pass(files: tuple[Path, ...]) -> None:
    """Only parses: ``docker compose config`` needs no daemon and starts nothing."""
    chosen = [part for path in files for part in ("-f", str(path))]
    argv = ["docker", "compose", "--env-file", str(DEPLOY / ".env.example"), *chosen]
    done = subprocess.run(
        [*argv, "config", "--format", "json"], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    doc: dict[str, Any] = json.loads(done.stdout)
    assert compose_problems(doc) == []
    assert 0 < memory_mb(doc) <= MAX_MEMORY_MB
    offline = OFFLINE in files
    assert set(doc["services"]) == set(SERVICES) - (set() if offline else {"lgtm"})
    collector = doc["services"]["otel-collector"]
    assert ("outside" in names(collector["networks"])) is not offline
    assert ("grafana_otlp_auth" in names(collector.get("secrets"))) is not offline
    assert ("grafana_otlp_auth" in doc["secrets"]) is not offline


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("docker") is None, reason="needs the docker command line")
def test_the_merged_load_test_has_no_way_out_and_no_real_secret(tmp_path: Path) -> None:
    """Only parses, as above. The directories are named but not made."""
    keys = tmp_path / "keys"
    argv = ["docker", "compose", "--env-file", str(DEPLOY / ".env.example"), "--profile", "run"]
    for path in (BASE, OFFLINE, LOADTEST):
        argv += ["-f", str(path)]
    env = {
        **os.environ,
        "CROSSGUARD_LOADTEST_SECRETS_DIR": str(keys),
        "CROSSGUARD_LOADTEST_OUT": str(tmp_path / "out"),
    }

    def config(environment: dict[str, str]) -> subprocess.CompletedProcess[str]:
        words = [*argv, "config", "--format", "json"]
        return subprocess.run(words, capture_output=True, text=True, timeout=60, env=environment)

    done = config(env)
    assert done.returncode == 0, done.stderr
    doc: dict[str, Any] = json.loads(done.stdout)
    services = block(doc, "services")
    assert compose_problems(doc, LOADTEST_SERVICES) == []
    assert set(services) == set(LOADTEST_SERVICES) - {"smee", "egress-proxy"}
    assert not any("outside" in names(s["networks"]) for s in services.values())
    assert {name for name, s in services.items() if s.get("ports")} == {"temporal", "lgtm"}
    assert not any("claude_code_oauth_token" in names(s.get("secrets")) for s in services.values())
    files = [str(secret["file"]) for secret in block(doc, "secrets").values()]
    assert files
    assert all(Path(file).parent == keys for file in files)
    assert not services["worker-llm"].get("environment")
    assert 0 < memory_mb(doc) <= MAX_MEMORY_MB
    for name in ("CROSSGUARD_LOADTEST_SECRETS_DIR", "CROSSGUARD_LOADTEST_OUT"):
        assert config({key: value for key, value in env.items() if key != name}).returncode != 0


POSTGRES_IMAGE: Final = (
    "postgres:17.12-alpine"
    "@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325\n"
)

# (name, text to replace, replacement): each loosens one rule
LOOSENED: Final = [
    ("port_on_every_address", '"127.0.0.1:8080:8080"', '"8080:8080"'),
    ("port_on_0000", '"127.0.0.1:8233:8233"', '"0.0.0.0:8233:8233"'),
    (
        "port_on_postgres",
        "networks: [backend]\n",
        'networks: [backend]\n    ports: ["127.0.0.1:5432:5432"]\n',
    ),
    (
        "socket_in_a_worker",
        "./config/worker-sandbox.toml:/etc/crossguard/worker.toml:ro",
        f"{SOCKET}:{SOCKET}",
    ),
    ("mount_from_home", "./config/worker-scan.toml", "~/.config/crossguard"),
    (
        "app_key_in_the_scan_worker",
        "secrets: [postgres_dsn]\n",
        "secrets: [postgres_dsn, github_app_private_key]\n",
    ),
    (
        "way_out_for_the_model_worker",
        "networks: [backend, model]",
        "networks: [backend, model, outside]",
    ),
    ("model_network_not_internal", "  model:\n    internal: true", "  model:\n    internal: false"),
    ("host_network", "networks: [launcher]\n", "networks: [launcher]\n    network_mode: host\n"),
    ("privileged", "networks: [launcher]\n", "networks: [launcher]\n    privileged: true\n"),
    (
        "added_capability",
        "networks: [launcher]\n",
        "networks: [launcher]\n    cap_add: [SYS_ADMIN]\n",
    ),
    ("capabilities_kept", "cap_drop: [ALL]", "cap_drop: []"),
    ("runs_as_root", '"${CROSSGUARD_UID:-1000}:${CROSSGUARD_GID:-1000}"', '"0:0"'),
    (
        "token_in_the_environment",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE: /run",
        "CLAUDE_CODE_OAUTH_TOKEN: /run",
    ),
    ("image_without_a_digest", POSTGRES_IMAGE, "postgres:17.12-alpine\n"),
]


@pytest.mark.parametrize(("name", "old", "new"), LOOSENED, ids=[row[0] for row in LOOSENED])
def test_a_loosened_file_is_refused(base_text: str, name: str, old: str, new: str) -> None:
    assert old in base_text, name
    assert compose_problems(load(base_text.replace(old, new))) != []


def test_a_loosened_override_is_refused() -> None:
    for text in (
        "services: {api: {ports: !override ['8080:8080']}}",
        "services: {api: {user: !reset null}}",
        "services: {worker-llm: {networks: !override [backend, outside]}}",
        "services: {worker-scan: {volumes: [{type: bind, source: /, target: /host}]}}",
    ):
        assert compose_problems(load(text)) != [], text


def config_file(name: str, model: type[BaseModel]) -> dict[str, Any]:
    document = tomllib.loads((DEPLOY / "config" / name).read_text())
    if "otlp_endpoint" not in model.model_fields:  # the setting arrives with the telemetry change
        document.pop("otlp_endpoint", None)
    return document


def test_the_container_configurations_load() -> None:
    api = ServiceConfig.model_validate(config_file("api.toml", ServiceConfig))
    check_driver(api)
    assert api.driver == "temporal"
    for queue in ("scan", "llm", "sandbox"):
        worker = WorkerConfig.model_validate(config_file(f"worker-{queue}.toml", WorkerConfig))
        check_worker_config(worker)
        assert worker.queues == (queue,)
        assert worker.checkouts_root == api.workdir
        assert worker.max_concurrent_activities == 1
    launcher = LauncherConfig.model_validate(config_file("sandbox-launcher.toml", LauncherConfig))
    assert DIGEST.fullmatch(launcher.base_image)


def test_the_load_test_allows_the_repositories_the_fake_makes_by_default() -> None:
    api = ServiceConfig.model_validate(config_file("api.loadtest.toml", ServiceConfig))
    check_driver(api)
    world = World()
    made = {(r.id, r.full_name) for r in world.by_name.values()}
    assert {(r.id, r.full_name) for r in api.allowlist.repositories} == made
    assert api.allowlist.installation_ids == {INSTALLATION_ID}
    assert api.allowlist.user_ids == {AUTHOR_ID}
    assert api.app_id == world.app_id
    fake = block(load(LOADTEST.read_text()), "services")["fake-github"]
    assert api.github_api_url == f"http://fake-github:{fake['command'][6]}"
    # in all else it is the ordinary configuration, but the reconciler asks once only
    ordinary = ServiceConfig.model_validate(config_file("api.toml", ServiceConfig))
    own = {"allowlist", "github_api_url", "reconcile_interval_seconds"}
    assert api.model_dump(exclude=own) == ordinary.model_dump(exclude=own)
    assert api.reconcile_interval_seconds == 86400


def test_a_configuration_names_only_secrets_its_service_holds() -> None:
    owners = {
        "api.toml": "api",
        "api.loadtest.toml": "api",
        "sandbox-launcher.toml": "sandbox-launcher",
    }
    for queue in ("scan", "llm", "sandbox"):
        owners[f"worker-{queue}.toml"] = f"worker-{queue}"
    assert set(owners) == {path.name for path in (DEPLOY / "config").iterdir()}
    for filename, service in owners.items():
        text = (DEPLOY / "config" / filename).read_text()
        named = set(re.findall(r'"/run/secrets/([^"]+)"', text))
        assert named, filename
        assert named <= SERVICES[service][1], filename
