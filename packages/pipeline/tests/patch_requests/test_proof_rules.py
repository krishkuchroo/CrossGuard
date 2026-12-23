"""The rules that make a proof usable (D-09), on ``ProofTest`` objects and small trees."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from crossguard_contracts import Manifest, ProofTest, SurfaceClass, SurfaceRule
from crossguard_pipeline.patch_acceptance import tables
from crossguard_pipeline.patch_requests import (
    MAX_PROOF_SOURCE_BYTES,
    ProofDrop,
    proof_refusal,
    proof_rules,
)
from crossguard_pipeline.patch_requests.proof_rules import RUNNER_SHADOW_NAMES, STARTUP_NAMES
from crossguard_pipeline.types import PullRequestRef, ReviewContext
from crossguard_testkit.fixtures import load_webhook

PATH = "tests/test_proof_entry.py"
SOURCE = "def test_x(client):\n    assert client is not None\n"
TEST = "\n\n\ndef test_x(client):\n    pass\n"
MADE = "def client():\n    return 1\n"


def _manifest(fixtures: tuple[str, ...] = ("client", "db_session"), **update: object) -> Manifest:
    return Manifest.model_validate(
        {
            "surfaces": [
                {"pattern": "tests/**", "surface": "test"},
                {"pattern": "scripts/**", "surface": "tooling"},
                {"pattern": "docs/**", "surface": "docs"},
            ],
            "protected_files": ["tests/protected/**"],
            "secret_paths": ["tests/secrets/**"],
            "human_approval_paths": ["tests/approval/**"],
            "gate": {"proof": {"fixtures": list(fixtures)}},
            **update,
        }
    )


MANIFEST = _manifest()
EVERYWHERE = _manifest(surfaces=[{"pattern": "**", "surface": "test"}])
NO_FIXTURES = _manifest(fixtures=())


def _tree(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    manifest: Manifest | None = MANIFEST,
    *,
    head: dict[str, str] | None = None,
    default: dict[str, str] | None = None,
) -> ReviewContext:
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_tree(tmp_path / "head", head or {"app/ledger.py": "x = 1\n"}),
        default_branch_dir=None if default is None else _tree(tmp_path / "default", default),
    )


def _proof(path: str = PATH, source: str = SOURCE) -> ProofTest:
    """A proof as the contract takes it; a source the contract refuses is put
    in afterwards, so that the rules meet it."""
    try:
        return ProofTest(target_finding_id="nn1:0", test_file=path, test_source=source)
    except ValueError:
        proof = ProofTest(target_finding_id="nn1:0", test_file=path, test_source=SOURCE)
        return proof.model_copy(update={"test_source": source})


def _refusal(tmp_path: Path, source: str, manifest: Manifest = MANIFEST) -> ProofDrop | None:
    return proof_refusal(_proof(source=source), _ctx(tmp_path, manifest))


# --- a usable proof -------------------------------------------------------------------------


def test_a_new_test_file_on_a_test_surface_that_uses_a_named_fixture_is_usable(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path, default={"tests/test_other.py": "def test_y():\n    pass\n"})
    assert proof_refusal(_proof(), ctx) is None


@pytest.mark.parametrize(
    "source",
    [
        "def test_x():\n    assert True\n",
        "def test_x(client, db_session):\n    assert client\n",
        "async def test_x(client):\n    assert client\n",
        "class TestEntry:\n    def test_x(self, client):\n        assert client\n",
        "import pytest\n\n\ndef test_x(client):\n"
        "    with pytest.raises(KeyError):\n        client['k']\n",
        "def helper():\n    return 1\n\n\ndef test_x(client):\n    assert helper() == 1\n",
        "def test_x(client):\n    assert 'fixture' in 'a fixture of words'\n",
        "def test_x(client):\n    check = lambda: client\n    assert check()\n",
    ],
)
def test_forms_of_a_usable_source(tmp_path: Path, source: str) -> None:
    assert _refusal(tmp_path, source) is None


# --- the path rules -------------------------------------------------------------------------


def test_a_path_that_is_a_file_at_the_head_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, head={PATH: "def test_old():\n    pass\n"})
    assert proof_refusal(_proof(), ctx) is ProofDrop.EXISTS_AT_HEAD


def test_a_path_that_is_a_directory_or_a_symlink_at_the_head_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, head={"tests/test_dir.py/inner.py": "x = 1\n", "app/a.py": "x = 1\n"})
    assert ctx.head_dir is not None
    (ctx.head_dir / "tests" / "test_link.py").symlink_to(ctx.head_dir / "app" / "a.py")
    (ctx.head_dir / "tests" / "dangling.py").symlink_to(ctx.head_dir / "nowhere.py")
    (ctx.head_dir / "linked").symlink_to(ctx.head_dir / "tests", target_is_directory=True)
    for path in (
        "tests/test_dir.py",
        "tests/test_link.py",
        "tests/dangling.py",
        "tests/test_dir.py/inner.py/below.py",
        "linked/test_new.py",
    ):
        assert proof_refusal(_proof(path), ctx) is ProofDrop.EXISTS_AT_HEAD, path


def test_without_a_head_checkout_every_proof_is_refused(tmp_path: Path) -> None:
    ctx = ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=MANIFEST, head_dir=None
    )
    assert proof_refusal(_proof(), ctx) is ProofDrop.EXISTS_AT_HEAD


def test_a_path_that_exists_on_the_default_branch_is_refused(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, default={PATH: "def test_old():\n    pass\n"})
    assert proof_refusal(_proof(), ctx) is ProofDrop.EXISTS_ON_DEFAULT_BRANCH


@pytest.mark.parametrize("path", ["app/test_x.py", "scripts/test_x.py", "docs/test_x.py"])
def test_a_path_on_a_production_tooling_or_docs_surface_is_refused(
    tmp_path: Path, path: str
) -> None:
    assert proof_refusal(_proof(path), _ctx(tmp_path)) is ProofDrop.NOT_TEST_SURFACE


def test_production_wins_where_two_surface_rules_overlap(tmp_path: Path) -> None:
    manifest = _manifest(
        surfaces=[
            {"pattern": "tests/**", "surface": "test"},
            {"pattern": "tests/live/**", "surface": "production"},
        ]
    )
    ctx = _ctx(tmp_path, manifest)
    assert proof_refusal(_proof("tests/live/test_x.py"), ctx) is ProofDrop.NOT_TEST_SURFACE
    assert proof_refusal(_proof("tests/unit/test_x.py"), ctx) is None


def test_without_a_manifest_no_path_is_on_a_test_surface(tmp_path: Path) -> None:
    assert proof_refusal(_proof(), _ctx(tmp_path, None)) is ProofDrop.NOT_TEST_SURFACE


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/protected/test_x.py", ProofDrop.PROTECTED_PATH),
        ("tests/.claude/test_x.py", ProofDrop.PROTECTED_PATH),
        ("tests/secrets/test_x.py", ProofDrop.SECRET_PATH),
        ("tests/approval/test_x.py", ProofDrop.APPROVAL_PATH),
    ],
)
def test_a_protected_a_secret_and_an_approval_path_each_have_their_own_word(
    tmp_path: Path, path: str, expected: ProofDrop
) -> None:
    assert proof_refusal(_proof(path), _ctx(tmp_path)) is expected


@pytest.mark.parametrize(
    "path",
    [
        "tests/conftest.py",
        "tests/deep/down/conftest.py",
        "tests/CONFTEST.py",
        "tests/Conftest.py",
        "tests/sitecustomize.py",
        "tests/usercustomize.py",
        "tests/setup.py",
        "tests/noxfile.py",
        "tests/manage.py",
        "tests/__init__.py",
        "tests/pkg/__init__.py",
        "tests/__main__.py",
        "pytest/test_x.py",
        "_pytest/test_x.py",
        "pluggy/test_x.py",
        "py/test_x.py",
        "iniconfig/test_x.py",
        "packaging/test_x.py",
        "PyTest/test_x.py",
        "pytest.py",
        "Pluggy.py",
    ],
)
def test_a_start_up_name_and_a_name_that_shadows_the_test_runner_are_refused(
    tmp_path: Path, path: str
) -> None:
    assert proof_refusal(_proof(path), _ctx(tmp_path, EVERYWHERE)) is ProofDrop.STARTUP_FILE


def test_the_start_up_names_are_pinned() -> None:
    assert (
        frozenset(
            {
                "conftest.py",
                "sitecustomize.py",
                "usercustomize.py",
                "setup.py",
                "noxfile.py",
                "manage.py",
                "__init__.py",
                "__main__.py",
            }
        )
        == STARTUP_NAMES
    )
    assert (
        frozenset({"pytest", "_pytest", "pluggy", "py", "iniconfig", "packaging"})
        == RUNNER_SHADOW_NAMES
    )


def test_the_start_up_names_are_derived_from_the_one_table_of_the_patch_checks() -> None:
    python_names = {name for name in tables.STARTUP_FILE_NAMES if name.endswith(".py")}
    assert python_names | {"__init__.py"} == STARTUP_NAMES
    assert "__init__.py" not in tables.STARTUP_FILE_NAMES
    assert RUNNER_SHADOW_NAMES is tables.RUNNER_SHADOW_NAMES
    assert proof_rules.STARTUP_NAMES is STARTUP_NAMES
    for name in sorted(STARTUP_NAMES):
        assert tables.is_startup_file(name, None), name
    for name in sorted(RUNNER_SHADOW_NAMES):
        assert tables.is_startup_file(f"{name}/test_new.py", None), name


def test_a_path_rule_is_named_before_a_source_rule(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, head={PATH: "x = 1\n"}, default={PATH: "x = 1\n"})
    broken = _proof(source="def pytest_configure(config):\n    pass\n")
    assert proof_refusal(broken, ctx) is ProofDrop.EXISTS_AT_HEAD
    outside = _proof("app/conftest.py", "not python at all (")
    assert proof_refusal(outside, _ctx(tmp_path / "second")) is ProofDrop.NOT_TEST_SURFACE


# --- the source rules -----------------------------------------------------------------------


def test_a_source_over_the_cap_is_refused(tmp_path: Path) -> None:
    padding = "#" * MAX_PROOF_SOURCE_BYTES
    assert _refusal(tmp_path, SOURCE + padding) is ProofDrop.TOO_LARGE
    wide = SOURCE + "# " + "é" * (MAX_PROOF_SOURCE_BYTES // 2)
    assert len(wide) < MAX_PROOF_SOURCE_BYTES < len(wide.encode("utf-8"))
    assert _refusal(tmp_path, wide) is ProofDrop.TOO_LARGE


@pytest.mark.parametrize(
    "source",
    [
        "def test_x(client:\n    pass\n",
        "this is prose, not a test\n",
        "def test_x(client):\n    assert client\n\x00",
        "def test_x(client):\n    return " + "(" * 9_000 + ")" * 9_000 + "\n",
        "def test_x(client):\n    assert '\udc80'\n",
        "# coding: no-such-codec\ndef test_x(client):\n    assert client\n",
    ],
    ids=["syntax", "prose", "nul", "nested", "surrogate", "codec"],
)
def test_a_source_that_is_not_python_is_refused(tmp_path: Path, source: str) -> None:
    assert _refusal(tmp_path, source) is ProofDrop.NOT_PYTHON


def test_a_deeply_nested_source_gives_a_word_and_no_exception(tmp_path: Path) -> None:
    brackets = "def test_x(client):\n    return " + "(" * 100_000 + ")" * 100_000 + "\n"
    assert _refusal(tmp_path, brackets) is ProofDrop.TOO_LARGE
    chain = "def test_x(client):\n    return " + "+".join(["1"] * 9_000) + "\n"
    assert _refusal(tmp_path, chain) in (None, ProofDrop.NOT_PYTHON)
    calls = "def test_x(client):\n    return " + "f(" * 150 + ")" * 150 + "\n"
    assert _refusal(tmp_path, calls) in (None, ProofDrop.NOT_PYTHON)
    lambdas = "def test_x(client):\n    return " + "lambda: " * 2_000 + "0\n"
    assert _refusal(tmp_path, lambdas) in (None, ProofDrop.NOT_PYTHON)
    hidden = "def test_x(client):\n    return " + "lambda: " * 90 + "lambda request: 0\n"
    assert _refusal(tmp_path, hidden) is ProofDrop.PARAMETER_NOT_A_FIXTURE


@pytest.mark.parametrize(
    "source",
    [
        "x = 1\n",
        "def helper(client):\n    return client\n",
        "def outer():\n    def test_x():\n        pass\n",
        "class Entry:\n    def test_x(self):\n        pass\n",
        "class TestEntry:\n    def check(self):\n        pass\n",
        "test_x = 1\n",
        "if True:\n    def test_x():\n        pass\n",
    ],
)
def test_a_source_without_a_test_function_is_refused(tmp_path: Path, source: str) -> None:
    assert _refusal(tmp_path, source) is ProofDrop.NO_TEST_FUNCTION


@pytest.mark.parametrize(
    "source",
    [
        "def test_x(monkeypatch):\n    pass\n",
        "def test_x(client, tmp_path):\n    pass\n",
        "def test_x(*args):\n    pass\n",
        "def test_x(**kwargs):\n    pass\n",
        "def test_x(client, *, request):\n    pass\n",
        "def test_x(request, /, client):\n    pass\n",
        "def test_x(client):\n    pass\n\n\ndef helper(value):\n    return value\n",
        "def test_x(client):\n    def inner(capsys):\n        pass\n",
        "def test_x(client):\n    return (lambda pytestconfig: pytestconfig)\n",
        "def test_x(self):\n    pass\n",
        "class TestEntry:\n    def test_x(client, self):\n        pass\n",
        "class TestEntry:\n    def test_x(self, monkeypatch):\n        pass\n",
        "class TestEntry:\n    def test_x(self):\n        def inner(self):\n            pass\n",
        "class TestEntry:\n    check = lambda self: self\n\n    def test_x(self):\n        pass\n",
        "class TestEntry:\n    if True:\n        def test_y(self):\n            pass\n\n"
        "    def test_x(self):\n        pass\n",
        "async def test_x(event_loop):\n    pass\n",
    ],
)
def test_a_parameter_that_is_not_a_named_fixture_is_refused(tmp_path: Path, source: str) -> None:
    assert _refusal(tmp_path, source) is ProofDrop.PARAMETER_NOT_A_FIXTURE


def test_with_no_fixture_named_a_test_may_take_no_parameter_at_all(tmp_path: Path) -> None:
    assert _refusal(tmp_path, SOURCE, NO_FIXTURES) is ProofDrop.PARAMETER_NOT_A_FIXTURE
    assert _refusal(tmp_path, "def test_x():\n    assert True\n", NO_FIXTURES) is None
    method = "class TestEntry:\n    def test_x(self):\n        assert True\n"
    assert _refusal(tmp_path, method, NO_FIXTURES) is None


@pytest.mark.parametrize(
    "source",
    [
        "import pytest\n\n\n@pytest.fixture\n" + MADE + TEST,
        "import pytest\n\n\n@pytest.fixture()\n" + MADE + TEST,
        "from pytest import fixture\n\n\n@fixture\n" + MADE + TEST,
        "from pytest import fixture as make\n\n\n@make\n" + MADE + TEST,
        "import pytest\n\n\n@pytest.yield_fixture\ndef client():\n    yield 1" + TEST,
        "import pytest_asyncio\n\n\n@pytest_asyncio.fixture(scope='session')\n" + MADE + TEST,
        "import pytest\n\n\ndef _client():\n    return 1\n\n\nclient = pytest.fixture(_client)"
        + TEST,
        "import pytest\n\npytestmark = pytest.mark.usefixtures('db_session')" + TEST,
        "import pytest\n\n\n@pytest.mark.usefixtures('monkeypatch')\n"
        "def test_x(client):\n    pass\n",
        "import pytest\n\n\nclass TestEntry:\n    @pytest.fixture(autouse=True)\n"
        "    def client(self):\n        return 1\n\n    def test_x(self):\n        pass\n",
    ],
)
def test_a_source_that_defines_or_asks_for_a_fixture_by_name_is_refused(
    tmp_path: Path, source: str
) -> None:
    assert _refusal(tmp_path, source) is ProofDrop.DEFINES_FIXTURE


@pytest.mark.parametrize(
    "source",
    [
        "def pytest_configure():\n    pass" + TEST,
        "async def pytest_sessionstart():\n    pass" + TEST,
        "def test_x(client):\n    def pytest_runtest_setup():\n        pass\n",
        "class TestEntry:\n    def pytest_generate_tests():\n        pass\n\n"
        "    def test_x(self):\n        pass\n",
        "pytest_collection_modifyitems = print" + TEST,
        "from helpers import hook as pytest_generate_tests" + TEST,
        "def test_x(client):\n    global pytest_runtest_call\n",
    ],
)
def test_a_source_that_binds_a_hook_name_is_refused(tmp_path: Path, source: str) -> None:
    assert _refusal(tmp_path, source) is ProofDrop.DEFINES_HOOK


@pytest.mark.parametrize(
    "source",
    [
        "pytest_plugins = ['helpers.plugin']" + TEST,
        "pytest_plugins: list[str] = []" + TEST,
        "pytest_plugins += ['helpers.plugin']" + TEST,
        "def pytest_plugins():\n    return []" + TEST,
        "from helpers import names as pytest_plugins" + TEST,
        "def test_x(client):\n    globals()['pytest_plugins'] = ['helpers.plugin']\n",
        "import sys\n\n\ndef test_x(client):\n    sys.modules[__name__].pytest_plugins = []\n",
        "import conftest" + TEST,
        "import tests.conftest" + TEST,
        "import tests.conftest as helpers" + TEST,
        "from conftest import make" + TEST,
        "from tests.conftest import make" + TEST,
        "from tests import conftest" + TEST,
        "from . import conftest" + TEST,
        "from .conftest import make" + TEST,
        "def test_x(client):\n    import conftest\n",
    ],
)
def test_a_source_that_names_plugins_or_imports_a_conftest_is_refused(
    tmp_path: Path, source: str
) -> None:
    assert _refusal(tmp_path, source) is ProofDrop.DECLARES_PLUGINS


def test_the_first_source_rule_in_the_order_of_the_list_is_the_one_named(tmp_path: Path) -> None:
    everything = (
        "import pytest\n\npytest_plugins = ['x']\n\n\n"
        "@pytest.fixture\ndef made():\n    return 1\n\n\n"
        "def pytest_configure(config):\n    pass" + TEST
    )
    assert _refusal(tmp_path, everything) is ProofDrop.PARAMETER_NOT_A_FIXTURE
    without_parameter = everything.replace("(config)", "()")
    assert _refusal(tmp_path, without_parameter) is ProofDrop.DEFINES_FIXTURE
    without_fixture = without_parameter.replace("@pytest.fixture\n", "")
    assert _refusal(tmp_path, without_fixture) is ProofDrop.DEFINES_HOOK
    without_hook = without_fixture.replace("pytest_configure", "configure")
    assert _refusal(tmp_path, without_hook) is ProofDrop.DECLARES_PLUGINS
    assert _refusal(tmp_path, everything.replace("def test_x", "def check")) is (
        ProofDrop.NO_TEST_FUNCTION
    )


@pytest.mark.xfail(strict=True, reason="known bypass: a name that is built when the test runs")
@pytest.mark.parametrize(
    "source",
    [
        "def test_x(client):\n    globals()['pytest_' + 'plugins'] = ['helpers.plugin']\n",
        "import importlib\n\n\ndef test_x(client):\n    importlib.import_module('conf' + 'test')\n",
        "import pytest\n\nmade = getattr(pytest, 'fix' + 'ture')(lambda: 1)" + TEST,
    ],
)
def test_a_name_built_at_run_time_is_refused(tmp_path: Path, source: str) -> None:
    assert _refusal(tmp_path, source) is not None


# --- never raises, closed words -------------------------------------------------------------


def test_a_path_that_does_not_have_the_contracts_shape_is_refused_without_an_exception(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    for path in (
        "tests/\udc80.py",
        "tests/\ud800test.py",
        "../tests/test_x.py",
        "/tests/test_x.py",
        "tests//test_x.py",
        "tests/./test_x.py",
        "tests/test_x.py\n",
        "tests/test x.py",
        "tests/test_x.txt",
        "tests/" + "a" * 300 + ".py",
        "",
    ):
        proof = _proof().model_copy(update={"test_file": path})
        assert proof_refusal(proof, ctx) is ProofDrop.NOT_TEST_SURFACE, repr(path)


def test_a_manifest_pattern_that_cannot_be_matched_refuses_and_does_not_raise(
    tmp_path: Path,
) -> None:
    bad_rule = SurfaceRule.model_construct(pattern="/absolute/**", surface=SurfaceClass.TEST)
    manifest = MANIFEST.model_copy(update={"surfaces": [bad_rule]})
    assert proof_refusal(_proof(), _ctx(tmp_path, manifest)) is ProofDrop.NOT_TEST_SURFACE
    manifest = MANIFEST.model_copy(update={"secret_paths": ["/absolute/**"]})
    assert proof_refusal(_proof(), _ctx(tmp_path, manifest)) is ProofDrop.NOT_TEST_SURFACE


def test_a_source_that_is_not_text_at_all_refuses_and_does_not_raise(tmp_path: Path) -> None:
    proof = _proof().model_copy(update={"test_source": None})
    assert proof_refusal(proof, _ctx(tmp_path)) is ProofDrop.NOT_PYTHON


def test_every_word_of_a_refusal_is_lower_case_and_hyphenated_and_there_are_fourteen() -> None:
    assert len(ProofDrop) == 14
    assert all(re.fullmatch(r"[a-z]+(-[a-z]+)*", drop.value) for drop in ProofDrop)
    assert [drop.value for drop in ProofDrop] == [
        "exists-at-head",
        "exists-on-default-branch",
        "not-test-surface",
        "protected-path",
        "secret-path",
        "approval-path",
        "startup-file",
        "too-large",
        "not-python",
        "no-test-function",
        "parameter-not-a-fixture",
        "defines-fixture",
        "defines-hook",
        "declares-plugins",
    ]


def test_no_text_of_a_proof_is_in_what_a_refusal_returns(tmp_path: Path) -> None:
    marker = "MARKERTEXT"
    ctx = _ctx(tmp_path)
    proofs = [
        _proof(f"tests/{marker}/conftest.py"),
        _proof(f"app/{marker}.py"),
        _proof(source=f"def test_x({marker}):\n    pass\n"),
        _proof(source=f"def pytest_{marker}():\n    pass\n\n\ndef test_x():\n    pass\n"),
        _proof(source=f"{marker} = (\n"),
    ]
    for proof in proofs:
        refusal = proof_refusal(proof, ctx)
        assert isinstance(refusal, ProofDrop)
        assert marker.lower() not in refusal.value.lower()


def test_the_docstring_names_its_anchors() -> None:
    text = (proof_refusal.__doc__ or "").lower()
    assert "anchor" in text
    assert "default branch" in text
    assert "never" in text and "repaired" in text
