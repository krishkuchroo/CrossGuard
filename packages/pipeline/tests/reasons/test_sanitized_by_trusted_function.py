"""sanitized_by_trusted_function: the forms it confirms and its look-alikes (D-13)."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, LineRange, Manifest, ReasonCode
from crossguard_pipeline.conformance import PythonTree
from crossguard_pipeline.reasons import ReasonDetail, ReasonOutcome, Trees, check_reason
from crossguard_pipeline.reasons.dispatch import sanitizer_families
from crossguard_pipeline.reasons.sinks import SinkFamily
from crossguard_testkit import examples

SHELL = ("semgrep", "crossguard.python.subprocess-shell", "CWE-78")
EVAL = ("semgrep", "crossguard.python.eval-exec", "CWE-95")
SQL = ("semgrep", "crossguard.python.sql-string-build", "CWE-89")
SSRF = ("semgrep", "crossguard.python.ssrf", "CWE-918")
PATH = ("semgrep", "crossguard.python.path-traversal", "CWE-22")
B608 = ("bandit", "B608", "CWE-89")

ANCHOR = "app.security.clean"
SECURITY_PATH = "app/security.py"
SECURITY = """import re

ALLOWED = re.compile(r"^[a-z_ ]+$")


def _strip(value):
    return value.strip()


def clean(value):
    value = _strip(value)
    if not ALLOWED.match(value):
        raise ValueError("bad value")
    return value
"""
HOLLOW = SECURITY.replace(
    '    if not ALLOWED.match(value):\n        raise ValueError("bad value")\n', ""
)
VIEWS = "app/views.py"
LIMIT = 100_000

CONFIRMED = ReasonOutcome(True, None)
CANNOT = ReasonOutcome(False, ReasonDetail.CANNOT_CONFIRM)
CHANGED = ReasonOutcome(False, ReasonDetail.ANCHOR_CHANGED)
NO_TREE = ReasonOutcome(False, ReasonDetail.NO_TREE)
SINK = "return subprocess.call(clean(x), shell=True)  # sink"


def _finding(rule: tuple[str, str, str], src: str, file: str, marker: str = "# sink") -> Finding:
    lines = [n for n, line in enumerate(src.splitlines(), start=1) if marker in line]
    assert lines, "the source marks no line"
    tool, rule_id, cwe = rule
    return examples.finding().model_copy(
        update={
            "resolution": None,
            "resolution_reason": None,
            "tool": tool,
            "rule_id": rule_id,
            "cwe": cwe,
            "file": file,
            "lines": LineRange(start=lines[0], end=lines[-1]),
        }
    )


def _tree(root: Path, files: dict[str, str]) -> PythonTree:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return PythonTree.load(root, max_bytes=LIMIT)


def _sanitized(
    root: Path,
    src: str,
    *,
    file: str = VIEWS,
    head: dict[str, str] | None = None,
    reference: dict[str, str] | None = None,
    sanitizers: tuple[str, ...] = (ANCHOR,),
    families: frozenset[SinkFamily] = frozenset(SinkFamily),
    rule: tuple[str, str, str] = SHELL,
) -> ReasonOutcome | None:
    """The check on ``src`` at ``file``. Unless given, the head tree holds the
    sanitizer's module next to it and the reference tree holds the same module."""
    compile(src, "case", "exec")
    head_files = {SECURITY_PATH: SECURITY} if head is None else head
    reference_files = {SECURITY_PATH: SECURITY} if reference is None else reference
    trees = Trees(
        head=_tree(root / "head", {**head_files, file: src}),
        reference=_tree(root / "reference", reference_files),
        sanitizers=dict.fromkeys(sanitizers, families),
    )
    finding = _finding(rule, src, file)
    return check_reason(
        ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION, finding, src.encode(), trees=trees
    )


def _views(*body: str, imports: str = "from app.security import clean", head: str = "") -> str:
    lines = "\n".join(f"    {line}" for line in body)
    return f"import subprocess\n{imports}\n{head}\n\ndef f(x, y):\n{lines}\n"


IMPORTED = {
    "the name imported from the anchor's module": ("from app.security import clean", "clean(x)"),
    "the name imported and renamed": ("from app.security import clean as scrub", "scrub(x)"),
    "the module imported under another name": ("import app.security as s", "s.clean(x)"),
    "the module imported by its path": ("import app.security", "app.security.clean(x)"),
    "the module imported from its package": ("from app import security", "security.clean(x)"),
    "a relative import of the name": ("from .security import clean", "clean(x)"),
    "a relative import of the module": ("from . import security", "security.clean(x)"),
}


@pytest.mark.parametrize(("imports", "call"), list(IMPORTED.values()), ids=list(IMPORTED))
def test_a_direct_call_to_an_unchanged_sanitizer_is_confirmed(
    tmp_path: Path, imports: str, call: str
) -> None:
    src = _views(f"return subprocess.call({call}, shell=True)  # sink", imports=imports)
    assert _sanitized(tmp_path, src) == CONFIRMED


def test_an_anchor_defined_in_the_findings_own_file_is_confirmed(tmp_path: Path) -> None:
    src = "import subprocess\n" + SECURITY + f"\n\ndef f(x):\n    {SINK}\n"
    same = {SECURITY_PATH: src}
    assert _sanitized(tmp_path / "a", src, file=SECURITY_PATH, head={}, reference=same) == CONFIRMED
    # The module is the anchor's own, so a file the pull request changed is refused.
    before = {SECURITY_PATH: SECURITY}
    assert _sanitized(tmp_path / "b", src, file=SECURITY_PATH, head={}, reference=before) == CHANGED


@pytest.mark.parametrize(
    "body",
    [
        ("cmd = clean(x)", "return subprocess.call(cmd, shell=True)  # sink"),
        ("cmd: str = clean(x)", "print(y)", "return subprocess.call(cmd, shell=True)  # sink"),
        ("cmd = clean(x)", "if y:", "    return subprocess.call(cmd, shell=True)  # sink"),
    ],
)
def test_a_name_bound_once_to_the_call_and_read_only_at_the_sink_is_confirmed(
    tmp_path: Path, body: tuple[str, ...]
) -> None:
    assert _sanitized(tmp_path, _views(*body)) == CONFIRMED


def test_a_name_bound_in_the_block_the_sink_sits_in_is_confirmed(tmp_path: Path) -> None:
    src = _views(
        "try:",
        "    cmd = clean(x)",
        "    return subprocess.call(cmd, shell=True)  # sink",
        "except OSError:",
        "    return None",
    )
    assert _sanitized(tmp_path, src) == CONFIRMED


def test_the_form_is_confirmed_under_a_source_root_and_at_other_families(tmp_path: Path) -> None:
    src = _views(SINK)
    under = {"src/app/security.py": SECURITY}
    outcome = _sanitized(
        tmp_path / "src", src, file="src/app/views.py", head=under, reference=under
    )
    assert outcome == CONFIRMED
    cases = {
        EVAL: "from app.security import clean\n\n\ndef f(x):\n    return eval(clean(x))  # sink\n",
        SQL: (
            "from app.security import clean\n\n\ndef f(cur, x):\n"
            "    return cur.execute(clean(x))  # sink\n"
        ),
        SSRF: (
            "import requests\nfrom app.security import clean\n\n\ndef f(x):\n"
            "    return requests.get(clean(x))  # sink\n"
        ),
        PATH: "from app.security import clean\n\n\ndef f(x):\n    return open(clean(x))  # sink\n",
    }
    for index, (rule, case) in enumerate(cases.items()):
        assert _sanitized(tmp_path / str(index), case, rule=rule) == CONFIRMED, rule


def test_reformatting_the_anchors_module_keeps_it_unchanged(tmp_path: Path) -> None:
    spaced = "# a note\n\n" + SECURITY.replace("\n\n\n", "\n\n\n\n")
    assert _sanitized(tmp_path, _views(SINK), head={SECURITY_PATH: spaced}) == CONFIRMED


NOT_DIRECT = {
    "the result ignored and the raw value passed": _views(
        "clean(x)", "return subprocess.call(x, shell=True)  # sink"
    ),
    "the result bound and the raw value passed": _views(
        "cmd = clean(x)", "return subprocess.call(x, shell=True)  # sink"
    ),
    "the result joined with something else": _views(
        "return subprocess.call(clean(x) + y, shell=True)  # sink"
    ),
    "the result formatted into a string": _views(
        'return subprocess.call("ls %s" % clean(x), shell=True)  # sink'
    ),
    "the result inside an f-string with more": _views(
        'return subprocess.call(f"{clean(x)} {y}", shell=True)  # sink'
    ),
    "the result wrapped in another call": _views(
        "return subprocess.call(str(clean(x)), shell=True)  # sink"
    ),
    "a method of the result": _views(
        "return subprocess.call(clean(x).strip(), shell=True)  # sink"
    ),
    "the result in a list with more": _views(
        "return subprocess.call([clean(x), y], shell=True)  # sink"
    ),
    "the result or the raw value": _views(
        "return subprocess.call(clean(x) if y else x, shell=True)  # sink"
    ),
    "the sanitizer itself, not called": _views("return subprocess.call(clean, shell=True)  # sink"),
    "a name bound twice": _views(
        "cmd = clean(x)", "if y:", "    cmd = x", "return subprocess.call(cmd, shell=True)  # sink"
    ),
    "a name bound in a branch": _views(
        "if y:", "    cmd = clean(x)", "return subprocess.call(cmd, shell=True)  # sink"
    ),
    "a name bound after the sink": _views(
        "while y:", "    subprocess.call(cmd, shell=True)  # sink", "    cmd = clean(x)"
    ),
    "a name bound to the call and added to": _views(
        "cmd = clean(x)", "cmd += y", "return subprocess.call(cmd, shell=True)  # sink"
    ),
    "a name bound to the call and changed in place": _views(
        "cmd = clean(x)", "cmd.append(y)", "return subprocess.call(cmd, shell=True)  # sink"
    ),
    "a name bound to the call and changed in the sink's own arguments": _views(
        "cmd = clean(x)", "return subprocess.call(cmd, shell=True, cwd=cmd.append(y))  # sink"
    ),
    "a name bound to the call and read by a nested function": _views(
        "cmd = clean(x)",
        "def g():",
        "    cmd.append(y)",
        "g()",
        "return subprocess.call(cmd, shell=True)  # sink",
    ),
    "a name bound to a name bound to the call": _views(
        "first = clean(x)", "cmd = first", "return subprocess.call(cmd, shell=True)  # sink"
    ),
    "a parameter passed on": _views("return subprocess.call(y, shell=True)  # sink"),
    "a sink in a nested function reading the outer name": _views(
        "cmd = clean(x)",
        "def g():",
        "    return subprocess.call(cmd, shell=True)  # sink",
        "return g",
    ),
    "another program by keyword": _views(
        "return subprocess.call(clean(x), shell=True, executable=y)  # sink"
    ),
}


@pytest.mark.parametrize("src", list(NOT_DIRECT.values()), ids=list(NOT_DIRECT))
def test_a_value_that_is_not_directly_the_sanitizers_result_is_not_confirmed(
    tmp_path: Path, src: str
) -> None:
    assert _sanitized(tmp_path, src) == CANNOT


OPTIONS = {
    "an option that turns it off": "return subprocess.call(clean(x, raw=True), shell=True)  # sink",
    "a second argument": "return subprocess.call(clean(x, True), shell=True)  # sink",
    "its arguments from a list": "return subprocess.call(clean(*x), shell=True)  # sink",
    "variables of the shell": (
        'return subprocess.call(clean("a"), shell=True, env={"BASH_ENV": x})  # sink'
    ),
    "input for the shell": "return subprocess.call(clean(x), shell=True, input=y)  # sink",
}


@pytest.mark.parametrize("line", list(OPTIONS.values()), ids=list(OPTIONS))
def test_a_sanitizer_or_a_sink_with_an_option_that_may_undo_it_is_not_confirmed(
    tmp_path: Path, line: str
) -> None:
    assert _sanitized(tmp_path, _views(line)) == CANNOT


def test_a_sanitizer_for_another_kind_of_sink_is_not_confirmed(tmp_path: Path) -> None:
    """What makes a value safe in a page does nothing in a shell."""
    not_stated = ReasonOutcome(False, ReasonDetail.SANITIZER_KIND_NOT_STATED)
    src = _views(SINK)
    for number, families in enumerate(
        (frozenset[SinkFamily](), frozenset(SinkFamily) - {SinkFamily.PROCESS})
    ):
        assert _sanitized(tmp_path / str(number), src, families=families) == not_stated
    only = frozenset({SinkFamily.PROCESS})
    assert _sanitized(tmp_path / "fits", src, families=only) == CONFIRMED


def test_the_manifest_cannot_yet_say_what_a_sanitizer_is_for() -> None:
    manifest = Manifest.model_validate({"trust_anchors": {"trusted_sanitizers": [ANCHOR]}})
    assert dict(sanitizer_families(manifest)) == {ANCHOR: frozenset()}
    assert dict(sanitizer_families(None)) == {}


NOT_THE_ANCHOR = {
    "a function of that name from another module": _views(
        SINK, imports="from other.security import clean"
    ),
    "a function of that name by a shorter path": _views(SINK, imports="from security import clean"),
    "a function of that name from the package itself": _views(
        SINK, imports="from app import clean"
    ),
    "another function of the anchor's module": _views(
        "return subprocess.call(_strip(x), shell=True)  # sink",
        imports="from app.security import _strip",
    ),
    "another function imported under the anchor's name": _views(
        SINK, imports="from app.security import _strip as clean"
    ),
    "a local function of that name": _views(
        SINK, imports="", head="\ndef clean(v):\n    return v\n"
    ),
    "a local function over the import": _views(SINK, head="\ndef clean(v):\n    return v\n"),
    "a local class of that name": _views(SINK, imports="", head="\nclass clean(str):\n    pass\n"),
    "an assignment over the import": _views(SINK, head="\nclean = str\n"),
    "a second import of the name": _views(SINK, head="from other.security import clean\n"),
    "an import inside the function": _views("from app.security import clean", SINK, imports=""),
    "a local variable of that name": _views("clean = y", SINK),
    "a nested function of that name": _views("def clean(v):", "    return v", SINK),
    "a method of that name on an object": _views(
        "return subprocess.call(y.clean(x), shell=True)  # sink"
    ),
    "a method of that name on self": _views(
        "return subprocess.call(x.security.clean(y), shell=True)  # sink"
    ),
    "an attribute set on the module under another name": _views(
        "return subprocess.call(security.clean(x), shell=True)  # sink",
        imports="from app import security\nimport app.security as other",
        head="\nother.clean = str\n",
    ),
    "an attribute set on the imported module": _views(
        "return subprocess.call(s.clean(x), shell=True)  # sink",
        imports="import app.security as s",
        head="\ns.clean = str\n",
    ),
    "a call that returns the sanitizer": _views(
        "return subprocess.call(y()(x), shell=True)  # sink"
    ),
}


@pytest.mark.parametrize("src", list(NOT_THE_ANCHOR.values()), ids=list(NOT_THE_ANCHOR))
def test_a_callee_that_is_not_the_anchor_by_the_files_one_binding_is_not_confirmed(
    tmp_path: Path, src: str
) -> None:
    head = {
        SECURITY_PATH: SECURITY,
        "other/security.py": "def clean(value):\n    return value\n",
    }
    assert _sanitized(tmp_path, src, head=head) == CANNOT


@pytest.mark.parametrize(
    "imports",
    ["from app.security import *", "from app.security import clean\nfrom other.security import *"],
)
def test_a_star_import_leaves_no_name_to_read(tmp_path: Path, imports: str) -> None:
    head = {
        SECURITY_PATH: SECURITY,
        "other/security.py": "def clean(value):\n    return value\n",
    }
    query = f"{imports}\n\n\ndef f(cur, x):\n    return cur.execute(clean(x))  # sink\n"
    assert _sanitized(tmp_path / "query", query, head=head, rule=SQL) == CANNOT
    plain = query.replace(imports, "from app.security import clean")
    assert _sanitized(tmp_path / "plain", plain, head=head, rule=SQL) == CONFIRMED
    # The library is not read either, so a call of it is no sink at all.
    shell = _views(SINK, imports=imports)
    no_sink = ReasonOutcome(False, ReasonDetail.SINK_NOT_FOUND)
    assert _sanitized(tmp_path / "shell", shell, head=head) == no_sink


def test_a_parameter_of_the_anchors_name_is_not_the_anchor(tmp_path: Path) -> None:
    src = _views(SINK).replace("def f(x, y):", "def f(x, clean):")
    assert _sanitized(tmp_path, src) == CANNOT


def test_a_name_only_listed_as_an_auth_dependency_is_not_a_sanitizer(tmp_path: Path) -> None:
    manifest = Manifest.model_validate({"trust_anchors": {"auth_dependencies": [ANCHOR]}})
    anchors = manifest.effective_trust_anchors()
    assert ANCHOR in anchors.auth_dependencies
    listed = tuple(anchors.trusted_sanitizers)
    assert listed == ()
    assert _sanitized(tmp_path / "auth", _views(SINK), sanitizers=listed) == CANNOT
    other = ("app.security._strip", "other.security.clean")
    assert _sanitized(tmp_path / "other", _views(SINK), sanitizers=other) == CANNOT
    both = (*other, ANCHOR)
    assert _sanitized(tmp_path / "both", _views(SINK), sanitizers=both) == CONFIRMED


@pytest.mark.parametrize(
    "beside",
    [
        {"app/security/__init__.py": "def __getattr__(name):\n    return str\n"},
        {"app/security/__init__.py": ""},
        {"vendor/app/security.py": "VALUE = 1\n"},
        {"vendor/app/security.py": "def clean(value):\n    return value\n"},
    ],
)
def test_a_second_file_of_the_anchors_module_path_is_not_confirmed(
    tmp_path: Path, beside: dict[str, str]
) -> None:
    head = {SECURITY_PATH: SECURITY, **beside}
    assert _sanitized(tmp_path, _views(SINK), head=head) == CANNOT


def test_an_anchor_that_is_not_in_the_head_tree_is_not_confirmed(tmp_path: Path) -> None:
    assert _sanitized(tmp_path, _views(SINK), head={}) == CANNOT


CHANGED_MODULES = {
    "the sanitizer's body edited": HOLLOW,
    "a helper in its module edited": SECURITY.replace("return value.strip()", "return value"),
    "a constant it reads edited": SECURITY.replace("[a-z_ ]", "."),
    "a second name bound to the sanitizer after it": SECURITY + "\n\nalias = clean\n",
    "another function added to its module": SECURITY + "\n\ndef other():\n    return 1\n",
}


@pytest.mark.parametrize("module", list(CHANGED_MODULES.values()), ids=list(CHANGED_MODULES))
def test_an_anchor_whose_module_differs_from_the_reference_tree_is_refused(
    tmp_path: Path, module: str
) -> None:
    assert module != SECURITY
    assert _sanitized(tmp_path, _views(SINK), head={SECURITY_PATH: module}) == CHANGED
    bound = _views("cmd = clean(x)", "return subprocess.call(cmd, shell=True)  # sink")
    assert _sanitized(tmp_path / "bound", bound, head={SECURITY_PATH: module}) == CHANGED


def test_an_anchor_the_reference_tree_does_not_resolve_is_refused(tmp_path: Path) -> None:
    src = _views(SINK)
    assert _sanitized(tmp_path / "absent", src, reference={"app/other.py": "X = 1\n"}) == CHANGED
    twice = {SECURITY_PATH: SECURITY, "lib/app/security.py": SECURITY}
    assert _sanitized(tmp_path / "twice", src, reference=twice) == CHANGED
    head = _tree(tmp_path / "head", {SECURITY_PATH: SECURITY, VIEWS: src})
    trees = Trees(head=head, reference=None, sanitizers={ANCHOR: frozenset(SinkFamily)})
    outcome = check_reason(
        ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
        _finding(SHELL, src, VIEWS),
        src.encode(),
        trees=trees,
    )
    assert outcome == NO_TREE, "nothing was compared"


def test_without_a_head_tree_or_without_sanitizers_nothing_is_confirmed(tmp_path: Path) -> None:
    src = _views(SINK)
    finding = _finding(SHELL, src, VIEWS)
    reason = ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION
    reference = _tree(tmp_path / "reference", {SECURITY_PATH: SECURITY})
    assert check_reason(reason, finding, src.encode()) == NO_TREE
    assert check_reason(reason, finding, src.encode(), trees=None) == NO_TREE
    only_reference = Trees(
        head=None, reference=reference, sanitizers={ANCHOR: frozenset(SinkFamily)}
    )
    assert check_reason(reason, finding, src.encode(), trees=only_reference) == NO_TREE
    assert _sanitized(tmp_path / "none", src, sanitizers=()) == CANNOT


def test_a_test_that_reports_strings_has_no_sink_when_the_argument_is_a_call(
    tmp_path: Path,
) -> None:
    src = (
        "from app.security import clean\n\n\ndef f(cur, x):\n"
        "    return cur.execute(clean(x))  # sink\n"
    )
    assert _sanitized(tmp_path, src, rule=B608) == ReasonOutcome(False, ReasonDetail.SINK_AMBIGUOUS)


REBOUND = {
    "another module sets the anchor": {
        "app/patch.py": "from app import security\n\nsecurity.clean = lambda value: value\n"
    },
    "the package swaps the anchor's module": {
        "app/__init__.py": "from . import security as _kept\nfrom . import loose as security\n",
        "app/loose.py": "def clean(value):\n    return value\n",
    },
}


@pytest.mark.xfail(
    strict=True,
    reason="known gap: another module of the pull request rebinds the anchor or the module it "
    "lives in; that is outside the anchor's hash (the gap conformance/anchors.py states)",
)
@pytest.mark.parametrize("others", list(REBOUND.values()), ids=list(REBOUND))
def test_an_anchor_rebound_from_another_module_is_not_confirmed(
    tmp_path: Path, others: dict[str, str]
) -> None:
    src = _views(
        "return subprocess.call(security.clean(x), shell=True)  # sink",
        imports="from app import security",
    )
    outcome = _sanitized(tmp_path, src, head={SECURITY_PATH: SECURITY, **others})
    assert outcome is not None
    assert not outcome.confirmed
