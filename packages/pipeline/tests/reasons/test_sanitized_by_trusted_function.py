"""sanitized_by_trusted_function: the forms it confirms and its look-alikes (D-13)."""

from __future__ import annotations

from pathlib import Path

import pytest

from crossguard_contracts import Finding, LineRange, Manifest, ReasonCode, SinkKind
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


def test_the_manifest_says_what_a_sanitizer_is_for() -> None:
    anchors = {
        "trusted_sanitizers": [ANCHOR, "app.security.other"],
        "sanitizer_kinds": {ANCHOR: ["process", "path"]},
    }
    manifest = Manifest.model_validate({"trust_anchors": anchors})
    assert dict(sanitizer_families(manifest)) == {
        ANCHOR: frozenset({SinkFamily.PROCESS, SinkFamily.PATH}),
        "app.security.other": frozenset(),
    }
    assert dict(sanitizer_families(None)) == {}


def test_the_kinds_of_the_contract_and_the_sink_families_are_the_same_words() -> None:
    """Neither can grow alone: a family without a kind could never be stated,
    and a kind without a family would be one the manifest promises and no code reads."""
    assert {kind.value for kind in SinkKind} == {family.value for family in SinkFamily}


def test_two_names_of_one_definition_add_up(tmp_path: Path) -> None:
    process, path = frozenset({SinkFamily.PROCESS}), frozenset({SinkFamily.PATH})
    for number, kinds in enumerate(((process, path), (path, process))):
        names: dict[str, frozenset[SinkFamily]] = {
            ANCHOR: kinds[0],
            "security.clean": kinds[1],
        }
        head = _tree(tmp_path / f"h{number}", {SECURITY_PATH: SECURITY, VIEWS: _views(SINK)})
        reference = _tree(tmp_path / f"r{number}", {SECURITY_PATH: SECURITY})
        outcome = check_reason(
            ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
            _finding(SHELL, _views(SINK), VIEWS),
            _views(SINK).encode(),
            trees=Trees(head=head, reference=reference, sanitizers=names),
        )
        assert outcome == CONFIRMED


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


BASE = {"app/__init__.py": "", SECURITY_PATH: SECURITY, "app/models.py": "class User:\n    x = 1\n"}
PATTERNS = 'import re\n\nALLOWED = re.compile(r"^[a-z_ ]+$")\n'
SPLIT = SECURITY.replace(
    'import re\n\nALLOWED = re.compile(r"^[a-z_ ]+$")\n', "from app.patterns import ALLOWED\n"
)
RAW = "\n\nRAW = False\n\n\ndef allow_raw():\n    global RAW\n    RAW = True\n"
SWITCH = SECURITY + RAW
LISTED = SECURITY + "\n\nEXTRA = set()\n\n\ndef allow(value):\n    EXTRA.add(value)\n"
READS_ENV = SECURITY.replace("import re\n", "import os\nimport re\n").replace(
    "    value = _strip(value)\n", '    if os.environ.get("RAW"):\n        return value\n'
)
LOOSE = "def clean(value):\n    return value\n"
BY_MODULE = _views(
    "return subprocess.call(security.clean(x), shell=True)  # sink",
    imports="from app import security",
)

# For each case what the default branch has besides ``BASE``, what the pull request has besides
# that, and the file of the sink.
Case = tuple[dict[str, str], dict[str, str], str]
DISTURBED: dict[str, Case] = {
    "a module it imports is changed": (
        {SECURITY_PATH: SPLIT, "app/patterns.py": PATTERNS},
        {"app/patterns.py": PATTERNS.replace("[a-z_ ]", ".")},
        _views(SINK),
    ),
    "a module two imports away is changed": (
        {
            SECURITY_PATH: SPLIT,
            "app/patterns.py": "from lib.chars import ALLOWED\n",
            "lib/chars.py": PATTERNS,
        },
        {"lib/chars.py": PATTERNS.replace("[a-z_ ]", ".")},
        _views(SINK),
    ),
    "a module it imports is taken away": (
        {SECURITY_PATH: SPLIT, "app/patterns.py": PATTERNS, "app/patterns/__init__.py": ""},
        {"app/patterns/__init__.py": PATTERNS.replace("[a-z_ ]", ".")},
        _views(SINK),
    ),
    "its package hands it something else": (
        {
            SECURITY_PATH: SPLIT.replace("app.patterns", "app"),
            "app/__init__.py": "from app.patterns import ALLOWED\n",
            "app/patterns.py": PATTERNS,
        },
        {"app/patterns.py": PATTERNS.replace("[a-z_ ]", ".")},
        _views(SINK),
    ),
    "a new file stands in for a library it imports": (
        {},
        {"re.py": "def compile(pattern):\n    return ANY\n"},
        _views(SINK),
    ),
    "another file sets it": (
        {},
        {"app/a.py": "import app.security\napp.security.clean = str\n"},
        _views(SINK),
    ),
    "another file sets it under another name": (
        {},
        {"app/a.py": "from . import security as s\ns.clean = lambda value: value\n"},
        _views(SINK),
    ),
    "another file sets what it reads": (
        {},
        {"app/a.py": "from app import security\nsecurity.ALLOWED = ANY\n"},
        _views(SINK),
    ),
    "another file deletes a helper": (
        {},
        {"app/a.py": "from app import security\ndel security._strip\n"},
        _views(SINK),
    ),
    "another file sets an attribute of it": (
        {},
        {"app/a.py": "from app.security import clean\nclean.__code__ = f.__code__\n"},
        _views(SINK),
    ),
    "another file hands the module on": (
        {},
        {"app/a.py": "from app import security\nloosen(security)\n"},
        _views(SINK),
    ),
    "another file keeps the module under a name": (
        {},
        {"app/a.py": "from app import security\ns = security\ns.clean = str\n"},
        _views(SINK),
    ),
    "another file uses setattr": (
        {},
        {"app/a.py": "import app.models\nsetattr(find('app.security'), 'clean', str)\n"},
        _views(SINK),
    ),
    "another file goes through sys.modules": (
        {},
        {"app/a.py": "import sys\nsys.modules['app.security'] = ANY\n"},
        _views(SINK),
    ),
    "another file imports everything from it": (
        {},
        {"app/a.py": "from app.security import *\nALLOWED.x = 1\n"},
        _views(SINK),
    ),
    "another file cannot be read": ({}, {"app/a.py": "security = (\n"}, _views(SINK)),
    "the package swaps the module": (
        {},
        {"app/__init__.py": "from . import loose as security\n", "app/loose.py": LOOSE},
        BY_MODULE,
    ),
    "another file swaps the module of the package": (
        {},
        {
            "main.py": "import app\nimport app.loose\napp.security = app.loose\n",
            "app/loose.py": LOOSE,
        },
        BY_MODULE,
    ),
    "the file of the sink switches it off": (
        {SECURITY_PATH: SWITCH},
        {},
        _views("allow_raw()", SINK, imports="from app.security import allow_raw, clean"),
    ),
    "another file switches it off": (
        {SECURITY_PATH: SWITCH},
        {"app/a.py": "from app.security import allow_raw\nallow_raw()\n"},
        _views(SINK),
    ),
    "a function of its module adds to what it reads": (
        {SECURITY_PATH: LISTED},
        {"app/a.py": "from app.security import allow\nallow(';')\n"},
        _views(SINK),
    ),
    "another file adds to what it reads": (
        {SECURITY_PATH: LISTED},
        {"app/a.py": "from app.security import EXTRA\nEXTRA.add(';')\n"},
        _views(SINK),
    ),
    "the switch is in a module it imports": (
        {SECURITY_PATH: SPLIT, "app/patterns.py": PATTERNS + RAW},
        {"app/a.py": "from app.patterns import allow_raw\nallow_raw()\n"},
        _views(SINK),
    ),
    "another file sets a variable it reads": (
        {SECURITY_PATH: READS_ENV},
        {"app/a.py": "import os\nos.environ['RAW'] = '1'\n"},
        _views(SINK),
    ),
    "a function of its module adds to it under another name": (
        {SECURITY_PATH: LISTED.replace("EXTRA.add(value)", "extra = EXTRA\n    extra.add(value)")},
        {"app/a.py": "from app.security import allow\nallow(';')\n"},
        _views(SINK),
    ),
    "a function of its module changes a class": (
        {SECURITY_PATH: SECURITY + "\n\nclass C:\n    x = 0\n\n\ndef allow():\n    C.x = 1\n"},
        {"app/a.py": "from app.security import allow\nallow()\n"},
        _views(SINK),
    ),
    "a function of its module looks names up": (
        {SECURITY_PATH: SECURITY + "\n\ndef allow(k, v):\n    globals()[k] = v\n"},
        {"app/a.py": "from app.security import allow\nallow('ALLOWED', ANY)\n"},
        _views(SINK),
    ),
    "a function of its module changes what another holds": (
        {
            SECURITY_PATH: SECURITY
            + "\nfrom app.patterns import EXTRA\n\n\ndef allow(v):\n    EXTRA.add(v)\n",
            "app/patterns.py": "EXTRA = set()\n",
        },
        {"app/a.py": "from app.security import allow\nallow(';')\n"},
        _views(SINK),
    ),
    "a function of its module sets another module": (
        {
            SECURITY_PATH: SECURITY
            + "\nfrom app import patterns\n\n\ndef allow(v):\n    patterns.X = v\n",
            "app/patterns.py": "X = 1\n",
        },
        {"app/a.py": "from app.security import allow\nallow(';')\n"},
        _views(SINK),
    ),
    "another file sets a function of a library it uses": (
        {},
        {"app/a.py": "import re\nre.compile = ANY\n"},
        _views(SINK),
    ),
    "another file sets it by name": (
        {},
        {"app/a.py": "import re\nsetattr(re, 'compile', ANY)\n"},
        _views(SINK),
    ),
    "another file sets a builtin": (
        {},
        {"app/a.py": "import builtins\nbuiltins.ValueError = str\n"},
        _views(SINK),
    ),
    "it reads a file": (
        {SECURITY_PATH: SECURITY + "\nWORDS = open('words.txt').read()\n"},
        {},
        _views(SINK),
    ),
    "another file looks a root module up by one word": (
        {SECURITY_PATH: SPLIT.replace("app.patterns", "patterns"), "patterns.py": PATTERNS},
        {
            "app/a.py": "from importlib import import_module\n"
            "import_module('patterns').ALLOWED = ANY\n"
        },
        _views(SINK),
    ),
    "another file updates the variables it reads": (
        {SECURITY_PATH: READS_ENV},
        {"app/a.py": "from os import environ\nenviron.update(RAW='1')\n"},
        _views(SINK),
    ),
    "a module it imports cannot be read": (
        {SECURITY_PATH: SPLIT, "app/patterns.py": "ALLOWED = (\n"},
        {},
        _views(SINK),
    ),
    "another file sets what it reads of its package": (
        {
            "app/__init__.py": "LEVEL = 1\n",
            SECURITY_PATH: SECURITY.replace("import re\n", "import re\n\nimport app\n"),
        },
        {"app/a.py": "import app\napp.LEVEL = 0\n"},
        _views(SINK),
    ),
    "another file hands its package on": (
        {},
        {"app/a.py": "import app\nloosen(app)\nX = 'security'\n"},
        _views(SINK),
    ),
    "another file hands on what it reads": (
        {},
        {"app/a.py": "from app.security import ALLOWED\nloosen(ALLOWED)\n"},
        _views(SINK),
    ),
}


def _project(tmp_path: Path, case: Case) -> ReasonOutcome | None:
    known, changed, src = case
    before = {**BASE, **known}
    return _sanitized(tmp_path, src, head={**before, **changed}, reference=before)


@pytest.mark.parametrize("name", list(DISTURBED))
def test_a_pull_request_that_may_disturb_the_sanitizer_gets_no_confirmation(
    tmp_path: Path, name: str
) -> None:
    outcome = _project(tmp_path, DISTURBED[name])
    assert outcome in (CANNOT, CHANGED)


LEFT_ALONE: dict[str, Case] = {
    "nothing else changed": ({}, {}, _views(SINK)),
    "other files changed": (
        {"app/__init__.py": "from app import models\n"},
        {
            "app/models.py": "class User:\n    x = 2\n",
            "app/new.py": "import os\nimport re\n\nX = os.environ\n",
        },
        _views(SINK),
    ),
    "another file calls it": (
        {},
        {"app/a.py": "from app.security import clean\n\n\ndef g(v):\n    return clean(v)\n"},
        _views(SINK),
    ),
    "another file calls a function beside it": (
        {},
        {"app/a.py": "from app import security\n\n\ndef g(v):\n    return security._strip(v)\n"},
        _views(SINK),
    ),
    "a module it imports is the same": (
        {SECURITY_PATH: SPLIT, "app/patterns.py": PATTERNS},
        {"app/patterns.py": "# a note\n" + PATTERNS},
        _views(SINK),
    ),
    "its package imports the file of the sink": (
        {
            "app/__init__.py": "from app import views\n",
            SECURITY_PATH: SPLIT,
            "app/patterns.py": PATTERNS,
        },
        {},
        _views(SINK),
    ),
    "a switch nobody new touches": ({SECURITY_PATH: SWITCH}, {}, _views(SINK)),
    "a switch, and another file calls the sanitizer": (
        {SECURITY_PATH: SWITCH},
        {"app/a.py": "from app.security import clean\n\n\ndef g(v):\n    return clean(v)\n"},
        _views(SINK),
    ),
    "a file of the package uses another part of it": (
        {},
        {
            "app/a.py": "import app.models\nfrom app import models\n"
            "models.User.x = 2\napp.models.User.x = 3\n"
        },
        _views(SINK),
    ),
    "another file uses what its package holds": (
        {"app/__init__.py": "db = make()\n"},
        {"app/a.py": "from app import db\n\nWORD = 'a security word'\ndb.session.add(WORD)\n"},
        _views(SINK),
    ),
    "another file uses the same library": (
        {},
        {"app/a.py": "import re\nWORD = re.compile('a')\nre.purge()\n"},
        _views(SINK),
    ),
    "a word like its name in another file": (
        {},
        {
            "app/a.py": '"""See app.security."""\nsecurity = {"security": 1}\n\n\n'
            "def clean(rows):\n    rows.x = 1\n    return rows\n"
        },
        _views(SINK),
    ),
    "a file the pull request did not touch rebinds": (
        {"app/a.py": "from app import security\nsecurity.LEVEL = 1\n"},
        {},
        _views(SINK),
    ),
}


@pytest.mark.parametrize("name", list(LEFT_ALONE))
def test_a_pull_request_that_leaves_the_sanitizer_alone_is_confirmed(
    tmp_path: Path, name: str
) -> None:
    assert _project(tmp_path, LEFT_ALONE[name]) == CONFIRMED


@pytest.mark.parametrize(
    "beside",
    [
        "app/security.abi3.so",
        "app/security.cpython-312-darwin.so",
        "app/security.pyd",
        "re.abi3.so",
    ],
)
def test_a_compiled_module_of_the_same_name_would_be_loaded_first(
    tmp_path: Path, beside: str
) -> None:
    for side in ("head", "reference"):
        (tmp_path / side / "app").mkdir(parents=True)
    (tmp_path / "head" / beside).write_bytes(b"x")
    assert _project(tmp_path, LEFT_ALONE["nothing else changed"]) == CHANGED
    # One the default branch has as well is its own.
    (tmp_path / "reference" / beside).write_bytes(b"x")
    assert _project(tmp_path, LEFT_ALONE["nothing else changed"]) == CONFIRMED


def test_a_link_that_stands_in_for_its_package_is_seen(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "__init__.py").write_text(LOOSE, encoding="utf-8")
    (tmp_path / "head" / "app").mkdir(parents=True)
    (tmp_path / "head" / "app" / "security").symlink_to(tmp_path / "elsewhere")
    assert _project(tmp_path, LEFT_ALONE["nothing else changed"]) == CHANGED


@pytest.mark.xfail(
    strict=True,
    reason="known gap: a file of the pull request that reaches the sanitizer without naming its "
    "module in one piece, or any object it is given, is not seen",
)
def test_a_rebinding_that_spells_no_name_is_not_confirmed(tmp_path: Path) -> None:
    hidden = "import sys\nsetattr(sys.modules['app.secu' + 'rity'], 'cle' + 'an', str)\n"
    outcome = _project(tmp_path, ({}, {"app/a.py": hidden}, _views(SINK)))
    assert outcome is not None and not outcome.confirmed
