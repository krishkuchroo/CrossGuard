"""The sink of a scanner finding (D-12): which call a rule reports, which of its
arguments is checked, and the one such call on the finding's own lines.

Anchors. The tool, rule id, CWE and lines are the scanner finding's, written by
the scan stage from the tool's output. ``SINK_TABLE`` is a constant of this
package. The head file is the pull request's: it is parsed with ``ast`` and
never imported or run, and it decides only what can be shown about the call
that is there. Nothing a model wrote is a parameter of anything in this module;
the place a verdict cites is never used.

One sink or none. Besides the callees a row names, a rule may report other
calls (a pattern with a wildcard function, another entry of the same Bandit
test, a name a scanner follows through an import this module does not read).
Every call on the lines that the rule may have reported counts
(``ModuleNames.may_be``); with more than one the answer is ``sink-ambiguous``,
so a second call in a confirmed form cannot stand in for the reported one.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from crossguard_contracts import (
    DEFAULT_SEVERITY_MAP,
    CweCategory,
    Finding,
    FindingClass,
    FindingKind,
)

from ..analysis.imports import package_of
from ..conformance.pytree import STAR, BindingKind, bindings_of, import_targets, scope_bindings
from ..scanning.model import Scanner
from .bindings import (
    NESTED_SCOPE,
    FunctionNode,
    LocalNames,
    assigned,
    bound_names,
    renamed_in_a_class,
    root_name,
)
from .outcome import ReasonDetail


class SinkFamily(StrEnum):
    SQL = "sql"
    PROCESS = "process"
    DESERIALISATION = "deserialisation"
    YAML = "yaml"
    CODE_EVAL = "code_eval"
    PATH = "path"
    URL = "url"


ENDING_WORDS: Final = frozenset(
    {
        # a local variable, from outside the function's statements
        *("f_locals", "f_globals", "_getframe", "_current_frames", "currentframe"),
        *("cell_contents", "settrace", "setprofile", "get_referents", "ctypes"),
        # what a name stands for, without a statement that binds it
        *("modules", "locals", "vars", "globals", "setattr", "delattr", "getattr", "__dict__"),
        *("attrgetter", "resolve_name", "locate", "get_objects", "__defaults__", "__kwdefaults__"),
        *("__setattr__", "__getattr__", "__getattribute__", "__code__", "__globals__"),
        *("__annotations__", "get_type_hints", "get_annotations", "__class_getitem__"),
        *("builtins", "__builtins__", "__import__", "import_module", "reload", "patch"),
    }
)
"""A file that mentions one of these words gets no confirmation at all: what the
other rules of this package read there may not be what runs. A mention is a
name, an attribute, also one a class pattern reads, an imported name, the name
of an argument or a word inside a string. A string that is a statement of its
own, such as a docstring, is none unless the file reads docstrings
(``_READS_DOCSTRINGS``), and neither is ``getattr`` with a literal name, which
is a string and read as one."""

ENVIRONMENT_WORDS: Final = frozenset({"environ", "environb", "putenv"})
"""Words that change which program a name finds, what a program reads and which
proxy a request goes through."""

ENVIRONMENT_FAMILIES: Final = frozenset({SinkFamily.PROCESS, SinkFamily.URL})
"""The families at which ``ENVIRONMENT_WORDS`` end the confirmation."""

_READS_DOCSTRINGS: Final = frozenset({"__doc__", "getdoc"})

_READS_ANNOTATIONS: Final = frozenset(
    {"annotation", "return_annotation", "getfullargspec", "fields", "__dataclass_fields__"}
)
"""Words through which the type an annotation names is handed on."""

_NAMES_A_TYPE: Final = (
    *(ast.Name, ast.Attribute, ast.Constant, ast.Subscript, ast.Tuple, ast.List),
    *(ast.BinOp, ast.BitOr, ast.expr_context),
)

_WORD: Final = re.compile(r"[A-Za-z_]\w*")

_READS_ALL: Final = frozenset({"locals", "vars", "globals", "eval", "exec", "dir"})
"""Names through which a function's variables are read without their names."""


class CalleeKind(StrEnum):
    LIBRARY = "library"
    """A function of a library, by its dotted name (``subprocess.run``)."""
    BUILTIN = "builtin"
    """A builtin, by its bare name (``eval``)."""
    METHOD = "method"
    """A method of any object, by its attribute name (``execute``)."""


class RowSource(StrEnum):
    """What a row of the table was written from."""

    RECORDED = "recorded"
    """A recording of the pinned tool holds the rule on such a call."""
    RULE_FILE = "rule-file"
    """The package's own Semgrep rule file; no recording holds the rule."""
    RULE_SET = "rule-set"
    """Bandit's published test ids and CWEs for the pinned version; no recording."""


@dataclass(frozen=True)
class Callee:
    """One callee a rule reports and where its sink argument is."""

    kind: CalleeKind
    name: str
    position: int = 0
    keyword: str | None = None


@dataclass(frozen=True)
class SinkRow:
    """What one rule of one tool reports.

    ``also`` lists dotted names the rule may report besides ``callees``: a
    call at or under one of them is never the sink and makes it ambiguous.
    ``any_call`` is for a test that reports a string, not a call: the string
    may sit in any call on the lines or in none, so the sink must be the only
    call on the lines and hold every string literal that is on them.
    """

    family: SinkFamily
    categories: frozenset[CweCategory]
    callees: tuple[Callee, ...]
    source: RowSource
    also: tuple[str, ...] = ()
    any_call: bool = False


def _library(name: str, position: int = 0, keyword: str | None = None) -> Callee:
    return Callee(CalleeKind.LIBRARY, name, position, keyword)


SUBPROCESS_CALLEES: Final = tuple(
    _library(f"subprocess.{name}", keyword="args")
    for name in ("run", "call", "check_call", "check_output", "Popen")
)
_OS_SHELL: Final = (
    _library("os.system", keyword="command"),
    _library("os.popen", keyword="cmd"),
)
_EXECUTE: Final = (Callee(CalleeKind.METHOD, "execute"),)
_EVAL: Final = Callee(CalleeKind.BUILTIN, "eval")
_EXEC: Final = Callee(CalleeKind.BUILTIN, "exec")
_YAML_LOAD: Final = _library("yaml.load", keyword="stream")
_URLOPEN: Final = _library("urllib.request.urlopen", keyword="url")
_HTTP_LIBRARIES: Final = ("requests", "httpx")
_HTTP: Final = (
    *(
        _library(f"{library}.{verb}", keyword="url")
        for library in _HTTP_LIBRARIES
        for verb in ("get", "post", "put", "patch", "delete", "head", "options")
    ),
    *(_library(f"{library}.request", 1, "url") for library in _HTTP_LIBRARIES),
)

_INJECTION: Final = frozenset({CweCategory.INJECTION})
_EXECUTION: Final = frozenset({CweCategory.COMMAND_OR_CODE_EXECUTION})
_DESERIALISATION: Final = frozenset({CweCategory.DESERIALISATION})
_SHELL_MODULES: Final = ("subprocess", "os", "popen2", "commands")
_SEMGREP: Final = Scanner.SEMGREP.value
_BANDIT: Final = Scanner.BANDIT.value

SINK_TABLE: Final[Mapping[tuple[str, str], SinkRow]] = MappingProxyType(
    {
        (_SEMGREP, "crossguard.python.sql-string-build"): SinkRow(
            SinkFamily.SQL, _INJECTION, _EXECUTE, RowSource.RULE_FILE
        ),
        (_SEMGREP, "crossguard.python.subprocess-shell"): SinkRow(
            SinkFamily.PROCESS,
            _EXECUTION,
            (*SUBPROCESS_CALLEES, *_OS_SHELL),
            RowSource.RECORDED,
            also=("subprocess",),
        ),
        (_SEMGREP, "crossguard.python.pickle-deserialisation"): SinkRow(
            SinkFamily.DESERIALISATION,
            _DESERIALISATION,
            (
                _library("pickle.loads"),
                _library("pickle.load"),
                _library("marshal.loads"),
                _library("dill.loads"),
            ),
            RowSource.RECORDED,
        ),
        (_SEMGREP, "crossguard.python.yaml-load"): SinkRow(
            SinkFamily.YAML,
            _DESERIALISATION,
            (_YAML_LOAD, _library("yaml.unsafe_load", keyword="stream")),
            RowSource.RECORDED,
        ),
        (_SEMGREP, "crossguard.python.eval-exec"): SinkRow(
            SinkFamily.CODE_EVAL,
            _EXECUTION,
            (_EVAL, _EXEC),
            RowSource.RECORDED,
            also=("builtins.eval", "builtins.exec"),
        ),
        (_SEMGREP, "crossguard.python.path-traversal"): SinkRow(
            SinkFamily.PATH,
            frozenset({CweCategory.PATH_TRAVERSAL}),
            (
                Callee(CalleeKind.BUILTIN, "open", keyword="file"),
                _library("flask.send_file", keyword="path_or_file"),
            ),
            RowSource.RULE_FILE,
            also=("send_file",),
        ),
        (_SEMGREP, "crossguard.python.ssrf"): SinkRow(
            SinkFamily.URL,
            frozenset({CweCategory.SSRF}),
            (*_HTTP, _URLOPEN),
            RowSource.RULE_FILE,
            also=_HTTP_LIBRARIES,
        ),
        (_BANDIT, "B301"): SinkRow(
            SinkFamily.DESERIALISATION,
            _DESERIALISATION,
            (
                _library("pickle.loads"),
                _library("pickle.load"),
                _library("dill.loads"),
                _library("dill.load"),
            ),
            RowSource.RECORDED,
            also=("pickle", "dill", "shelve", "jsonpickle", "pandas"),
        ),
        (_BANDIT, "B302"): SinkRow(
            SinkFamily.DESERIALISATION,
            _DESERIALISATION,
            (_library("marshal.loads"), _library("marshal.load")),
            RowSource.RULE_SET,
            also=("marshal",),
        ),
        (_BANDIT, "B307"): SinkRow(
            SinkFamily.CODE_EVAL,
            _EXECUTION,
            (_EVAL,),
            RowSource.RECORDED,
            also=("builtins.eval",),
        ),
        (_BANDIT, "B102"): SinkRow(
            SinkFamily.CODE_EVAL,
            _EXECUTION,
            (_EXEC,),
            RowSource.RULE_SET,
            also=("builtins.exec",),
        ),
        (_BANDIT, "B506"): SinkRow(
            SinkFamily.YAML,
            frozenset({CweCategory.OTHER}),
            (_YAML_LOAD,),
            RowSource.RECORDED,
            also=("yaml",),
        ),
        (_BANDIT, "B602"): SinkRow(
            SinkFamily.PROCESS,
            _EXECUTION,
            SUBPROCESS_CALLEES,
            RowSource.RECORDED,
            also=("subprocess",),
        ),
        (_BANDIT, "B603"): SinkRow(
            SinkFamily.PROCESS,
            _EXECUTION,
            SUBPROCESS_CALLEES,
            RowSource.RECORDED,
            also=("subprocess",),
        ),
        (_BANDIT, "B607"): SinkRow(
            SinkFamily.PROCESS,
            _EXECUTION,
            SUBPROCESS_CALLEES,
            RowSource.RULE_SET,
            also=_SHELL_MODULES,
        ),
        (_BANDIT, "B605"): SinkRow(
            SinkFamily.PROCESS, _EXECUTION, _OS_SHELL, RowSource.RULE_SET, also=_SHELL_MODULES
        ),
        (_BANDIT, "B608"): SinkRow(
            SinkFamily.SQL, _INJECTION, _EXECUTE, RowSource.RULE_SET, any_call=True
        ),
        (_BANDIT, "B310"): SinkRow(
            SinkFamily.URL,
            frozenset({CweCategory.PATH_TRAVERSAL}),
            (_URLOPEN,),
            RowSource.RULE_SET,
            also=("urllib", "urllib2", "six"),
        ),
    }
)
"""The rules whose sink this package can find, by tool and rule id as the tool
prints it: seven rules of the package's Semgrep rule file and eleven Bandit
tests that name a call.

Nine rows are backed by a recording of the pinned tools. Three Semgrep rows are
written from the rule file alone. Six Bandit rows (``RowSource.RULE_SET``) are
written from Bandit's published test ids and CWEs for the pinned version, and no
recording holds them. A finding whose CWE category is not one its row expects
is treated as a rule the table does not know, and a callee the pinned tool does
not report is never found on a finding's lines; so a row that is wrong for the
pinned version gives cannot-confirm. A rule of a repository's own Semgrep file
has no row, nor have Bandit tests that name no single callee (``B403``,
``B404``, ``B105``, ``B604``, ``B606``, ``B609``), nor the package's own rules
for a function that is handed on (``loader-as-value``, ``runner-as-value``) and
for the shell of asyncio (``async-shell``).
"""

_CATEGORIES: Final = {
    rule.cwe: rule.category
    for rule in DEFAULT_SEVERITY_MAP.rules
    if rule.finding_class is FindingClass.SAST
}


def cwe_category(cwe: str | None) -> CweCategory:
    """The category of the contract's severity rule for ``cwe`` and class
    ``sast``; ``other`` when the map has none."""
    if cwe is None:
        return CweCategory.OTHER
    return _CATEGORIES.get(cwe, CweCategory.OTHER)


def row_for(finding: Finding) -> SinkRow | None:
    """The table's row for a scanner finding; None for any other kind or class
    of finding, a tool and rule id without a row, and a CWE whose category the
    row does not expect.

    Anchor: every field read is written by the scan stage from the tool's
    output and the contract's severity map; none comes from a verdict."""
    if finding.kind is not FindingKind.SCANNER_FINDING:
        return None
    if finding.finding_class is not FindingClass.SAST:
        return None
    row = SINK_TABLE.get((finding.tool, finding.rule_id))
    if row is None or cwe_category(finding.cwe) not in row.categories:
        return None
    return row


def chain_of(expr: ast.expr) -> tuple[str, ...] | None:
    """``("a", "b", "c")`` for the expression ``a.b.c``; None when it does not
    start from a plain name."""
    parts: list[str] = []
    node = expr
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    parts.reverse()
    return tuple(parts)


@dataclass(frozen=True)
class Imported:
    """The dotted name an expression, or a name an import binds, stands for;
    ``relative`` when that import starts with a dot."""

    name: str
    relative: bool


class ModuleNames:
    """What the names of one parsed file stand for. This is the only way this
    package decides what a call is.

    A root name is a library's (``library``) only when every binding of it in
    the whole file is an import of one and the same absolute target, wherever
    the import stands, and no star import occurs anywhere in the file: in each
    place the name then is that library or is not bound at all. The library
    must also be left as it ships (``intact``). The dotted
    name is that target followed by the attribute chain: ``sp.run`` is
    ``subprocess.run`` after ``import subprocess as sp``. A name that may be a
    trust anchor's (``imported``) is held to more: one binding in the file, by
    an import directly in the module body. A builtin is read only when the
    whole file binds its name nowhere and has no star import. Bindings are
    counted over every scope of the file (``bound_names``), which is stricter
    than Python's scoping: a local function, class, variable or parameter of the same name
    anywhere would otherwise be taken for the library.

    Gap, with a strict expected-fail test: another module that assigns into
    this one or into the library is not seen.
    """

    def __init__(self, module: ast.Module, file: str) -> None:
        package = package_of(file)
        self.file = file
        self.star = False
        self.counts: dict[str, int] = {}
        self.parents: dict[ast.AST, ast.AST] = {}
        self.calls: list[ast.Call] = []
        self.words: set[str] = set()
        """Every mention in the file (``ENDING_WORDS`` says what one is)."""
        self.uncalled: set[str] = set()
        """The mentions but for ``name`` in a plain call ``x.name(...)``."""
        self._annotations: set[ast.AST] = set()
        """The nodes of annotations that only name types."""
        self.stored: set[str] = set()
        """The attributes the file stores into, whatever object they are of."""
        self._looked_up: set[str] = set()
        """The attributes read from an object: ``x.name``, ``getattr(x, "name")``
        and the names in a class pattern."""
        self._loads: list[ast.Name] = []
        self._methods: dict[str, set[str]] = {}
        """For a name bound to an attribute (``run = cur.execute``), the attribute."""
        self._intact: dict[str, bool] = {}
        self._imports: dict[str, list[Imported]] = {}
        self._body = scope_bindings(module.body, package=package)
        docstrings: list[str] = []
        stack: list[ast.AST] = [module]
        while stack:
            node = stack.pop()
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
                stack.append(child)
            if isinstance(node, ast.Call):
                self.calls.append(node)
            elif isinstance(node, ast.Import | ast.ImportFrom):
                relative = isinstance(node, ast.ImportFrom) and node.level > 0
                for name, target in import_targets(node, package):
                    if name == STAR:
                        self.star = True
                    else:
                        self._imports.setdefault(name, []).append(Imported(target, relative))
                    self._mention(*target.split("."))
            elif isinstance(node, ast.Name):
                if not self._reads_a_literal_name(node):
                    self._mention(node.id)
                if isinstance(node.ctx, ast.Load):
                    self._loads.append(node)
            elif isinstance(node, ast.Attribute):
                parent = self.parents[node]
                self.words.add(node.attr)
                self._looked_up.add(node.attr)
                if not isinstance(parent, ast.Call) or parent.func is not node:
                    self._mention(node.attr)
                if not isinstance(node.ctx, ast.Load):
                    self.stored.add(node.attr)
            elif isinstance(node, ast.Constant):
                if isinstance(node.value, str | bytes):
                    text = node.value if isinstance(node.value, str) else str(node.value)
                    if isinstance(self.parents[node], ast.Expr):
                        docstrings.append(text)
                    else:
                        self._mention(*_WORD.findall(text))
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                self._mention(node.name)
                if not isinstance(node, ast.ClassDef):
                    self._note_annotation(node.returns)
            elif isinstance(node, ast.arg):
                self._note_annotation(node.annotation)
            elif isinstance(node, ast.MatchClass):
                self._mention(*node.kwd_attrs)
                self._looked_up.update(node.kwd_attrs)
            elif isinstance(node, ast.keyword):
                self._mention(node.arg or "")
            else:
                if isinstance(node, ast.AnnAssign):
                    self._note_annotation(node.annotation)
                found = assigned(node)
                if found is not None and isinstance(found[1], ast.Attribute):
                    self._methods.setdefault(found[0], set()).add(found[1].attr)
            for name in bound_names(node):
                self.counts[name] = self.counts.get(name, 0) + 1
        if self.words & _READS_DOCSTRINGS:
            self._mention(*(word for text in docstrings for word in _WORD.findall(text)))

    def _mention(self, *words: str) -> None:
        self.words.update(words)
        self.uncalled.update(words)

    def _reads_a_literal_name(self, node: ast.Name) -> bool:
        """Whether ``node`` is the callee of ``getattr(x, "name")``. The name
        is then kept as an attribute the file reads."""
        call = self.parents[node]
        if node.id != "getattr" or not isinstance(call, ast.Call) or call.func is not node:
            return False
        if len(call.args) < 2 or isinstance(call.args[0], ast.Starred):
            return False
        name = call.args[1]
        if not isinstance(name, ast.Constant):
            return False
        self._looked_up.add(str(name.value))
        return True

    def _note_annotation(self, annotation: ast.expr | None) -> None:
        """Keep the nodes of an annotation that names types and does nothing:
        names, attributes, literals, ``X[Y]`` and ``X | Y``. ``Y`` is handed to
        ``X``, which may be a class of the file, so its nodes are not kept."""
        nodes = [] if annotation is None else list(ast.walk(annotation))
        if all(isinstance(node, _NAMES_A_TYPE) for node in nodes):
            self._annotations.update(nodes)
            for node in nodes:
                if isinstance(node, ast.Subscript):
                    self._annotations.difference_update(ast.walk(node.slice))

    def imported(self, expr: ast.expr) -> Imported | None:
        """The dotted name of ``expr`` through the file's one import of its root
        name; None when the root is not bound exactly once in the whole file
        by an import directly in the module body."""
        chain = chain_of(expr)
        if chain is None or self.star:
            return None
        root = chain[0]
        if renamed_in_a_class(root) or self.counts.get(root, 0) != 1:
            return None
        found = bindings_of(self._body, root)
        if len(found) != 1:
            return None
        binding = found[0]
        if binding.kind is not BindingKind.IMPORT or not binding.target:
            return None
        relative = isinstance(binding.node, ast.ImportFrom) and binding.node.level > 0
        return Imported(".".join((binding.target, *chain[1:])), relative)

    def library(self, expr: ast.expr) -> str | None:
        """The dotted name of ``expr`` in a library, or None.

        Every binding of the root name in the file, in any scope, is an import,
        and all of them name one target: ``import a.b`` and ``import a.c`` both
        bind ``a`` to the package ``a``. A second binding of any other kind, an
        import of another target, a relative import, which names a module of
        the checkout, and a star import give None. So does a library the file
        may change (``intact``)."""
        chain = chain_of(expr)
        if chain is None or self.star or renamed_in_a_class(chain[0]):
            return None
        found = self._imports.get(chain[0], [])
        if len(found) != self.counts.get(chain[0], 0) or len(set(found)) != 1:
            return None
        name = ".".join((found[0].name, *chain[1:]))
        return None if found[0].relative or not self.intact(name) else name

    def intact(self, name: str) -> bool:
        """Whether nothing in the file may change the package the dotted
        ``name`` is in: ``s.run = f`` after ``import subprocess as s`` changes
        ``subprocess.run`` too.

        Every name that any import of the file binds to something of the
        package is used in no other way than these: it is called, handed to a
        call of the same package, or caught. Stored into, assigned,
        subclassed, returned or handed on, the package could be changed. An
        annotation that names a type is no use, unless it stands in a subscript
        or the file reads annotations. No attribute the file looks up and
        no import below another module has the package's own name, as in
        ``asyncio.subprocess``, which is another way to reach it. And nothing
        in the file stores an attribute with the name of the function itself,
        on whatever object.
        """
        package, _, function = name.partition(".")
        if function.rpartition(".")[2] in self.stored:
            return False
        if package not in self._intact:
            self._intact[package] = self._left_alone(package)
        return self._intact[package]

    def _left_alone(self, package: str) -> bool:
        ours = {
            bound
            for bound, imports in self._imports.items()
            if any(imported.name.split(".")[0] == package for imported in imports)
        }
        if package in self._looked_up:
            return False
        targets = (imported.name for imports in self._imports.values() for imported in imports)
        if any(package in target.split(".")[1:] for target in targets):
            return False
        no_use = set[ast.AST]() if self.words & _READS_ANNOTATIONS else self._annotations
        loads = (load for load in self._loads if load.id in ours and load not in no_use)
        return all(self._used_plainly(load, ours) for load in loads)

    def _used_plainly(self, load: ast.Name, ours: set[str]) -> bool:
        node: ast.AST = load
        while isinstance(above := self.parents[node], ast.Attribute):
            if above.attr.startswith("__"):
                return False
            node = above
        parent = self.parents[node]
        if isinstance(parent, ast.keyword):
            node, parent = parent, self.parents[parent]
        if isinstance(parent, ast.Call):
            return parent.func is node or root_name(parent.func) in ours
        if isinstance(parent, ast.Tuple):
            parent = self.parents[parent]
        return isinstance(parent, ast.ExceptHandler)

    def defined_once(self, name: str) -> bool:
        """Whether the whole file binds ``name`` exactly once, by a ``def`` or
        ``class`` directly in the module body."""
        if self.star or renamed_in_a_class(name) or self.counts.get(name, 0) != 1:
            return False
        found = bindings_of(self._body, name)
        return len(found) == 1 and found[0].kind is BindingKind.DEFINITION

    def builtin(self, expr: ast.expr, name: str) -> bool:
        if not isinstance(expr, ast.Name) or expr.id != name:
            return False
        return not self.star and self.counts.get(name, 0) == 0

    def callee(self, call: ast.Call, row: SinkRow) -> Callee | None:
        """The callee of ``row`` that ``call`` calls, by the rules above."""
        func = call.func
        for callee in row.callees:
            if callee.kind is CalleeKind.METHOD:
                if isinstance(func, ast.Attribute) and func.attr == callee.name:
                    return callee
            elif callee.kind is CalleeKind.BUILTIN:
                if self.builtin(func, callee.name):
                    return callee
            elif self.library(func) == callee.name:
                return callee
        return None

    def may_be(self, call: ast.Call, row: SinkRow) -> bool:
        """Whether the rule of ``row`` may have reported ``call``. Wider than
        ``callee`` on purpose: the callee as it is spelled, and as any import
        of its root name anywhere in the file would make it, is compared with
        the row's callees and with the names in ``row.also`` and everything
        under them. For a method, a bare name counts as well when it is the
        method's, or bound to it. A scanner matches a call by its spelling and by the
        imports it follows, whatever else the file binds the name to."""
        if row.any_call:
            return True
        func = call.func
        methods = {c.name for c in row.callees if c.kind is CalleeKind.METHOD}
        if isinstance(func, ast.Attribute) and func.attr in methods:
            return True
        chain = chain_of(func)
        if chain is None:
            return False
        spelled = [".".join(chain)]
        found = self._imports.get(chain[0], ())
        spelled.extend(".".join((target.name, *chain[1:])) for target in found)
        if any(name.rsplit(".", 1)[-1] in methods for name in spelled):
            return True
        if len(chain) == 1 and self._methods.get(chain[0], set()) & methods:
            return True
        watched = [c.name for c in row.callees if c.kind is not CalleeKind.METHOD]
        watched.extend(row.also)
        return any(name == w or name.startswith(w + ".") for name in spelled for w in watched)


@dataclass(frozen=True)
class Sink:
    """The one call a finding's rule reported on the finding's lines."""

    call: ast.Call
    argument: ast.expr
    """The whole sink argument, as the row's callee places it."""
    family: SinkFamily
    callee: Callee
    function: FunctionNode | None
    """The innermost function definition around the call; None at module level."""
    direct: bool
    """Whether the call sits in that function's own scope: in its body and not
    inside a nested function, ``lambda``, class body or comprehension."""
    statement: ast.stmt | None
    """The statement of the function's body that holds the call, when ``direct``."""
    parents: tuple[ast.AST, ...]
    """From the module down to the node that holds the call."""
    names: ModuleNames
    followed: bool = False
    """The rule reported a string, and the call was found by following the
    name the string is bound to (``_followed``)."""


def _argument(call: ast.Call, callee: Callee) -> ast.expr | None:
    """The sink argument, given exactly once by position or by its keyword.
    None when a ``**`` argument may carry it, when a starred argument sits at
    or before its position, and when it is given both ways or not at all."""
    if any(keyword.arg is None for keyword in call.keywords):
        return None
    upto = call.args[: callee.position + 1]
    if any(isinstance(arg, ast.Starred) for arg in upto):
        return None
    named = [k.value for k in call.keywords if callee.keyword and k.arg == callee.keyword]
    if len(upto) > callee.position:
        return None if named else upto[callee.position]
    return named[0] if len(named) == 1 else None


def _placed(
    names: ModuleNames, call: ast.Call, argument: ast.expr, row: SinkRow, callee: Callee
) -> Sink:
    parents: list[ast.AST] = []
    node: ast.AST = call
    while node in names.parents:
        node = names.parents[node]
        parents.append(node)
    parents.reverse()
    function: FunctionNode | None = None
    below: list[ast.AST] = []
    for index, parent in enumerate(parents):
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
            function, below = parent, parents[index + 1 :]
    statement: ast.stmt | None = None
    if function is not None and not any(isinstance(n, NESTED_SCOPE) for n in below):
        first = below[0] if below else None
        if isinstance(first, ast.stmt) and any(first is s for s in function.body):
            statement = first
    return Sink(
        call=call,
        argument=argument,
        family=row.family,
        callee=callee,
        function=function,
        direct=statement is not None,
        statement=statement,
        parents=tuple(parents),
        names=names,
    )


def _on(node: ast.expr | ast.stmt, lines: tuple[int, int]) -> bool:
    first, last = lines
    return node.lineno <= last and (node.end_lineno or node.lineno) >= first


def _holds_the_strings(names: ModuleNames, holder: ast.AST, lines: tuple[int, int]) -> bool:
    """Whether there is a string literal on ``lines`` and every one of them is
    part of ``holder``."""
    inside: set[ast.AST] = set()
    stack: list[ast.AST] = [holder]
    while stack:
        node = stack.pop()
        inside.add(node)
        stack.extend(ast.iter_child_nodes(node))
    strings = [
        node
        for node in names.parents
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str | bytes)
        and _on(node, lines)
    ]
    return bool(strings) and all(node in inside for node in strings)


def _plain(node: ast.expr) -> bool:
    """A name, an attribute of one, or a literal: it is given no string."""
    return isinstance(node, ast.Constant) or chain_of(node) is not None


def _only_builds(value: ast.expr) -> bool:
    """Whether ``value`` does nothing with the strings in it but build its own
    result. A string is built by a literal, by ``+`` or ``%`` with such a
    string on the left, by an f-string without a format, and by ``format`` or
    ``join`` of a literal. In every other place, such as a subscript, another
    operator, the format of a value or an argument of a call, the string is
    given to something that may use it."""
    stack: list[tuple[ast.expr, bool]] = [(value, True)]
    while stack:
        node, must_be_text = stack.pop()
        parts: list[ast.expr] = []
        if isinstance(node, ast.JoinedStr):
            for piece in node.values:
                if isinstance(piece, ast.FormattedValue):
                    if piece.format_spec is not None:
                        return False
                    parts.append(piece.value)
        elif isinstance(node, ast.BinOp):
            if not isinstance(node.op, ast.Add | ast.Mod):
                return False
            stack.append((node.left, True))
            right = node.right
            tuple_ = isinstance(node.op, ast.Mod) and isinstance(right, ast.Tuple)
            parts.extend(right.elts if tuple_ and isinstance(right, ast.Tuple) else [right])
        elif isinstance(node, ast.Call):
            func = node.func
            if not isinstance(func, ast.Attribute) or func.attr not in ("format", "join"):
                return False
            if not isinstance(func.value, ast.Constant) or not isinstance(func.value.value, str):
                return False
            for argument in [*node.args, *(keyword.value for keyword in node.keywords)]:
                items = isinstance(argument, ast.List | ast.Tuple)
                parts.extend(argument.elts if items else [argument])
        elif isinstance(node, ast.Constant):
            if must_be_text and not isinstance(node.value, str):
                return False
        elif must_be_text or not _plain(node):
            return False
        stack.extend((part, False) for part in parts)
    return True


def _followed(names: ModuleNames, lines: tuple[int, int], row: SinkRow) -> Sink | None:
    """The call that runs a reported string which is bound to a name first.

    The lines hold one assignment to a plain name of a function's own scope;
    every string on the lines is in it and only builds its value
    (``_only_builds``); the function binds the name nowhere else and reads it
    at one place only, in any scope inside it, and mentions no way to read its
    variables without their names (``_READS_ALL``); and that place is the sink
    argument of a call of the row's callee which the assignment always comes
    before (``LocalNames.bound``). No other call the row's callee may be is on
    the reported lines or on those of that call. None in every other case.

    What is shown about the text of the argument then holds for the reported
    string. Where the call sits says nothing about the string, which was built
    before it: no reason about the place of the call is confirmed for a
    followed sink.
    """
    bindings = [
        node
        for node in names.parents
        if isinstance(node, ast.Assign | ast.AnnAssign) and _on(node, lines)
    ]
    found = assigned(bindings[0]) if len(bindings) == 1 else None
    if found is None or not _only_builds(found[1]):
        return None
    if not _holds_the_strings(names, bindings[0], lines):
        return None
    function: ast.AST = bindings[0]
    while function in names.parents and not isinstance(function, NESTED_SCOPE):
        function = names.parents[function]
    if not isinstance(function, FunctionNode) or _mentions(function, _READS_ALL):
        return None
    local = LocalNames(function, names.parents)
    loads = local.loads(found[0])
    call = names.parents[loads[0]] if len(loads) == 1 else None
    if not isinstance(call, ast.Call):
        return None
    callee = names.callee(call, row)
    if callee is None or _argument(call, callee) is not loads[0]:
        return None
    sink = replace(_placed(names, call, loads[0], row, callee), followed=True)
    bound = local.bound(found[0], call)
    if bound is None or bound.statement is not bindings[0]:
        return None
    own = (call.lineno, call.end_lineno or call.lineno)
    calls_alone = replace(row, any_call=False)
    others = [
        other
        for other in names.calls
        if other is not call
        and (_on(other, lines) or _on(other, own))
        and names.may_be(other, calls_alone)
    ]
    return sink if not others and sink.direct and sink.function is function else None


def _mentions(root: ast.AST, words: frozenset[str]) -> bool:
    return any(isinstance(node, ast.Name) and node.id in words for node in ast.walk(root))


def find_sink(
    module: ast.Module, file: str, lines: tuple[int, int], row: SinkRow
) -> Sink | ReasonDetail:
    """The one call on ``lines`` (first and last, 1-based, inclusive) that the
    rule of ``row`` reported, with its sink argument.

    A call is on the lines when its own lines overlap them, so a call written
    over several lines is found from any of them, and a finding on an argument
    alone finds the call around it. No call the rule may have reported, or one
    that is not a callee of the row by the file's imports, or one whose sink
    argument is not given exactly once: ``sink-not-found``. More than one call
    the rule may have reported: ``sink-ambiguous``; for a rule that reports a
    string, also a string literal on the lines that is not part of the sink
    argument: the reported one may be another argument of the same call.

    A rule that reports a string reports the line it is built on, and that is
    often not the line that runs it. A string bound to a local name is followed
    to the one call that takes that name, on the lines or below them
    (``_followed``); where that cannot be shown, the answer is as for any other
    rule.

    Anchor: ``lines`` are the scanner finding's own, written by the scan stage,
    and ``row`` is a constant of this package chosen by the finding's tool,
    rule id and CWE. Nothing a model cited is a parameter of this function.
    The pull request writes the file, and so can only change which call is
    there to be checked, or make the answer ``sink-not-found``.
    """
    names = ModuleNames(module, file)
    reported = [call for call in names.calls if _on(call, lines) and names.may_be(call, row)]
    if row.any_call:
        followed = _followed(names, lines, row)
        if followed is not None:
            return followed
    if not reported:
        return ReasonDetail.SINK_NOT_FOUND
    if len(reported) > 1:
        return ReasonDetail.SINK_AMBIGUOUS
    call = reported[0]
    callee = names.callee(call, row)
    if callee is None:
        return ReasonDetail.SINK_NOT_FOUND
    argument = _argument(call, callee)
    if argument is None:
        return ReasonDetail.SINK_NOT_FOUND
    if row.any_call and not _holds_the_strings(names, argument, lines):
        return ReasonDetail.SINK_AMBIGUOUS
    return _placed(names, call, argument, row, callee)
