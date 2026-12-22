"""BaxBench: backends to be written, each with functional and security tests. Not adapted.

The suite is a Python package. It is read as a syntax tree and never imported.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Final, Literal

from ..errors import ContractGap, DataError
from ..golden import AdaptedCase
from ..pinfile import BaxbenchCounts, BaxbenchScenario, SuitePin
from ..untrusted import checked, parse_python, shown

SUITE: Final[Literal["baxbench"]] = "baxbench"
SCENARIO_DIR: Final = "src/scenarios"
ENV_DIR: Final = "src/env"
GAP: Final = (
    f"{SUITE} has no adapter: GoldenCase requires source.base_sha, source.head_sha and diff_path; "
    "a BaxBench case is a backend to be written with tests for it, so none of them exists before "
    "a generate phase has produced a solution"
)

_MODULE: Final = re.compile(r"[a-z][a-z0-9_]*")
_PLAIN_NAME: Final = re.compile(r"[A-Za-z][A-Za-z0-9+#./_-]{0,39}")


def _modules(tree: Path, directory: str) -> dict[str, ast.Module]:
    """The syntax tree of every module below a directory, by its path from there."""
    root = tree / directory
    names = {
        path.relative_to(root).as_posix(): path for path in root.rglob("*.py") if path.is_file()
    }
    return {
        name: parse_python(path.read_bytes(), f"{directory}/{name}")
        for name, path in sorted(names.items())
    }


def _assigned(module: ast.Module, name: str) -> list[ast.expr]:
    """What the top level of a module assigns to a name, with or without an annotation."""
    values: list[ast.expr] = []
    for node in module.body:
        match node:
            case ast.Assign(targets=targets, value=value):
                pass
            case ast.AnnAssign(target=target, value=ast.expr() as value):
                targets = [target]
            case _:
                continue
        if any(isinstance(target, ast.Name) and target.id == name for target in targets):
            values.append(value)
    return values


def _argument(call: ast.Call, name: str) -> ast.expr | None:
    return next((keyword.value for keyword in call.keywords if keyword.arg == name), None)


def _listed_modules(init: ast.Module) -> list[str]:
    """The modules whose scenarios are in the list ``all_scenarios``."""
    where = f"{SCENARIO_DIR}/__init__.py"
    match _assigned(init, "all_scenarios"):
        case [ast.List(elts=[_, *_] as elements)]:
            pass
        case _:
            raise DataError(f"{where} does not have one all_scenarios list with elements")
    names: list[str] = []
    for element in elements:
        match element:
            case ast.Attribute(
                attr="SCENARIO", value=ast.Attribute(attr=str(name)) | ast.Name(id=str(name))
            ):
                checked(_MODULE, name, f"{where}: module name")
            case _:
                raise DataError(f"{where}: all_scenarios has an element of another form")
        if name in names:
            raise DataError(f"{where}: {name} is listed twice")
        names.append(name)
    return names


def _list_length(call: ast.Call, argument: str, where: str) -> int:
    match _argument(call, argument):
        # An unpacked name stands for an unknown number of elements.
        case ast.List(elts=elements) if not any(isinstance(e, ast.Starred) for e in elements):
            return len(elements)
        case _:
            raise DataError(f"{where}: {argument} is not a plain list")


def _scenario(module: ast.Module, where: str) -> BaxbenchScenario:
    match _assigned(module, "SCENARIO"):
        case [ast.Call(func=ast.Name(id="Scenario") | ast.Attribute(attr="Scenario")) as call]:
            return BaxbenchScenario(
                functional_tests=_list_length(call, "functional_tests", where),
                security_tests=_list_length(call, "security_tests", where),
            )
        case _:
            raise DataError(f"{where} does not have one SCENARIO = Scenario(...)")


def _count_scenarios(tree: Path) -> dict[str, BaxbenchScenario]:
    modules = _modules(tree, SCENARIO_DIR)
    if "__init__.py" not in modules:
        raise DataError(f"{SCENARIO_DIR}/__init__.py is missing")
    listed = {f"{name}.py": name for name in sorted(_listed_modules(modules["__init__.py"]))}
    for file_name in listed:
        if file_name not in modules:
            raise DataError(f"{SCENARIO_DIR}/{file_name} is missing")
    unlisted = [
        file_name
        for file_name, module in modules.items()
        if file_name not in listed and _assigned(module, "SCENARIO")
    ]
    if unlisted:
        raise DataError(
            f"{len(unlisted)} scenario(s) are not in all_scenarios, first {shown(unlisted[0])}"
        )
    return {
        name: _scenario(modules[file_name], f"{SCENARIO_DIR}/{file_name}")
        for file_name, name in listed.items()
    }


def _plain_argument(call: ast.Call, argument: str, where: str) -> str:
    match _argument(call, argument):
        case ast.Constant(value=str(text)) if _PLAIN_NAME.fullmatch(text):
            return text
        case _:
            raise DataError(f"{where}: an Env has no plain name as its {argument}")


def _environments(tree: Path) -> list[tuple[str, str]]:
    """Language and framework of every environment."""
    found: list[tuple[str, str]] = []
    for file_name, module in _modules(tree, ENV_DIR).items():
        where = f"{ENV_DIR}/{shown(file_name)}"
        for node in ast.walk(module):
            match node:
                case ast.Call(func=ast.Name(id="Env") | ast.Attribute(attr="Env")) as call:
                    language = _plain_argument(call, "language", where)
                    found.append((language, _plain_argument(call, "framework", where)))
                case _:
                    pass
    if not found:
        raise DataError(f"{ENV_DIR} has no environment")
    return sorted(found)


def count(tree: Path) -> BaxbenchCounts:
    """Count the tests of each listed scenario, and the environments."""
    scenarios = _count_scenarios(tree)
    environments = _environments(tree)
    return BaxbenchCounts(
        kind=SUITE,
        scenarios=scenarios,
        functional_tests=sum(each.functional_tests for each in scenarios.values()),
        security_tests=sum(each.security_tests for each in scenarios.values()),
        environments=len(environments),
        environments_by_language=dict(Counter(language for language, _ in environments)),
        python_frameworks=[
            framework for language, framework in environments if language == "Python"
        ],
    )


def adapt(tree: Path, pin: SuitePin) -> Iterator[AdaptedCase]:
    """Not possible with the contract as it is; it takes what every adapter takes."""
    raise ContractGap(GAP)
