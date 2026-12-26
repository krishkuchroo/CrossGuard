"""Python detection, parsing and scope lookup."""

from __future__ import annotations

import ast

import pytest

from crossguard_pipeline.analysis import (
    ScopeKind,
    enclosing_function,
    enclosing_scope,
    in_scope,
    is_python_file,
    parse_module,
    scope_spans,
    split_lines,
)
from crossguard_pipeline.analysis.pysource import MAX_SCOPE_NAME

SOURCE = b"""import functools

TOP = 1

class Outer:
    attr = 2

    @functools.cache
    def method(self):
        x = 1
        def inner():
            return x
        return inner

async def tail():
    pass
"""


@pytest.mark.parametrize(
    ("path", "head"),
    [
        ("a/b.py", b""),
        ("x.pyi", b""),
        ("x.pyw", b""),
        ("X.PY", b""),
        ("bin/run", b"#!/usr/bin/env python3\n"),
        ("bin/run", b"#!/opt/pypy/bin/pypy3 -u\n"),
    ],
)
def test_python_files(path: str, head: bytes) -> None:
    assert is_python_file(path, head)


@pytest.mark.parametrize(
    ("path", "head"),
    [
        ("bin/run", b"#!/bin/sh\n"),
        ("README.md", b""),
        ("a.ipynb", b"{"),
        ("notes.txt", b"#!/usr/bin/env python3\n"),
        ("bin/run", b"\n#!/usr/bin/env python3\n"),
    ],
)
def test_not_python_files(path: str, head: bytes) -> None:
    assert not is_python_file(path, head)


def test_split_lines_python_and_other() -> None:
    assert split_lines(b"a\r\nb\rc\n") == [b"a", b"b", b"c"]
    assert split_lines(b"a\r\nb\rc\n", python=False) == [b"a\r", b"b\rc"]
    assert split_lines(b"a\nb", python=False) == [b"a", b"b"]
    assert split_lines(b"", python=False) == []


def test_enclosing_function_through_decorators_and_nesting() -> None:
    spans = scope_spans(parse_module(SOURCE) or ast.Module(body=[], type_ignores=[]))
    assert enclosing_function(spans, 8) == "Outer.method"  # decorator
    assert enclosing_function(spans, 9) == "Outer.method"  # def line
    assert enclosing_function(spans, 10) == "Outer.method"
    assert enclosing_function(spans, 12) == "Outer.method.inner"
    assert enclosing_function(spans, 13) == "Outer.method"
    assert enclosing_function(spans, 16) == "tail"
    assert enclosing_function(spans, 6) is None  # class body
    assert enclosing_function(spans, 3) is None  # module level


def test_scope_spans_qualnames_and_kinds() -> None:
    spans = scope_spans(parse_module(SOURCE) or ast.Module(body=[], type_ignores=[]))
    by_name = {s.qualname: (s.kind, s.start, s.end) for s in spans}
    assert by_name == {
        "Outer": (ScopeKind.CLASS, 5, 13),
        "Outer.method": (ScopeKind.FUNCTION, 8, 13),
        "Outer.method.inner": (ScopeKind.FUNCTION, 11, 12),
        "tail": (ScopeKind.FUNCTION, 15, 16),
    }


def test_enclosing_scope_and_in_scope() -> None:
    spans = scope_spans(parse_module(SOURCE) or ast.Module(body=[], type_ignores=[]))
    cls = enclosing_scope(spans, 6)
    assert (cls.kind, cls.qualname) == (ScopeKind.CLASS, "Outer")
    func = enclosing_scope(spans, 12)
    assert (func.kind, func.qualname) == (ScopeKind.FUNCTION, "Outer.method.inner")
    module = enclosing_scope(spans, 3)
    assert (module.kind, module.qualname) == (ScopeKind.MODULE, None)
    assert in_scope(spans, module, 1)
    assert in_scope(spans, module, 3)
    for line in range(5, 17):
        if line == 14:
            assert in_scope(spans, module, line)
        else:
            assert not in_scope(spans, module, line)
    assert in_scope(spans, cls, 10)
    assert not in_scope(spans, cls, 15)
    assert in_scope(spans, func, 11)
    assert not in_scope(spans, func, 13)


def test_parse_module_rejects_without_raising() -> None:
    assert parse_module(b"def broken(:\n") is None
    assert parse_module(b"\x00") is None
    deep = b"x = " + b"(" * 5000 + b"1" + b")" * 5000 + b"\n"
    tree = parse_module(deep)
    assert tree is None or isinstance(tree, ast.Module)


def test_scope_spans_on_a_deep_chain_does_not_recurse() -> None:
    depth = 1000
    node: ast.stmt = ast.Pass(lineno=depth + 1, col_offset=0)
    for level in range(depth, 0, -1):
        node = ast.FunctionDef(
            name=f"f{level}",
            args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=[node],
            decorator_list=[],
            returns=None,
            type_params=[],
            lineno=level,
            end_lineno=depth + 1,
            col_offset=0,
        )
    tree = ast.Module(body=[node], type_ignores=[])
    spans = scope_spans(tree)
    assert len(spans) == depth
    innermost = max(spans, key=lambda span: span.start).qualname
    assert innermost.endswith(".f1000")
    assert len({span.qualname for span in spans}) == depth
    # The full name would be nearly 5,000 characters; its start is held as a hash.
    assert innermost.startswith("#") and max(len(s.qualname) for s in spans) <= MAX_SCOPE_NAME
    # Longer than 200 characters: never reported as an enclosing function.
    assert enclosing_function(spans, depth + 1) is None
