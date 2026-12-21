"""The route table of a FastAPI application, read statically (D-16, D-20).

Every ``.py`` file of a ``PythonTree`` is read as an ``ast``. No module is
imported or executed. The adapter finds:

* router objects: ``name = FastAPI(...)`` and ``name = APIRouter(...)``, the
  callee resolved through that module's imports to ``fastapi.FastAPI``,
  ``fastapi.applications.FastAPI``, ``fastapi.APIRouter`` or
  ``fastapi.routing.APIRouter``;
* route decorators ``X.get``, ``post``, ``put``, ``patch``, ``delete``,
  ``options``, ``head``, ``trace``, ``api_route`` and ``websocket`` on a router;
* ``P.include_router(C, prefix=..., dependencies=...)`` edges, walked from
  every ``FastAPI`` app to give each route its full path (include prefixes,
  then the router's prefix, then the route path, concatenated as FastAPI
  does) and its attached dependencies;
* dependencies: handler parameters ``Depends(x)`` / ``Security(x)`` and
  ``Annotated[T, Depends(x)]``, the decorator's ``dependencies=[...]``, router,
  include and app ``dependencies=[...]``, and the same declarations on each
  dependency function's (or class ``__init__``'s) own parameters, breadth
  first to depth 16. A dependency expression that does not resolve to one
  definition (``resolve_qualified_name``) is not counted and its own
  dependencies are not followed, so it can never satisfy a rule.

Everything the adapter cannot read is a ``RouteConstruct`` with a closed
reason, never a route and never dropped: ``add_api_route``, ``add_route``,
``add_websocket_route``, ``add_api_websocket_route`` and ``mount`` calls;
Starlette ``route`` / ``websocket_route`` decorators; a non-literal path,
prefix or ``dependencies`` value (a ``**`` argument counts as non-literal); a
route on a router that does not resolve; an ``include_router`` whose routers do
not resolve or that sits inside an ``if``, ``try``, loop, ``with`` or
``match``; a router no app reaches; a router name bound more than once in its
scope; a class derived from a router class; an include cycle; any
``dependency_overrides`` in a file that is not a test file; a module that
cannot be read, or that mentions ``fastapi`` or ``starlette`` and does not
parse. A route whose chain holds a non-literal value is a construct at its
handler with that reason, as well as the construct at the value's own site.

Stated gaps (each gives constructs, not routes): routers re-exported through a
package ``__init__`` are unresolved; conditional includes add no edge;
Starlette routing is not modelled; routers built by a factory function and
returned are not tracked through the call.
"""

from __future__ import annotations

import ast
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Literal

from ..analysis.imports import package_of
from .pytree import (
    Binding,
    BindingKind,
    PythonTree,
    Symbol,
    bindings_of,
    definition_node,
    resolve_in_module,
    resolve_module_value,
    resolve_qualified_name,
    scope_bindings,
)

ROUTE_METHODS: Final = frozenset(
    {"get", "post", "put", "patch", "delete", "options", "head", "trace", "api_route", "websocket"}
)
APP_FACTORIES: Final = frozenset({"fastapi.FastAPI", "fastapi.applications.FastAPI"})
ROUTER_FACTORIES: Final = frozenset({"fastapi.APIRouter", "fastapi.routing.APIRouter"})
DEPENDS: Final = frozenset(
    {"fastapi.Depends", "fastapi.Security", "fastapi.params.Depends", "fastapi.params.Security"}
)
ANNOTATED: Final = frozenset({"typing.Annotated", "typing_extensions.Annotated"})
FRAMEWORK_MODULES: Final = frozenset({"fastapi", "starlette"})
DEPENDENCY_DEPTH: Final = 16
MAX_CHAIN_VISITS: Final = 100_000
"""Router visits per tree; an include graph larger than this stops the walk
with an ``INCLUDE_CYCLE`` construct where it stopped."""

_CONDITIONAL = (
    ast.If,
    ast.Try,
    ast.TryStar,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class UnresolvableRoute(StrEnum):
    """Why a construct is not a route (D-20)."""

    ADD_API_ROUTE = "add-api-route"
    ADD_ROUTE = "add-route"
    ADD_WEBSOCKET_ROUTE = "add-websocket-route"
    ADD_API_WEBSOCKET_ROUTE = "add-api-websocket-route"
    MOUNT = "mount"
    STARLETTE_ROUTE_DECORATOR = "starlette-route-decorator"
    NON_LITERAL_PATH = "non-literal-path"
    NON_LITERAL_PREFIX = "non-literal-prefix"
    NON_LITERAL_DEPENDENCIES = "non-literal-dependencies"
    UNRESOLVED_ROUTER = "unresolved-router"
    UNRESOLVED_INCLUDE = "unresolved-include"
    UNREACHABLE_ROUTER = "unreachable-router"
    ROUTER_REBOUND = "router-rebound"
    ROUTER_SUBCLASS = "router-subclass"
    CONDITIONAL_INCLUDE = "conditional-include"
    INCLUDE_CYCLE = "include-cycle"
    DEPENDENCY_OVERRIDES = "dependency-overrides"
    UNPARSABLE_MODULE = "unparsable-module"
    NO_HEAD_CHECKOUT = "no-head-checkout"


_ADD_CALLS: Final = {
    "add_api_route": UnresolvableRoute.ADD_API_ROUTE,
    "add_route": UnresolvableRoute.ADD_ROUTE,
    "add_websocket_route": UnresolvableRoute.ADD_WEBSOCKET_ROUTE,
    "add_api_websocket_route": UnresolvableRoute.ADD_API_WEBSOCKET_ROUTE,
    "mount": UnresolvableRoute.MOUNT,
}
_STARLETTE_DECORATORS: Final = frozenset({"route", "websocket_route"})


@dataclass(frozen=True)
class Route:
    """One route reached from an app through one include chain.

    ``lines`` runs from the first decorator to the ``def`` line; ``span`` is
    the handler's whole definition, decorators included, as ``scope_spans``
    gives it.
    """

    method: str
    path: str
    file: str
    handler: str
    lines: tuple[int, int]
    span: tuple[int, int]
    dependencies: frozenset[Symbol]

    def sort_key(self) -> tuple[object, ...]:
        deps = sorted(self.dependencies)
        return (self.file, self.lines, self.handler, self.path, self.method, deps)


@dataclass(frozen=True, order=True)
class RouteConstruct:
    """Something the adapter could not read as a route, and where."""

    reason: UnresolvableRoute
    file: str | None
    lines: tuple[int, int] | None
    scope: str | None


@dataclass(frozen=True)
class RouteTable:
    routes: tuple[Route, ...]
    unresolvable: tuple[RouteConstruct, ...]


# --- scopes -----------------------------------------------------------------


@dataclass(eq=False)
class _Scope:
    file: str
    qualname: str
    kind: Literal["module", "function", "class"]
    node: ast.AST
    body: list[ast.stmt]
    parent: _Scope | None
    bindings: dict[str, tuple[Binding, ...]]


def _function_bindings(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, package: tuple[str, ...]
) -> dict[str, tuple[Binding, ...]]:
    found = {name: list(bs) for name, bs in scope_bindings(fn.body, package=package).items()}
    args = fn.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    params.extend(a for a in (args.vararg, args.kwarg) if a is not None)
    for param in params:
        found.setdefault(param.arg, []).append(Binding(BindingKind.OTHER, fn))
    return {name: tuple(bs) for name, bs in found.items()}


def _own_nodes(scope: _Scope) -> Iterable[tuple[ast.AST, bool]]:
    """Every node evaluated in ``scope`` and whether it sits in a compound
    statement of that scope. Nested function and class bodies are skipped;
    their decorators, defaults and bases are evaluated here and are yielded."""
    stack: list[tuple[ast.AST, bool]] = [(stmt, False) for stmt in reversed(scope.body)]
    while stack:
        node, conditional = stack.pop()
        yield node, conditional
        if isinstance(node, _FUNCTIONS):
            outer: list[ast.AST] = [*node.decorator_list, *node.args.defaults]
            outer.extend(d for d in node.args.kw_defaults if d is not None)
            stack.extend((child, conditional) for child in reversed(outer))
            continue
        if isinstance(node, ast.ClassDef):
            outer = [*node.decorator_list, *node.bases, *(k.value for k in node.keywords)]
            stack.extend((child, conditional) for child in reversed(outer))
            continue
        if isinstance(node, ast.Lambda):
            continue
        inner = conditional or isinstance(node, _CONDITIONAL)
        stack.extend((child, inner) for child in reversed(list(ast.iter_child_nodes(node))))


def _dotted(expr: ast.AST) -> list[str] | None:
    if isinstance(expr, ast.Name):
        return [expr.id]
    if isinstance(expr, ast.Attribute):
        base = _dotted(expr.value)
        return None if base is None else [*base, expr.attr]
    return None


def _lines(node: ast.AST) -> tuple[int, int]:
    start = getattr(node, "lineno", 0)
    end = getattr(node, "end_lineno", None)
    return start, end if isinstance(end, int) else start


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _has_double_star(call: ast.Call) -> bool:
    return any(keyword.arg is None for keyword in call.keywords)


def _string(expr: ast.expr | None) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    return None


# --- the model the walk builds ------------------------------------------------

_RouterKey = tuple[str, str, str]
"""(file, scope qualified name or "", variable name)."""


@dataclass(eq=False)
class _RouteDef:
    scope: _Scope
    handler: ast.FunctionDef | ast.AsyncFunctionDef
    qualname: str
    lines: tuple[int, int]
    span: tuple[int, int]
    methods: tuple[str, ...]
    path: str
    dependencies: frozenset[Symbol]
    poison: UnresolvableRoute | None


@dataclass(eq=False)
class _Include:
    child: _RouterKey
    prefix: str
    dependencies: frozenset[Symbol]
    poison: UnresolvableRoute | None
    file: str
    lines: tuple[int, int]
    scope: str | None


@dataclass(eq=False)
class _Router:
    key: _RouterKey
    is_app: bool
    prefix: str
    dependencies: frozenset[Symbol]
    poison: UnresolvableRoute | None
    routes: list[_RouteDef] = field(default_factory=list[_RouteDef])
    includes: list[_Include] = field(default_factory=list[_Include])


_Visit = tuple[_Router, str, frozenset[Symbol], UnresolvableRoute | None, tuple[_RouterKey, ...]]
"""(router, accumulated prefix, accumulated dependencies, poison, chain)."""


class _Extractor:
    def __init__(self, tree: PythonTree, is_test_path: Callable[[str], bool]) -> None:
        self.tree = tree
        self.is_test_path = is_test_path
        self.scopes: dict[tuple[str, str], _Scope] = {}
        self.file_scopes: dict[str, list[_Scope]] = {}
        self.framework_files: set[str] = set()
        self.routers: dict[_RouterKey, _Router] = {}
        self.constructs: set[RouteConstruct] = set()
        self.routes: set[Route] = set()
        self._sub_dependencies: dict[Symbol, frozenset[Symbol]] = {}
        self._handler_dependencies: dict[int, frozenset[Symbol]] = {}

    def construct(
        self,
        reason: UnresolvableRoute,
        file: str | None,
        lines: tuple[int, int] | None,
        scope: str | None,
    ) -> None:
        self.constructs.add(RouteConstruct(reason, file, lines, scope or None))

    # Pass 1: scopes and routers.

    def load(self) -> None:
        for rel in self.tree.files:
            module = self.tree.module(rel)
            if module is None:
                data = self.tree.source(rel)
                if data is None or any(name.encode() in data for name in FRAMEWORK_MODULES):
                    self.construct(UnresolvableRoute.UNPARSABLE_MODULE, rel, None, None)
                continue
            self._build_scopes(rel, module)
            for node in ast.walk(module):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                if any(name.split(".")[0] in FRAMEWORK_MODULES for name in names):
                    self.framework_files.add(rel)
        for scopes in self.file_scopes.values():
            for scope in scopes:
                self._find_routers(scope)

    def _build_scopes(self, rel: str, module: ast.Module) -> None:
        package = package_of(rel)
        root = _Scope(
            rel, "", "module", module, module.body, None, self.tree.module_bindings(rel) or {}
        )
        ordered = [root]
        pending = [root]
        while pending:
            scope = pending.pop()
            for node, _ in _own_nodes(scope):
                if not isinstance(node, (*_FUNCTIONS, ast.ClassDef)) or node is scope.node:
                    continue
                qualname = f"{scope.qualname}.{node.name}" if scope.qualname else node.name
                if isinstance(node, ast.ClassDef):
                    bindings = scope_bindings(node.body, package=package)
                    child = _Scope(rel, qualname, "class", node, node.body, scope, bindings)
                else:
                    bindings = _function_bindings(node, package)
                    child = _Scope(rel, qualname, "function", node, node.body, scope, bindings)
                self.scopes.setdefault((rel, qualname), child)
                ordered.append(child)
                pending.append(child)
        self.scopes[(rel, "")] = root
        self.file_scopes[rel] = ordered

    def _find_routers(self, scope: _Scope) -> None:
        for node, _ in _own_nodes(scope):
            if isinstance(node, ast.ClassDef):
                factories = APP_FACTORIES | ROUTER_FACTORIES
                if any(self._qualified(scope, base) in factories for base in node.bases):
                    self.construct(
                        UnresolvableRoute.ROUTER_SUBCLASS, scope.file, _lines(node), scope.qualname
                    )
                continue
            target: ast.expr | None = None
            value: ast.expr | None = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                target, value = node.target, node.value
            if not isinstance(target, ast.Name) or not isinstance(value, ast.Call):
                continue
            factory = self._qualified(scope, value.func)
            if factory not in APP_FACTORIES | ROUTER_FACTORIES:
                continue
            lines = _lines(node)
            if len(bindings_of(scope.bindings, target.id)) != 1:
                self.construct(UnresolvableRoute.ROUTER_REBOUND, scope.file, lines, scope.qualname)
                continue
            prefix, dependencies, poison = self._router_options(scope, value)
            if poison is not None:
                self.construct(poison, scope.file, lines, scope.qualname)
            key = (scope.file, scope.qualname, target.id)
            self.routers[key] = _Router(key, factory in APP_FACTORIES, prefix, dependencies, poison)

    def _router_options(
        self, scope: _Scope, call: ast.Call
    ) -> tuple[str, frozenset[Symbol], UnresolvableRoute | None]:
        poison: UnresolvableRoute | None = None
        prefix_expr = _keyword(call, "prefix")
        prefix = ""
        if _has_double_star(call):
            poison = UnresolvableRoute.NON_LITERAL_PREFIX
        elif prefix_expr is not None:
            literal = _string(prefix_expr)
            if literal is None:
                poison = UnresolvableRoute.NON_LITERAL_PREFIX
            else:
                prefix = literal
        dependencies: frozenset[Symbol] = frozenset()
        deps_expr = _keyword(call, "dependencies")
        if deps_expr is not None:
            found = self._literal_dependencies(scope, deps_expr)
            if found is None:
                poison = poison or UnresolvableRoute.NON_LITERAL_DEPENDENCIES
            else:
                dependencies = found
        return prefix, dependencies, poison

    # Name resolution.

    def _lookup(self, scope: _Scope, name: str) -> tuple[_Scope, tuple[Binding, ...]] | None:
        current: _Scope | None = scope
        first = True
        while current is not None:
            if first or current.kind != "class":
                found = bindings_of(current.bindings, name)
                if found:
                    return current, found
            first = False
            current = current.parent
        return None

    def _qualified(self, scope: _Scope, expr: ast.AST) -> str | None:
        """The dotted name ``expr`` stands for through one import, if it does."""
        parts = _dotted(expr)
        if parts is None:
            return None
        hit = self._lookup(scope, parts[0])
        if hit is None or len(hit[1]) != 1:
            return None
        binding = hit[1][0]
        if binding.kind is not BindingKind.IMPORT or binding.target is None:
            return None
        return ".".join([binding.target, *parts[1:]])

    def _symbol(self, scope: _Scope, expr: ast.AST) -> Symbol | None:
        """The one definition ``expr`` names, through imports or in its module."""
        parts = _dotted(expr)
        if parts is None:
            return None
        hit = self._lookup(scope, parts[0])
        if hit is None or len(hit[1]) != 1:
            return None
        owner, binding = hit[0], hit[1][0]
        if binding.kind is BindingKind.IMPORT and binding.target is not None:
            found = resolve_qualified_name(self.tree, ".".join([binding.target, *parts[1:]]))
        elif binding.kind is BindingKind.DEFINITION and owner.kind == "module":
            found = resolve_in_module(self.tree, owner.file, parts)
        else:
            return None
        return found if isinstance(found, Symbol) else None

    def _router_for(self, scope: _Scope, expr: ast.AST) -> _Router | None:
        parts = _dotted(expr)
        if parts is None:
            return None
        hit = self._lookup(scope, parts[0])
        if hit is None or len(hit[1]) != 1:
            return None
        owner, binding = hit[0], hit[1][0]
        if len(parts) == 1:
            local = self.routers.get((owner.file, owner.qualname, parts[0]))
            if local is not None:
                return local
        if binding.kind is BindingKind.IMPORT and binding.target is not None:
            found = resolve_module_value(self.tree, ".".join([binding.target, *parts[1:]]))
            if isinstance(found, Symbol):
                return self.routers.get((found.file, "", found.name))
        return None

    # Dependencies.

    def _depends_call(self, scope: _Scope, expr: ast.AST) -> ast.Call | None:
        if isinstance(expr, ast.Call) and self._qualified(scope, expr.func) in DEPENDS:
            return expr
        return None

    @staticmethod
    def _depends_argument(call: ast.Call) -> ast.expr | None:
        if call.args and not isinstance(call.args[0], ast.Starred):
            return call.args[0]
        return _keyword(call, "dependency")

    def _literal_dependencies(self, scope: _Scope, expr: ast.expr) -> frozenset[Symbol] | None:
        """The resolved targets of a list or tuple literal of ``Depends(...)`` /
        ``Security(...)`` calls; None when ``expr`` is anything else."""
        if not isinstance(expr, ast.List | ast.Tuple):
            return None
        found: set[Symbol] = set()
        for element in expr.elts:
            call = self._depends_call(scope, element)
            if call is None:
                return None
            argument = self._depends_argument(call)
            symbol = None if argument is None else self._symbol(scope, argument)
            if symbol is not None:
                found.add(symbol)
        return frozenset(found)

    def _parameter_dependencies(
        self, scope: _Scope, fn: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> frozenset[Symbol]:
        args = fn.args
        positional = [*args.posonlyargs, *args.args]
        defaults: dict[int, ast.expr] = {}
        for param, default in zip(
            positional[len(positional) - len(args.defaults) :], args.defaults, strict=True
        ):
            defaults[id(param)] = default
        for param, default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            if default is not None:
                defaults[id(param)] = default
        found: set[Symbol] = set()
        for param in [*positional, *args.kwonlyargs]:
            annotation = param.annotation
            base: ast.expr | None = annotation
            if (
                isinstance(annotation, ast.Subscript)
                and self._qualified(scope, annotation.value) in ANNOTATED
                and isinstance(annotation.slice, ast.Tuple)
                and annotation.slice.elts
            ):
                base = annotation.slice.elts[0]
                for meta in annotation.slice.elts[1:]:
                    call = self._depends_call(scope, meta)
                    if call is not None:
                        self._add_target(scope, self._depends_argument(call) or base, found)
            default = defaults.get(id(param))
            call = None if default is None else self._depends_call(scope, default)
            if call is not None:
                self._add_target(scope, self._depends_argument(call) or base, found)
        return frozenset(found)

    def _add_target(self, scope: _Scope, expr: ast.expr | None, found: set[Symbol]) -> None:
        symbol = None if expr is None else self._symbol(scope, expr)
        if symbol is not None:
            found.add(symbol)

    def _own_dependencies(self, symbol: Symbol) -> frozenset[Symbol]:
        cached = self._sub_dependencies.get(symbol)
        if cached is not None:
            return cached
        result: frozenset[Symbol] = frozenset()
        node = definition_node(self.tree, symbol)
        if isinstance(node, _FUNCTIONS):
            owner = symbol.name.rpartition(".")[0]
            scope = self.scopes.get((symbol.file, owner))
            if scope is not None:
                result = self._parameter_dependencies(scope, node)
        elif isinstance(node, ast.ClassDef):
            scope = self.scopes.get((symbol.file, symbol.name))
            init = definition_node(self.tree, Symbol(symbol.file, f"{symbol.name}.__init__"))
            if scope is not None and isinstance(init, _FUNCTIONS):
                result = self._parameter_dependencies(scope, init)
        self._sub_dependencies[symbol] = result
        return result

    def _closure(self, start: Iterable[Symbol]) -> frozenset[Symbol]:
        seen: set[Symbol] = set(start)
        frontier = list(seen)
        depth = 0
        while frontier and depth < DEPENDENCY_DEPTH:
            following: list[Symbol] = []
            for symbol in frontier:
                for dependency in self._own_dependencies(symbol):
                    if dependency not in seen:
                        seen.add(dependency)
                        following.append(dependency)
            frontier = following
            depth += 1
        return frozenset(seen)

    # Pass 2: decorators, calls and includes.

    def scan(self) -> None:
        for rel, scopes in self.file_scopes.items():
            for scope in scopes:
                for node, conditional in _own_nodes(scope):
                    if isinstance(node, _FUNCTIONS):
                        self._decorators(scope, node)
                    elif isinstance(node, ast.Call):
                        self._call(scope, node, conditional)
                    elif (
                        isinstance(node, ast.Attribute)
                        and node.attr == "dependency_overrides"
                        and not self.is_test_path(rel)
                    ):
                        reason = UnresolvableRoute.DEPENDENCY_OVERRIDES
                        self.construct(reason, rel, _lines(node), scope.qualname)

    def _decorators(
        self,
        scope: _Scope,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        qualname = f"{scope.qualname}.{fn.name}" if scope.qualname else fn.name
        start = min([fn.lineno, *(d.lineno for d in fn.decorator_list)])
        lines = (start, fn.lineno)
        span = (start, fn.end_lineno if fn.end_lineno is not None else fn.lineno)
        for decorator in fn.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            attr = decorator.func.attr
            if attr in _STARLETTE_DECORATORS:
                self.construct(
                    UnresolvableRoute.STARLETTE_ROUTE_DECORATOR, scope.file, lines, qualname
                )
                continue
            if attr not in ROUTE_METHODS:
                continue
            router = self._router_for(scope, decorator.func.value)
            if router is None:
                self.construct(UnresolvableRoute.UNRESOLVED_ROUTER, scope.file, lines, qualname)
                continue
            router.routes.append(self._route_def(scope, fn, decorator, qualname, lines, span))

    def _route_def(
        self,
        scope: _Scope,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        decorator: ast.Call,
        qualname: str,
        lines: tuple[int, int],
        span: tuple[int, int],
    ) -> _RouteDef:
        assert isinstance(decorator.func, ast.Attribute)
        attr = decorator.func.attr
        poison: UnresolvableRoute | None = None
        path_expr: ast.expr | None = None
        if decorator.args and not isinstance(decorator.args[0], ast.Starred):
            path_expr = decorator.args[0]
        else:
            path_expr = _keyword(decorator, "path")
        path = _string(path_expr)
        if path is None:
            poison = UnresolvableRoute.NON_LITERAL_PATH
            path = ""
        dependencies: frozenset[Symbol] = frozenset()
        deps_expr = _keyword(decorator, "dependencies")
        if _has_double_star(decorator):
            poison = poison or UnresolvableRoute.NON_LITERAL_DEPENDENCIES
        elif deps_expr is not None:
            found = self._literal_dependencies(scope, deps_expr)
            if found is None:
                poison = poison or UnresolvableRoute.NON_LITERAL_DEPENDENCIES
            else:
                dependencies = found
        methods: tuple[str, ...] = (attr,)
        if attr == "api_route":
            methods = self._api_route_methods(decorator)
        return _RouteDef(scope, fn, qualname, lines, span, methods, path, dependencies, poison)

    @staticmethod
    def _api_route_methods(decorator: ast.Call) -> tuple[str, ...]:
        """Literal ``methods=[...]`` lowercased; ``get`` when absent;
        ``api_route`` when it is not a literal list of strings."""
        expr = _keyword(decorator, "methods")
        if expr is None:
            return ("get",)
        if isinstance(expr, ast.List | ast.Tuple | ast.Set):
            names = [_string(element) for element in expr.elts]
            if names and all(name is not None for name in names):
                return tuple(sorted({name.lower() for name in names if name is not None}))
        return ("api_route",)

    def _call(self, scope: _Scope, call: ast.Call, conditional: bool) -> None:
        func = call.func
        if not isinstance(func, ast.Attribute):
            return
        lines = _lines(call)
        if func.attr in _ADD_CALLS:
            if scope.file in self.framework_files or self._router_for(scope, func.value):
                self.construct(_ADD_CALLS[func.attr], scope.file, lines, scope.qualname)
            return
        if func.attr != "include_router":
            return
        if conditional:
            self.construct(UnresolvableRoute.CONDITIONAL_INCLUDE, scope.file, lines, scope.qualname)
            return
        parent = self._router_for(scope, func.value)
        child_expr: ast.expr | None = None
        if call.args and not isinstance(call.args[0], ast.Starred):
            child_expr = call.args[0]
        else:
            child_expr = _keyword(call, "router")
        child = None if child_expr is None else self._router_for(scope, child_expr)
        if parent is None or child is None:
            self.construct(UnresolvableRoute.UNRESOLVED_INCLUDE, scope.file, lines, scope.qualname)
            return
        prefix, dependencies, poison = self._router_options(scope, call)
        if poison is not None:
            self.construct(poison, scope.file, lines, scope.qualname)
        parent.includes.append(
            _Include(child.key, prefix, dependencies, poison, scope.file, lines, scope.qualname)
        )

    # Reachability.

    def _handler_dependencies_of(self, route: _RouteDef) -> frozenset[Symbol]:
        key = id(route)
        if key not in self._handler_dependencies:
            self._handler_dependencies[key] = self._parameter_dependencies(
                route.scope, route.handler
            )
        return self._handler_dependencies[key]

    def _emit(
        self,
        route: _RouteDef,
        prefix: str,
        dependencies: frozenset[Symbol],
        poison: UnresolvableRoute | None,
    ) -> None:
        file = route.scope.file
        reason = poison or route.poison
        if reason is not None:
            self.construct(reason, file, route.lines, route.qualname)
            return
        attached = self._closure(
            dependencies | route.dependencies | self._handler_dependencies_of(route)
        )
        for method in route.methods:
            self.routes.add(
                Route(
                    method=method,
                    path=prefix + route.path,
                    file=file,
                    handler=route.qualname,
                    lines=route.lines,
                    span=route.span,
                    dependencies=attached,
                )
            )

    def walk(self) -> None:
        reached: set[_RouterKey] = set()
        visits = 0
        apps = sorted((r for r in self.routers.values() if r.is_app), key=lambda r: r.key)
        for app in apps:
            stack: deque[_Visit] = deque(
                [(app, app.prefix, app.dependencies, app.poison, (app.key,))]
            )
            while stack:
                router, prefix, dependencies, poison, chain = stack.pop()
                reached.add(router.key)
                for route in router.routes:
                    self._emit(route, prefix, dependencies, poison)
                for edge in router.includes:
                    if edge.child in chain:
                        self.construct(
                            UnresolvableRoute.INCLUDE_CYCLE, edge.file, edge.lines, edge.scope
                        )
                        continue
                    visits += 1
                    if visits > MAX_CHAIN_VISITS:
                        self.construct(
                            UnresolvableRoute.INCLUDE_CYCLE, edge.file, edge.lines, edge.scope
                        )
                        stack.clear()
                        break
                    child = self.routers[edge.child]
                    stack.append(
                        (
                            child,
                            prefix + edge.prefix + child.prefix,
                            dependencies | edge.dependencies | child.dependencies,
                            poison or edge.poison or child.poison,
                            (*chain, child.key),
                        )
                    )
        for router in self.routers.values():
            if router.key in reached:
                continue
            for route in router.routes:
                reason = UnresolvableRoute.UNREACHABLE_ROUTER
                self.construct(reason, route.scope.file, route.lines, route.qualname)


def extract_route_table(tree: PythonTree, *, is_test_path: Callable[[str], bool]) -> RouteTable:
    """Every route and every unresolvable construct of ``tree``, sorted.

    ``is_test_path`` says which files may use ``dependency_overrides``
    (the manifest's ``test`` surface). Only ``ast`` over bytes the tree read
    with ``read_regular`` is used; no module is imported or executed.
    """
    extractor = _Extractor(tree, is_test_path)
    extractor.load()
    extractor.scan()
    extractor.walk()
    return RouteTable(
        routes=tuple(sorted(extractor.routes, key=Route.sort_key)),
        unresolvable=tuple(
            sorted(
                extractor.constructs,
                key=lambda c: (c.reason.value, c.file or "", c.lines or (0, 0), c.scope or ""),
            )
        ),
    )
