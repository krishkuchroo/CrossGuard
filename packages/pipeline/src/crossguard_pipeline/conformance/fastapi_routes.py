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
  ``Annotated[T, Depends(x)]`` (also through a module-level alias of it with
  one static binding in the same module), the decorator's ``dependencies=[...]``, router,
  include and app ``dependencies=[...]``, and the same declarations on each
  dependency function's (or class ``__init__``'s) own parameters, breadth
  first to depth 16. A dependency expression that does not resolve to one
  definition (``resolve_qualified_name``) is kept as a marker (``UNREAD``) and
  its own dependencies are not followed, so it can never satisfy a rule; the
  differential sees by the marker when such a dependency is taken away.

Everything the adapter cannot read is a ``RouteConstruct`` with a closed
reason, never a route and never dropped: ``add_api_route``, ``add_route``,
``add_websocket_route``, ``add_api_websocket_route`` and ``mount`` calls;
Starlette ``route`` / ``websocket_route`` decorators; a non-literal path,
prefix or ``dependencies`` value (a ``**`` argument counts as non-literal); a
route on a router that does not resolve; an ``include_router`` whose routers do
not resolve or that sits inside an ``if``, ``try``, loop, ``with`` or
``match``; a router no app reaches; a router name bound more than once in its
scope; a class derived from a router class; an include cycle; more routes than
the walk lists (``include-limit``, no location); any
``dependency_overrides`` in a file that is not a test file; a module that
cannot be read, that mentions ``fastapi`` or ``starlette`` and does not parse,
or that has a class name too long for its private names to be read; and a tree
too deeply nested to analyse (``analysis-limit``, the whole table). A route
whose chain holds a non-literal value is a construct at its handler with that
reason, as well as the construct at the value's own site.
A module or package named like a framework module inside a regular package
(``zzapp/typing.py``) is ``framework-module-in-package``: it shadows only when a
file of that directory is run as a script, so the table is still read.

What makes a construct new. The differential asks whether the diff touches the
construct's lines, or its ``span`` when it has one. A construct that stands for
one route handler has the handler's whole definition as its span, and so has a
hook written as a decorator (``@R.middleware(...)``), because the body is what
answers the request. A ``for`` over ``R.routes`` that is a violation has its
whole function (outside a function, the whole ``for``), because its loop name
may be used anywhere there.

Router uses (fail closed). Every reference to a known router object (a name,
or a dotted name through an import, that resolves to a router the adapter
tracks) must be one of the forms the adapter reads; any other reference is a
construct. The list is closed. The understood forms are:

* ``@R.<route method>(...)`` (or a Starlette ``route`` / ``websocket_route``
  decorator, itself a construct) directly in a ``def``'s decorator list; a
  handler that also carries any other decorator, above or below, gives a
  ``handler-decorated`` construct as well as its routes (fail closed: a
  decorator can replace the handler, and ``functools.wraps`` is not told
  apart; the routes are kept so that a dependency missing from the ``def``
  itself is still found);
* ``R.include_router(...)``, and ``R`` as the router argument of an
  ``include_router`` call;
* ``R.add_*(...)`` and ``R.mount(...)`` calls (themselves constructs);
* ``R.dependency_overrides`` (judged by the test-surface rule above) and
  ``R.state``;
* ``FastAPI(lifespan=f)`` with ``f`` the literal ``None``, or the name of one
  function: a ``def`` of the same file, or a module-level one of the tree
  through one import, with one binding, no decorator but
  ``contextlib.asynccontextmanager`` (in a tree with no ``contextlib`` of its
  own), and a first plain positional parameter that can be followed (below).
  FastAPI passes the app as that parameter, so every use of it is judged as a
  use of a router. Any other value, and ``lifespan=`` on ``APIRouter(...)``, is
  ``router-hook``;
* ``@R.on_event(...)`` directly in a ``def``'s decorator list;
* ``R.add_middleware(C, ...)`` with ``C`` one of four framework middleware
  classes (CORS, GZip, TrustedHost, HTTPSRedirect), named through one import
  binding of ``fastapi.middleware.<module>`` or ``starlette.middleware.<module>``;
* a plain alias: ``name = R`` or ``name: T = R`` directly in a module or
  function body, where ``name`` has one binding and can be followed (below). The
  alias is that router: routes on it, includes of it and through it, and its
  uses in other modules. A chain holds at most four aliases;
* reading ``R.routes``: ``len(R.routes)`` with the builtin, and ``R.routes`` as
  the iterable of a comprehension, or of a ``for`` in a function body, over one
  plain name T that is only read. T may give a route fact (``T.path`` or
  ``getattr(T, "path")`` with the fact in ``_ROUTE_FACTS``), be the first argument
  of the builtins ``print``, ``repr``, ``str``, ``hasattr``, or ``isinstance``
  with framework classes, stand in an f-string, or be the target of another
  loop. This is asked of every T that sees the loop: the whole comprehension, or
  the whole function and the functions nested in it, after the loop too. A
  ``for`` at module or class level stays ``router-internals``, because its loop
  name is an attribute any other module can reach, and the adapter would have
  to read them all to know what is done with it;
* ``return R``; ``uvicorn.run(R, ...)``; and in a test-surface file that no
  production module imports, ``R`` as an argument of any call
  (``TestClient(app)``).

Forms that can answer a request with no route dependency running are constructs
whose reason says so:

* ``middleware-may-answer-request``: ``@R.middleware(...)`` on a ``def``,
  ``R.add_middleware(...)`` with anything but the four classes above, and the
  ``middleware=`` keyword of a ``FastAPI`` / ``APIRouter`` call;
* ``exception-handler-may-answer-request``: ``@R.exception_handler(...)`` on a
  ``def``, ``R.add_exception_handler(...)`` and the ``exception_handlers=``
  keyword;
* ``mounted-app-not-route-checked``: ``R.mount(...)``. The mounted app's own
  routes are still read, as that app's.

In a file that imports ``fastapi`` or ``starlette`` these methods (the two
decorators on a ``def``, ``add_middleware``, ``add_exception_handler``,
``mount``), and the other ``add_*`` calls, count on any object, known router or
not: ``self.app``, ``create_app()``, the parameter of a ``register(app)``.

Names that can be followed. Routers are keyed by file, scope and variable name;
two functions of one name are two scopes. A router bound in a class body, or
under a name that another scope can bind (the function declares it ``global``
or ``nonlocal``, or a scope inside its own declares it so), is not followed. It
is ``untracked-router`` where it is created. Its routes and includes are in the
table all the same, so that a change elsewhere that takes a guard from them is
a new finding, and each is a construct as well: ``unresolved-router`` and
``unresolved-include``. An alias of it, or under such a name, is
``router-aliased``. A router whose name has a second binding is
``router-rebound`` and is kept in the table in the same way; which of its values
a route is reached through is not known, so every route reached through it,
also by an include, is a ``router-rebound`` construct as well. One whose factory
may be something else (a second binding of ``FastAPI``, a star import beside
it) is ``untracked-router`` and is not in the table. Every other use of any of
these names is judged as for a tracked router: only new findings gate, so a use
that a pull request adds must be a finding of its own also when the router was
there before.

What a name may mean. A use is judged whenever its name may be a router by
Python's own lookup, outward from the scope of the use; a second binding hides
nothing. In each scope the name counts when it is a router or an accepted alias
there, is not followed there, or any import of it there, also in a compound
statement or a star import, leads to a module-level router, followed or not.
Where several files have the module path of the import, each of them counts,
whatever source root it is under, and a module path of more than
``MODULE_DEPTH_LIMIT`` parts counts without being looked up. The search ends at
a function that binds the name itself. It goes on at module
level from a class body that binds the name, for what stands directly in that
body, and from a scope that declares it ``global``. A comprehension's loop
name, and a ``global`` in a nested definition, bind nothing in the scope around
them; inside the comprehension the loop name is its own and is not judged.
Where a name can mean two things, each is judged. An import that gives a router
a name in a class body, or under a name the function declares ``global`` or
``nonlocal``, is ``router-aliased``. Only an expression that holds the name of
a known router is resolved; past ``IMPORT_TARGET_LIMIT`` import targets of its
first name it counts as that router without being resolved.

What excuses something is asked the other way round. A framework name, a
dependency or a lifespan function counts only when its name has one meaning
where it stands: one binding, which no nested scope can bind again, and in a
class body no second reading (``_one_meaning``).

Anything else is a construct with a reason: a route method used other than as
a decorator on a ``def`` (``app.get(p)(fn)``, ``g = app.get(p)``)
``route-method-not-decorator``; ``.routes`` / ``.router`` / ``.route_class``
``router-internals``; a startup or lifespan hook, or a middleware or exception
handler attribute, used in any form not named above ``router-hook``;
``getattr`` / ``setattr`` / ``delattr`` / ``vars`` / ``hasattr`` on it
``dynamic-attribute``; binding it to another name ``router-aliased``; passing
it to another call ``router-passed-to-call``; any use inside a ``lambda`` or
any other use ``router-used-in-unknown-way``.
Besides: a ``FastAPI`` / ``APIRouter`` call that does not bind one tracked
name is ``untracked-router``; its ``routes=`` keyword is ``routes-argument``
and its ``on_startup=``, ``on_shutdown=``, ``default=``, ``route_class=`` or
``dependency_overrides_provider=`` keyword is ``router-hook``; constructing a
Starlette or FastAPI route or application object (``APIRoute``, ``Route``,
``WebSocketRoute``, ``Mount``, ``Host``, ``Router``, ``Starlette``) is
``route-object`` (by resolved name, and by the last name segment in a file
that imports ``fastapi`` or ``starlette``); subclassing one is
``router-subclass``; ``getattr`` on a ``fastapi`` / ``starlette`` module is
``dynamic-attribute``, and so is a store or delete on an attribute reached
through an import of them (``APIRoute.get_route_handler = fn``), over its whole
statement; ``importlib.import_module`` / ``__import__`` of a
literal ``fastapi`` / ``starlette`` name is ``dynamic-framework-import``.

Stated gaps that give constructs, not routes: conditional includes add no
edge; Starlette routing is not modelled; a route decorator on a router
re-exported through a package ``__init__``, or on a router returned by a
function, is ``unresolved-router``.

Known bypasses that give no construct (each has a strict expected-fail test,
``test_known_bypasses.py``, ``test_router_uses.py``, ``test_router_forms.py`` or
the file named, under ``tests/conformance``):

* the call form (``X.get(p)(fn)``) and ``X.router.routes`` on a router the
  adapter does not track, and in a file that imports neither ``fastapi`` nor
  ``starlette`` also ``X.add_*``, ``X.mount`` and the hook decorators:
  re-exported through a package ``__init__`` or any other module, returned by a
  function (``get_app().get(...)``; also the parameter of an accepted lifespan
  function, returned by a function nested there), made from an aliased base
  class, from a factory that another module of the tree re-exports, through
  ``FastAPI.__new__`` or ``type(...)``, reached through a non-literal
  ``importlib.import_module``, through a module kept under another name
  (``n = m``, a class attribute, a parameter), or a parameter of a helper that a
  test file calls with the router;
* the same uses added through a place that is not followed, of a router that is
  a construct already: the parameter of a helper that is given the router, an
  attribute (``self.app``, ``H.app``), a container item, a name bound together
  with others (``app = application = FastAPI()``, ``app, x = FastAPI(), 1``), by
  a walrus or to one of two calls, a kept ``R.routes``, a refused alias, and in
  the function that owns the name of a router that a function inside it makes
  under ``nonlocal``;
* ``X.add_*`` and ``X.mount`` on the parameter of a ``lambda``;
* a guard taken elsewhere from the routes of an app made in one of these ways
  (from their router, an include or a sub-dependency): the routes are
  ``unreachable-router`` already, and not in the table;
* a router reached without naming it: ``request.app``, ``getattr(m, "app")`` on
  its module, ``sys.modules[...]``, ``gc``, ``globals()``,
  ``importlib.import_module('m').app``, ``__import__``, ``exec`` and ``eval`` of
  a string. The same holds inside a loop over ``R.routes`` that is accepted:
  ``exec``, ``locals()``, a frame or a closure cell, and a replaced builtin
  (``builtins.print = fn``) reach the route without naming T;
* library code replaced in another form than a plain store or ``setattr``: on
  another name of a framework class (``R = APIRoute``) or one with a second
  binding, through ``__dict__``, with ``mock.patch.object``, or with ``setattr``
  where that name has a second binding; and for an accepted lifespan function,
  ``contextlib.asynccontextmanager``, the function's own ``__code__`` or the
  attribute of its module replaced;
* a framework module imported with a non-literal name;
* a change in another place to what a finding is about: the definition of a
  decorator, the class given to ``add_middleware`` or the function given to
  ``add_exception_handler``. The finding stays pre-existing
  (``test_handler_span.py``). So does that of a hook cut to the text of another
  hook that the same pull request removes.
"""

from __future__ import annotations

import ast
import importlib.machinery
import os
from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass, field
from enum import StrEnum
from graphlib import CycleError, TopologicalSorter
from typing import Final, Literal

from ..analysis.imports import package_of
from ..analysis.pysource import split_lines
from .pytree import (
    STAR,
    Binding,
    BindingKind,
    PythonTree,
    Symbol,
    Unresolved,
    around,
    bindings_of,
    definition_node,
    import_targets,
    parameters,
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
_FACTORIES: Final = APP_FACTORIES | ROUTER_FACTORIES


def _starts(names: frozenset[str]) -> dict[str, frozenset[str]]:
    """What may stand before each end of a dotted name: ``FastAPI`` ends
    ``fastapi.FastAPI`` after ``fastapi``. The empty end has the whole names."""
    found: dict[str, set[str]] = {"": set(names)}
    for name in names:
        parts = name.split(".")
        for at in range(1, len(parts)):
            found.setdefault(".".join(parts[at:]), set()).add(".".join(parts[:at]))
    return {end: frozenset(starts) for end, starts in found.items()}


_FACTORY_STARTS: Final = _starts(_FACTORIES)
DEPENDS: Final = frozenset(
    {"fastapi.Depends", "fastapi.Security", "fastapi.params.Depends", "fastapi.params.Security"}
)
ANNOTATED: Final = frozenset({"typing.Annotated", "typing_extensions.Annotated"})
FRAMEWORK_MODULES: Final = frozenset({"fastapi", "starlette"})
SHADOWABLE_MODULES: Final = frozenset(
    {"fastapi", "starlette", "uvicorn", "typing", "typing_extensions"}
)
"""Top-level modules whose names the adapter resolves by text (``Depends``,
``FastAPI``, ``CORSMiddleware``, ``uvicorn.run``, ``Annotated``)."""
DEPENDENCY_DEPTH: Final = 16
MAX_CHAIN_VISITS: Final = 100_000
"""Includes read and routes listed under them, per tree: routers that each include
the next one twice, under two prefixes, double both. Past it the walk stops with
one ``INCLUDE_LIMIT`` construct. A router that is reached again with the same
prefix and dependencies is not listed again."""
MODULE_DEPTH_LIMIT: Final = 16
"""The longest module path that is looked up; a longer one counts as a router."""
UNREAD: Final = "?"
"""What the name of a marker for a dependency that is not read starts with."""
ALIAS_CHAIN_LIMIT: Final = 4
"""The most plain aliases between a name and its router."""
IMPORT_TARGET_LIMIT: Final = 16
"""The most import targets of one name (star imports counted) that each use of
it is resolved against. Past it, an expression that holds the name of a known
router counts as that router, so the work per use stays bounded."""
LIFESPAN_DECORATOR: Final = "contextlib.asynccontextmanager"
"""The one decorator a lifespan function may have and still be read."""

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
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_SHARED_LEAVES = (ast.expr_context, ast.boolop, ast.operator, ast.unaryop, ast.cmpop)


class UnresolvableRoute(StrEnum):
    """Why a construct is not a route (D-20)."""

    ADD_API_ROUTE = "add-api-route"
    ADD_ROUTE = "add-route"
    ADD_WEBSOCKET_ROUTE = "add-websocket-route"
    ADD_API_WEBSOCKET_ROUTE = "add-api-websocket-route"
    MOUNTED_APP_NOT_ROUTE_CHECKED = "mounted-app-not-route-checked"
    """``R.mount(...)``: the mounted application answers every request under its
    path, and no dependency of the application around it runs."""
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
    INCLUDE_LIMIT = "include-limit"
    """The includes give more routes than ``MAX_CHAIN_VISITS``, so the table does not
    hold them all. The differential counts it as new whenever a pull request
    changes a Python file: an unfinished table cannot show what changed."""
    DEPENDENCY_OVERRIDES = "dependency-overrides"
    UNPARSABLE_MODULE = "unparsable-module"
    NO_HEAD_CHECKOUT = "no-head-checkout"
    ROUTE_METHOD_NOT_DECORATOR = "route-method-not-decorator"
    ROUTER_INTERNALS = "router-internals"
    ROUTER_HOOK = "router-hook"
    MIDDLEWARE_MAY_ANSWER_REQUEST = "middleware-may-answer-request"
    """A middleware runs before routing and can return a response itself, so no
    route dependency runs for that request."""
    EXCEPTION_HANDLER_MAY_ANSWER_REQUEST = "exception-handler-may-answer-request"
    """An exception handler can turn the refusal a dependency raised into any
    response."""
    ROUTES_ARGUMENT = "routes-argument"
    ROUTE_OBJECT = "route-object"
    DYNAMIC_ATTRIBUTE = "dynamic-attribute"
    DYNAMIC_FRAMEWORK_IMPORT = "dynamic-framework-import"
    ROUTER_ALIASED = "router-aliased"
    ROUTER_PASSED = "router-passed-to-call"
    UNTRACKED_ROUTER = "untracked-router"
    ROUTER_UNKNOWN_USE = "router-used-in-unknown-way"
    ANALYSIS_LIMIT = "analysis-limit"
    """The tree is too deeply nested to analyse (``RecursionError`` or
    ``MemoryError``); the table then holds this construct and no route."""
    FRAMEWORK_SHADOWED = "framework-shadowed"
    """The tree holds a module or package that would shadow a framework module
    the adapter resolves names through (``SHADOWABLE_MODULES``); the table then
    holds this construct and no route."""
    FRAMEWORK_MODULE_IN_PACKAGE = "framework-module-in-package"
    """A module or package named like one of ``SHADOWABLE_MODULES`` inside a
    regular package. It shadows the framework only when a file of that
    directory is run as a script, so the routes are still read."""
    HANDLER_DECORATED = "handler-decorated"
    """The handler carries a decorator other than route decorators of known
    routers (above or below them); it may replace the function whose
    parameters the adapter read. The handler's routes are in the table too."""
    ANALYSIS_ERROR = "analysis-error"
    """The analysis of the tree raised an unexpected exception; the table then
    holds this construct and no route (fail closed, never an exception out of
    the stage)."""


_ADD_CALLS: Final = {
    "add_api_route": UnresolvableRoute.ADD_API_ROUTE,
    "add_route": UnresolvableRoute.ADD_ROUTE,
    "add_websocket_route": UnresolvableRoute.ADD_WEBSOCKET_ROUTE,
    "add_api_websocket_route": UnresolvableRoute.ADD_API_WEBSOCKET_ROUTE,
    "mount": UnresolvableRoute.MOUNTED_APP_NOT_ROUTE_CHECKED,
}
_STARLETTE_DECORATORS: Final = frozenset({"route", "websocket_route"})
_DECORATOR_METHODS: Final = ROUTE_METHODS | _STARLETTE_DECORATORS
_PLAIN_ATTRIBUTES: Final = frozenset({"state", "dependency_overrides"})
"""Router attributes whose every use the adapter accepts (``dependency_overrides``
is judged by the test-surface rule)."""
_INTERNAL_ATTRIBUTES: Final = frozenset({"routes", "router", "route_class"})
_HOOK_ATTRIBUTES: Final = frozenset(
    {
        "middleware",
        "add_middleware",
        "user_middleware",
        "middleware_stack",
        "build_middleware_stack",
        "exception_handler",
        "add_exception_handler",
        "exception_handlers",
        "on_event",
        "add_event_handler",
        "on_startup",
        "on_shutdown",
        "lifespan_context",
        "router_lifespan",
        "default",
    }
)
"""Router attributes through which code can answer a request, or change the
route table at run time, without any route dependency running."""
_HOOK_KEYWORDS: Final = frozenset(
    {
        "middleware",
        "exception_handlers",
        "on_startup",
        "on_shutdown",
        "lifespan",
        "default",
        "route_class",
        "dependency_overrides_provider",
    }
)
"""``FastAPI(...)`` / ``APIRouter(...)`` keywords of the same kind."""
_KEYWORD_REASONS: Final = {
    "middleware": UnresolvableRoute.MIDDLEWARE_MAY_ANSWER_REQUEST,
    "exception_handlers": UnresolvableRoute.EXCEPTION_HANDLER_MAY_ANSWER_REQUEST,
}
"""The hook keywords with a reason of their own; the others are ``router-hook``."""
_DECORATOR_HOOKS: Final[dict[str, UnresolvableRoute | None]] = {
    "on_event": None,
    "middleware": UnresolvableRoute.MIDDLEWARE_MAY_ANSWER_REQUEST,
    "exception_handler": UnresolvableRoute.EXCEPTION_HANDLER_MAY_ANSWER_REQUEST,
}
"""What a hook attribute called as a decorator on a ``def`` gives."""
_ANSWER_CALLS: Final = {
    "add_middleware": UnresolvableRoute.MIDDLEWARE_MAY_ANSWER_REQUEST,
    "add_exception_handler": UnresolvableRoute.EXCEPTION_HANDLER_MAY_ANSWER_REQUEST,
}
"""The add calls that give a router something that can answer a request."""
_ROUTE_FACTS: Final = frozenset(
    {
        "path",
        "path_format",
        "name",
        "methods",
        "tags",
        "summary",
        "description",
        "operation_id",
        "unique_id",
        "include_in_schema",
        "deprecated",
        "status_code",
    }
)
"""What a loop over ``R.routes`` may read from a route. From none of these
values can the route's path, handler or dependencies be changed.
``dependencies``, ``dependant`` and ``endpoint`` are not here, because reading
them hands out the very objects the check is about: ``T.dependencies.clear()``
is only a read of ``T``. ``methods`` is here although it is the route's own
set: no check in this package judges a route's methods, which a pull request
can also declare openly."""
_READING_BUILTINS: Final = frozenset({"print", "repr", "str", "hasattr"})
"""Builtins that may take a route as their first argument: they give text or a
truth value, and keep nothing."""
_KNOWN_MIDDLEWARE: Final = frozenset(
    f"{package}.middleware.{module}.{name}"
    for package in FRAMEWORK_MODULES
    for module, name in (
        ("cors", "CORSMiddleware"),
        ("gzip", "GZipMiddleware"),
        ("trustedhost", "TrustedHostMiddleware"),
        ("httpsredirect", "HTTPSRedirectMiddleware"),
    )
)
"""Middleware classes that cannot answer a request with application content."""
_ROUTE_OBJECTS: Final = frozenset(
    {
        "fastapi.routing.APIRoute",
        "fastapi.routing.APIWebSocketRoute",
        "starlette.routing.Route",
        "starlette.routing.WebSocketRoute",
        "starlette.routing.Mount",
        "starlette.routing.Host",
        "starlette.routing.Router",
        "starlette.routing.BaseRoute",
        "starlette.applications.Starlette",
        "starlette.Starlette",
    }
)
_ROUTE_OBJECT_NAMES: Final = frozenset(name.rpartition(".")[2] for name in _ROUTE_OBJECTS)
_DYNAMIC_BUILTINS: Final = frozenset({"getattr", "setattr", "delattr", "vars", "hasattr"})
_DYNAMIC_IMPORTS: Final = frozenset({"importlib.import_module"})
_SERVERS: Final = frozenset({"uvicorn.run"})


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
    span: tuple[int, int] | None = None
    """The span the differential uses; the handler's whole definition for a
    construct that stands for one handler; ``None`` means use ``lines``."""


@dataclass(frozen=True)
class RouteTable:
    routes: tuple[Route, ...]
    unresolvable: tuple[RouteConstruct, ...]


# --- scopes -----------------------------------------------------------------


@dataclass(eq=False)
class _ScopeNames:
    """What the statements of one scope do to names.

    ``_Scope.bindings`` holds more: it counts a comprehension's loop names, and a
    ``global`` in a nested definition, as bindings of the scope around them.
    That is on the careful side where a name must have one binding. Here it would
    not be: neither binds anything there, and a search for what a name may mean
    must not end at them."""

    bound: set[str] = field(default_factory=set[str])
    declared_global: set[str] = field(default_factory=set[str])
    declared_nonlocal: set[str] = field(default_factory=set[str])
    imports: dict[str, set[str]] = field(default_factory=dict[str, set[str]])
    """The dotted names that imports anywhere in the scope give each name, and
    under ``STAR`` the modules of its star imports. A module's also holds the
    imports of a function or class body under a name declared ``global`` there."""
    loop_targets: set[int] = field(default_factory=set[int])
    """``id`` of every name a comprehension binds as its loop name."""

    def add(self, node: ast.AST, package: tuple[str, ...]) -> None:
        """Take in one node of ``_own_nodes``, which yields a node before its parts."""
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load) and id(node) not in self.loop_targets:
                self.bound.add(node.id)
        elif isinstance(node, ast.comprehension):
            self.loop_targets.update(id(name) for name in _stored_names(node.target))
        elif isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            self.bound.add(node.name)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            for name, target in import_targets(node, package):
                self.bound.add(name)
                self.imports.setdefault(name, set()).add(target)
        elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar):
            if node.name is not None:
                self.bound.add(node.name)
        elif isinstance(node, ast.MatchMapping):
            if node.rest is not None:
                self.bound.add(node.rest)
        elif isinstance(node, ast.Global):
            self.declared_global.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            self.declared_nonlocal.update(node.names)

    def binds(self, name: str) -> bool:
        """Whether ``name`` is a variable of this very scope."""
        return (
            name in self.bound
            and name not in self.declared_global
            and name not in self.declared_nonlocal
        )


@dataclass(eq=False)
class _Scope:
    file: str
    qualname: str
    key: str
    """``qualname``, with a number when an earlier scope of the file has it too:
    two functions of one name are two scopes, and so are what they bind."""
    kind: Literal["module", "function", "class"]
    node: ast.AST
    body: list[ast.stmt]
    parent: _Scope | None
    bindings: dict[str, tuple[Binding, ...]]
    names: _ScopeNames = field(default_factory=_ScopeNames)


def _stored_names(target: ast.expr) -> Iterable[ast.Name]:
    """The names a target binds: ``x`` in ``for x in xs``, none in ``for app.x in xs``."""
    for node in ast.walk(target):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            yield node


def _function_bindings(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, package: tuple[str, ...]
) -> dict[str, tuple[Binding, ...]]:
    found = {name: list(bs) for name, bs in scope_bindings(fn.body, package=package).items()}
    for param in parameters(fn.args):
        found.setdefault(param.arg, []).append(Binding(BindingKind.OTHER, fn))
    return {name: tuple(bs) for name, bs in found.items()}


def _own_nodes(scope: _Scope) -> Iterable[tuple[ast.AST, bool]]:
    """Every node evaluated in ``scope`` and whether it sits in a compound
    statement of that scope. Nested function and class bodies are skipped;
    what of them is evaluated here (``around``) is yielded."""
    stack: list[tuple[ast.AST, bool]] = [(stmt, False) for stmt in reversed(scope.body)]
    while stack:
        node, conditional = stack.pop()
        yield node, conditional
        if isinstance(node, _FUNCTIONS):
            stack.extend((child, conditional) for child in reversed(around(node)))
            continue
        if isinstance(node, ast.ClassDef):
            stack.extend((child, conditional) for child in reversed(around(node)))
            continue
        if isinstance(node, ast.Lambda):
            continue
        inner = conditional or isinstance(node, _CONDITIONAL)
        stack.extend((child, inner) for child in reversed(list(ast.iter_child_nodes(node))))


def _evaluated_nodes(scope: _Scope) -> Iterable[tuple[ast.AST, bool]]:
    """Every node evaluated in ``scope`` or in a ``lambda`` written there, and
    whether it sits in a ``lambda`` body. Like ``_own_nodes``, nested function
    and class bodies are skipped; their decorators, defaults, annotations,
    bases and keywords are yielded here."""
    stack: list[tuple[ast.AST, bool]] = [(stmt, False) for stmt in reversed(scope.body)]
    while stack:
        node, deferred = stack.pop()
        yield node, deferred
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            stack.extend((child, deferred) for child in reversed(around(node)))
            continue
        inner = deferred or isinstance(node, ast.Lambda)
        stack.extend((child, inner) for child in reversed(list(ast.iter_child_nodes(node))))


def _dotted(expr: ast.AST) -> list[str] | None:
    """``a.b.c`` as ``["a", "b", "c"]``; None for anything else. Iterative, so
    a long attribute chain cannot exhaust the stack."""
    parts: list[str] = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if not isinstance(expr, ast.Name):
        return None
    parts.append(expr.id)
    parts.reverse()
    return parts


def _lines(node: ast.AST) -> tuple[int, int]:
    """``node``'s first and last line; line 1 when it carries none (callers
    that can reach such a node look for an ancestor first)."""
    start = getattr(node, "lineno", None)
    start = start if isinstance(start, int) and start >= 1 else 1
    end = getattr(node, "end_lineno", None)
    return start, end if isinstance(end, int) and end >= start else start


def block_spans(module: ast.Module) -> Iterable[tuple[int, int]]:
    """The span of every definition and every ``for`` of a module: the blocks a
    route or a construct can have as its ``span``."""
    for node in ast.walk(module):
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            yield _definition_span(node)
        elif isinstance(node, ast.For | ast.AsyncFor):
            yield _lines(node)


def _definition_span(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
) -> tuple[int, int]:
    """The first decorator through the last line of the body."""
    start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    return start, node.end_lineno if node.end_lineno is not None else node.lineno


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
"""(file, scope key or "", variable name)."""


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
    followed: bool = True
    """False when its name is not ``_followable``. Its routes and includes are in
    the table all the same, and each is a construct as well."""
    routes: list[_RouteDef] = field(default_factory=list[_RouteDef])
    includes: list[_Include] = field(default_factory=list[_Include])


def _first_poison(*reasons: UnresolvableRoute | None) -> UnresolvableRoute | None:
    """The first reason a chain cannot be read; ``ROUTER_REBOUND``, under which
    a route is still read, only when there is no other."""
    rebound = UnresolvableRoute.ROUTER_REBOUND
    found = [reason for reason in reasons if reason is not None]
    return next((reason for reason in found if reason is not rebound), found[0] if found else None)


_Visit = tuple[_Router, str, frozenset[Symbol], UnresolvableRoute | None, tuple[_RouterKey, ...]]
"""(router, accumulated prefix, accumulated dependencies, poison, chain)."""


@dataclass(eq=False)
class _LoopIndex:
    """Every name of one file that ``_reads_a_fact`` refuses, in the order the
    nodes of the file are visited (a node before its parts, so the parts of an
    expression are one run of numbers)."""

    scopes: set[tuple[int, str]]
    """``id`` of a scope whose binding the name may mean, and the name."""
    numbers: dict[str, list[int]]
    """The name, and the visit numbers of its refused uses, ascending."""
    extents: dict[int, tuple[int, int]]
    """``id`` of a comprehension expression, and its first and last number."""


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
        self._parents: dict[int, ast.AST] = {}
        self._factory_calls: set[int] = set()
        """``id`` of every ``FastAPI(...)`` / ``APIRouter(...)`` call that binds
        one router name (tracked, or reported as rebound)."""
        self._router_names: set[str] = set()
        self._value_cache: dict[str, Symbol | None] = {}
        self._provided_elsewhere: dict[str, bool] = {}
        """A framework middleware name, and whether no module of the tree
        provides it."""
        self._elsewhere: set[tuple[int, str]] = set()
        """``id`` of a scope and a name bound there that a scope inside it (for a
        module, any function or class of the file) declares ``nonlocal`` or
        ``global``, and so may bind again."""
        self._decorated: dict[int, ast.AST] = {}
        """``id`` of every decorator, and the definition it stands on."""
        self._spans: dict[int, tuple[int, int]] = {}
        """``id`` of a definition, and its ``_definition_span``."""
        self._lambda_parameters: dict[str, set[str]] = {}
        """Per file, every parameter name of a ``lambda``. The scopes do not
        hold them, so ``_lookup`` cannot tell them from a builtin."""
        self._unfollowed: set[_RouterKey] = set()
        """Names a router was created under that resolve to nothing (rebound, or
        not ``_followable``). Only new findings gate, so leaving their uses
        unjudged would let a pull request add one to a router that was already
        reported."""
        self._aliases: dict[_RouterKey, _RouterKey] = {}
        """An accepted alias and the router it stands for."""
        self._alias_nodes: set[int] = set()
        """``id`` of every assignment that makes an accepted alias."""
        self._loop_indexes: dict[str, _LoopIndex] = {}
        self.own_contextlib = False
        """Whether the tree holds a module or package named ``contextlib``."""
        self._read_lifespans: set[int] = set()
        """``id`` of every ``FastAPI(...)`` call whose ``lifespan`` is read."""
        self._named_routers: dict[_RouterKey, bool] = {}
        """A name of a scope, and whether an import there makes it a known router."""
        self._module_routers: dict[str, bool] = {}
        """A dotted module-level name, and for each source root that has its module
        whether it is a router there (``_router_of_a_module``)."""
        self._inner: dict[int, ast.expr | None] = {}
        """``id`` of a node, and the answer of ``_inner_scope``."""
        self._loop_names: dict[int, frozenset[str]] = {}
        """``id`` of a comprehension, and the names its loops bind."""

    def construct(
        self,
        reason: UnresolvableRoute,
        file: str | None,
        lines: tuple[int, int] | None,
        scope: str | None,
        *,
        span: tuple[int, int] | None = None,
    ) -> None:
        self.constructs.add(RouteConstruct(reason, file, lines, scope or None, span))

    # Pass 1: scopes and routers.

    def load(self) -> None:
        for rel in self.tree.files:
            module = self.tree.module(rel)
            if module is None:
                data = self.tree.source(rel)
                if data is None or any(name.encode() in data for name in FRAMEWORK_MODULES):
                    self.construct(UnresolvableRoute.UNPARSABLE_MODULE, rel, None, None)
                continue
            if rel in self.tree.unread_names:
                self.construct(UnresolvableRoute.UNPARSABLE_MODULE, rel, None, None)
            self._build_scopes(rel, module)
            lambda_parameters = self._lambda_parameters.setdefault(rel, set())
            for node in ast.walk(module):
                for child in ast.iter_child_nodes(node):
                    self._parents[id(child)] = node
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                elif isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
                    self._decorated.update((id(d), node) for d in node.decorator_list)
                elif isinstance(node, ast.Lambda):
                    lambda_parameters.update(p.arg for p in parameters(node.args))
                if any(name.split(".")[0] in FRAMEWORK_MODULES for name in names):
                    self.framework_files.add(rel)
        for scopes in self.file_scopes.values():
            for scope in scopes:
                self._find_routers(scope)
        self._find_aliases()

    def _build_scopes(self, rel: str, module: ast.Module) -> None:
        package = package_of(rel)
        root = _Scope(
            rel, "", "", "module", module, module.body, None, self.tree.module_bindings(rel) or {}
        )
        ordered = [root]
        pending = [root]
        seen: Counter[str] = Counter()
        while pending:
            scope = pending.pop()
            if isinstance(scope.node, _FUNCTIONS):
                scope.names.bound.update(p.arg for p in parameters(scope.node.args))
            for node, _ in _own_nodes(scope):
                scope.names.add(node, package)
                if not isinstance(node, (*_FUNCTIONS, ast.ClassDef)) or node is scope.node:
                    continue
                name = self.tree.written_name(node)
                qualname = f"{scope.qualname}.{name}" if scope.qualname else name
                key = f"{scope.key}.{node.name}" if scope.key else node.name
                seen[key] += 1
                if seen[key] > 1:
                    key = f"{key}#{seen[key]}"  # no identifier holds a ``#``
                kind: Literal["class", "function"]
                if isinstance(node, ast.ClassDef):
                    kind, bindings = "class", scope_bindings(node.body, package=package)
                else:
                    kind, bindings = "function", _function_bindings(node, package)
                child = _Scope(rel, qualname, key, kind, node, node.body, scope, bindings)
                self.scopes[(rel, key)] = child
                ordered.append(child)
                pending.append(child)
            for name in scope.names.declared_global & scope.names.imports.keys():
                root.names.imports.setdefault(name, set()).update(scope.names.imports[name])
            if scope is root:
                continue  # ``global`` in a module body says nothing
            self._elsewhere.update((id(root), name) for name in scope.names.declared_global)
            outer = scope.parent if scope.names.declared_nonlocal else None
            while outer is not None:
                self._elsewhere.update((id(outer), n) for n in scope.names.declared_nonlocal)
                outer = outer.parent if outer.parent is not root else None
        self.scopes[(rel, "")] = root
        self.file_scopes[rel] = ordered

    def _find_routers(self, scope: _Scope) -> None:
        for node, _ in _own_nodes(scope):
            if isinstance(node, ast.Call):
                self._find_lifespan(scope, node)
                continue
            if isinstance(node, ast.ClassDef):
                factories = APP_FACTORIES | ROUTER_FACTORIES | _ROUTE_OBJECTS
                if any(
                    self._qualified(scope, base) in factories or self._may_make_router(scope, base)
                    for base in node.bases
                ):
                    reason, span = UnresolvableRoute.ROUTER_SUBCLASS, self._span(node)
                    self.construct(reason, scope.file, _lines(node), scope.qualname, span=span)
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
                if self._may_make_router(scope, value.func):
                    self._leave(scope, target.id)
                continue
            self._factory_calls.add(id(value))
            lines = _lines(node)
            key = (scope.file, scope.key, target.id)
            refused: UnresolvableRoute | None = None
            if len(bindings_of(scope.bindings, target.id)) != 1:
                refused = UnresolvableRoute.ROUTER_REBOUND
            elif not self._followable(scope, target.id):
                refused = UnresolvableRoute.UNTRACKED_ROUTER
            if refused is not None:
                self.construct(refused, scope.file, lines, scope.qualname)
                self._leave(scope, target.id)
            prefix, dependencies, poison = self._router_options(scope, value)
            if poison is not None:
                self.construct(poison, scope.file, lines, scope.qualname)
            if refused is UnresolvableRoute.ROUTER_REBOUND:
                # Which value the name has where a route is reached is not known,
                # so the options read here excuse nothing by themselves: every
                # route reached through this router is a construct as well.
                poison = poison or refused
            self.routers[key] = _Router(
                key, factory in APP_FACTORIES, prefix, dependencies, poison, refused is None
            )
            self._router_names.add(target.id)

    def _leave(self, scope: _Scope, name: str) -> None:
        """Note the name of a router that is not followed. Every use of it is
        judged all the same, also in the module when ``scope`` declares it
        ``global``, and where another file imports it."""
        self._router_names.add(name)
        self._unfollowed.add((scope.file, scope.key, name))
        if name in scope.names.declared_global:
            self._unfollowed.add((scope.file, "", name))

    def _find_lifespan(self, scope: _Scope, call: ast.Call) -> None:
        """Accept ``FastAPI(lifespan=...)`` when the value is ``None``, or one
        function of the tree whose first parameter can be followed.

        FastAPI calls the function with the app, so the parameter is judged like
        the name of a router. The anchor is the module's own ``def`` and import
        statements: a value that is not read this way stays a ``router-hook``."""
        value = _keyword(call, "lifespan")
        if value is None or self._qualified(scope, call.func) not in APP_FACTORIES:
            return
        if isinstance(value, ast.Constant) and value.value is None:
            self._read_lifespans.add(id(call))
            return
        found = self._one_function(scope, value)
        if found is None or not isinstance(found.node, _FUNCTIONS) or found.parent is None:
            return
        fn = found.node
        if len(fn.decorator_list) > 1:
            return
        for decorator in fn.decorator_list:
            if self.own_contextlib or (self._surely(found.parent, decorator) != LIFESPAN_DECORATOR):
                return
        first = next(iter([*fn.args.posonlyargs, *fn.args.args]), None)
        if first is None or not self._followable(found, first.arg):
            return
        self._unfollowed.add((found.file, found.key, first.arg))
        self._read_lifespans.add(id(call))

    def _one_function(self, scope: _Scope, expr: ast.expr) -> _Scope | None:
        """The scope of the one ``def`` that ``expr`` names: one of the same file
        by its plain name, or a module-level one through one import."""
        parts = _dotted(expr)
        hit = self._one_meaning(scope, expr)
        if parts is None or hit is None:
            return None
        owner, binding = hit
        if not self._followable(owner, parts[0]):
            return None
        if binding.kind is BindingKind.IMPORT:
            symbol = self._symbol(scope, expr)
            if symbol is None or "." in symbol.name:
                return None
            key = (symbol.file, symbol.name)
        elif binding.kind is BindingKind.DEFINITION and len(parts) == 1:
            key = (owner.file, f"{owner.key}.{parts[0]}" if owner.key else parts[0])
        else:
            return None
        return self.scopes.get(key)

    def _followable(self, scope: _Scope, name: str) -> bool:
        """Whether ``name`` bound in ``scope`` is the only name of what it holds.

        In a class body the object is also an attribute of the class. Where the
        scope declares the name ``global`` or ``nonlocal`` it is a variable of
        another scope, and where a scope inside it does, that scope can bind it
        again. A ``global`` in another function is about another variable, and
        one in a module body says nothing."""
        if scope.kind == "class" or (id(scope), name) in self._elsewhere:
            return False
        return scope.kind == "module" or scope.names.binds(name)

    def _find_aliases(self) -> None:
        """Accept plain aliases of known routers, one link of a chain per pass.

        A pass resolves with the aliases of the passes before it only, so what
        is accepted does not depend on the order files are read in, and pass k
        accepts exactly the chains of k links."""
        candidates: list[tuple[_Scope, ast.stmt, str, ast.expr]] = []
        for scopes in self.file_scopes.values():
            for scope in scopes:
                for node, conditional in _own_nodes(scope):
                    if conditional:
                        continue
                    target: ast.expr | None = None
                    value: ast.expr | None = None
                    if isinstance(node, ast.Assign) and len(node.targets) == 1:
                        target, value = node.targets[0], node.value
                    elif isinstance(node, ast.AnnAssign):
                        target, value = node.target, node.value
                    if (
                        isinstance(target, ast.Name)
                        and value is not None
                        and _dotted(value) is not None
                        and len(bindings_of(scope.bindings, target.id)) == 1
                        and self._followable(scope, target.id)
                        and (scope.file, scope.key, target.id) not in self.routers
                    ):
                        assert isinstance(node, ast.stmt)
                        candidates.append((scope, node, target.id, value))
        for _ in range(ALIAS_CHAIN_LIMIT):
            accepted: list[tuple[_Scope, ast.stmt, str, _RouterKey]] = []
            waiting: list[tuple[_Scope, ast.stmt, str, ast.expr]] = []
            for scope, node, name, value in candidates:
                router = self._router_for(scope, value)
                if router is None or not router.followed:
                    waiting.append((scope, node, name, value))
                else:
                    accepted.append((scope, node, name, router.key))
            if not accepted:
                return
            for scope, node, name, key in accepted:
                self._aliases[(scope.file, scope.key, name)] = key
                self._alias_nodes.add(id(node))
                self._router_names.add(name)
            candidates = waiting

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

    def _one_meaning(self, scope: _Scope, expr: ast.AST) -> tuple[_Scope, Binding] | None:
        """The one binding the first name of ``expr`` can have where it stands, and
        its scope. For an answer that excuses something, so None when a scope
        inside that one declares the name ``nonlocal`` and may bind it again
        (``bindings`` does not hold that), and for a name of a class body when it
        can mean another one: the body reads the module's name until it binds its
        own, and a comprehension there never sees the class's."""
        while isinstance(expr, ast.Attribute):
            expr = expr.value
        hit = self._lookup(scope, expr.id) if isinstance(expr, ast.Name) else None
        if not isinstance(expr, ast.Name) or hit is None or len(hit[1]) != 1:
            return None
        if (id(hit[0]), expr.id) in self._elsewhere:
            return None
        if hit[0].kind == "class" and (
            bindings_of(self.scopes[(scope.file, "")].bindings, expr.id)
            or self._inner_scope(expr) is not None
        ):
            return None
        return hit[0], hit[1][0]

    def _surely(self, scope: _Scope, expr: ast.AST) -> str | None:
        """``_qualified`` for an answer that excuses something (``_one_meaning``)."""
        return None if self._one_meaning(scope, expr) is None else self._qualified(scope, expr)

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

    def _may_make_router(self, scope: _Scope, expr: ast.AST) -> bool:
        """Whether some import of the name gives ``expr`` a router factory, also
        where the name has a second binding or a star import stands beside it."""
        parts = _dotted(expr)
        if parts is None:
            return False
        targets = _FACTORY_STARTS.get(".".join(parts[1:]), frozenset[str]())
        stars = _FACTORY_STARTS.get(".".join(parts), frozenset[str]())
        current: _Scope | None = scope if targets or stars else None
        while current is not None:
            imports = current.names.imports
            if (current.kind != "class" or current is scope) and not (
                targets.isdisjoint(imports.get(parts[0], ()))
                and stars.isdisjoint(imports.get(STAR, ()))
            ):
                return True
            if current.kind == "function" and current.names.binds(parts[0]):
                return False
            current = current.parent
        return False

    def _symbol(self, scope: _Scope, expr: ast.AST) -> Symbol | None:
        """The one definition ``expr`` names, through imports or in its module."""
        parts = _dotted(expr)
        hit = self._one_meaning(scope, expr)
        if parts is None or hit is None:
            return None
        owner, binding = hit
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
        if hit is None:
            return None
        owner, binding = hit[0], hit[1][0]
        if len(parts) == 1:
            # Also a router whose name has a second binding: it is not followed,
            # and its routes and includes are in the table all the same.
            local = self._known((owner.file, owner.key, parts[0]))
            if local is not None:
                return local
        if len(hit[1]) != 1:
            return None
        if binding.kind is BindingKind.IMPORT and binding.target is not None:
            return self._imported_router(".".join([binding.target, *parts[1:]]))
        return None

    def _imported_router(self, qualname: str) -> _Router | None:
        """The module-level router ``qualname`` names, if it is a tracked one."""
        if qualname.rpartition(".")[2] not in self._router_names:
            return None
        if qualname not in self._value_cache:
            found = resolve_module_value(self.tree, qualname)
            self._value_cache[qualname] = found if isinstance(found, Symbol) else None
        symbol = self._value_cache[qualname]
        return None if symbol is None else self._known((symbol.file, "", symbol.name))

    def _known(self, key: _RouterKey) -> _Router | None:
        """The router created under ``key``, or that an accepted alias is."""
        return self.routers.get(self._aliases.get(key, key))

    # What a name may mean. ``_lookup`` and ``_router_for`` answer when a name has
    # one meaning; whether a use is judged must not depend on that.

    def _router_parts(self, scope: _Scope, name: ast.Name) -> Iterable[ast.expr]:
        """The parts of the dotted expression at ``name`` that may be a router,
        the shortest of a scope first: ``app`` itself, or ``m.app``.

        This is Python's own lookup, outward from ``scope``, with every import of
        the name in a scope taken as a possible meaning. It ends at a function
        that binds the name. A class body that binds it reads the module's
        variable until it does, never an enclosing function's; what is nested in
        a class body does not see its names. A ``global`` goes on at module
        level, after the scope itself: a router created under it is recorded
        there."""
        module = self.scopes[(scope.file, "")]
        current: _Scope | None = scope
        loop_name: bool | None = None
        while current is not None:
            if current.kind == "class" and current is not scope:
                current = current.parent
                continue
            for part in self._parts_in(current, name):
                if loop_name is None:
                    loop_name = self._is_loop_name(name)
                if loop_name:
                    return
                yield part
            if current is module:
                return
            if name.id in current.names.declared_global:
                current = module
            elif not current.names.binds(name.id):
                current = current.parent
            elif current.kind == "function":
                return
            else:
                current = module if self._inner_scope(name) is None else current.parent

    def _parts_in(self, owner: _Scope, name: ast.Name) -> Iterable[ast.expr]:
        """``_router_parts`` if the name is the one ``owner`` binds.

        Only an expression with the name of a known router in it is resolved, so
        a file with many imports does not make its other names routers."""
        if self._names_a_router(owner, name.id):
            yield name
        targets = owner.names.imports.get(name.id, set())
        stars = owner.names.imports.get(STAR, set())
        if not targets and not stars:
            return
        over = len(targets) + len(stars) > IMPORT_TARGET_LIMIT
        expr: ast.expr = name
        rest = ""
        for step in range(self.tree.depth):  # no module path is longer
            parent = self._parents.get(id(expr))
            if not isinstance(parent, ast.Attribute) or parent.value is not expr:
                return
            expr = parent
            rest = f"{rest}.{parent.attr}"
            if parent.attr not in self._router_names:
                continue
            if step >= MODULE_DEPTH_LIMIT:  # not looked up: it counts, once
                yield expr
                return
            if (
                over
                or any(self._router_of_a_module(target + rest) for target in targets)
                or any(self._router_of_a_module(f"{star}.{name.id}{rest}") for star in stars)
            ):
                yield expr

    def _names_a_router(self, owner: _Scope, name: str) -> bool:
        """Whether ``name`` bound in ``owner`` may itself be a router."""
        key = (owner.file, owner.key, name)
        if key in self._unfollowed or self._known(key) is not None:
            return True
        if key not in self._named_routers:
            imports = owner.names.imports
            stars = imports.get(STAR, set()) if name in self._router_names else set[str]()
            self._named_routers[key] = (
                len(stars) > IMPORT_TARGET_LIMIT
                or any(self._router_of_a_module(target) for target in imports.get(name, ()))
                or any(self._router_of_a_module(f"{star}.{name}") for star in stars)
            )
        return self._named_routers[key]

    def _router_of_a_module(self, qualname: str) -> bool:
        """Whether the module-level name ``qualname`` of an import may be a
        router, followed or not.

        Files under several source roots can have one module path. Which of them an
        import finds depends on how the code is started, so every one of them
        counts: the name may be a router when one of them has a router under it."""
        module, _, name = qualname.rpartition(".")
        if name not in self._router_names:
            return False
        parts = module.split(".")
        files = self.tree.modules_for(parts)
        if not files:  # not kept: a file can hold very many such names
            return False
        if qualname not in self._module_routers:
            self._module_routers[qualname] = any(
                (rel, "", name) in self._unfollowed or self._known((rel, "", name)) is not None
                for rel in files
            )
        return self._module_routers[qualname]

    def _inner_scope(self, node: ast.AST) -> ast.expr | None:
        """The nearest comprehension or lambda that ``node`` is evaluated in. The
        first iterator of a comprehension and the defaults of a lambda are
        evaluated in the scope around it.

        The answer is kept for every node on the way up, so many names in one
        deep expression do not each walk all of it."""
        passed: list[int] = []
        found: ast.expr | None = None
        while True:
            if id(node) in self._inner:
                found = self._inner[id(node)]
                break
            parent = self._parents.get(id(node))
            if parent is None or isinstance(parent, ast.stmt):
                break
            passed.append(id(node))
            if isinstance(parent, _COMPREHENSIONS) or (
                isinstance(parent, ast.Lambda) and node is parent.body
            ):
                found = parent
                break
            if isinstance(parent, ast.comprehension):
                whole = self._parents[id(parent)]
                assert isinstance(whole, _COMPREHENSIONS)
                if parent is not whole.generators[0] or node is not parent.iter:
                    found = whole
                    break
                node = whole
            else:
                node = parent
        self._inner.update(dict.fromkeys(passed, found))
        return found

    def _is_loop_name(self, name: ast.Name) -> bool:
        """Whether ``name`` is the loop name of a comprehension around it."""
        inner = self._inner_scope(name)
        while inner is not None:
            if isinstance(inner, _COMPREHENSIONS):
                if id(inner) not in self._loop_names:
                    self._loop_names[id(inner)] = frozenset(
                        stored.id
                        for generator in inner.generators
                        for stored in _stored_names(generator.target)
                    )
                if name.id in self._loop_names[id(inner)]:
                    return True
            inner = self._inner_scope(inner)
        return False

    def _may_be_router(self, scope: _Scope, expr: ast.expr) -> bool:
        """Whether the dotted expression ``expr`` may be a router."""
        first = expr
        while isinstance(first, ast.Attribute):
            first = first.value
        return isinstance(first, ast.Name) and any(
            part is expr for part in self._router_parts(scope, first)
        )

    # Dependencies.

    def _depends_call(self, scope: _Scope, expr: ast.AST) -> ast.Call | None:
        if isinstance(expr, ast.Call) and self._surely(scope, expr.func) in DEPENDS:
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
            self._add_target(scope, self._depends_argument(call), found)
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
            meta_scope, annotated = self._annotated(scope, annotation)
            if annotated is not None:
                base = annotated.elts[0]
                for meta in annotated.elts[1:]:
                    call = self._depends_call(meta_scope, meta)
                    if call is not None:
                        target = self._depends_argument(call) or base
                        self._add_target(meta_scope, target, found)
            default = defaults.get(id(param))
            call = None if default is None else self._depends_call(scope, default)
            if call is not None:
                self._add_target(scope, self._depends_argument(call) or base, found)
        return frozenset(found)

    def _annotated(
        self, scope: _Scope, annotation: ast.expr | None
    ) -> tuple[_Scope, ast.Tuple | None]:
        """The ``Annotated[T, ...]`` arguments of a parameter annotation, and
        the scope their names resolve in. A bare name counts when it is a
        module-level alias with one static binding in the same module
        (``AdminUser = Annotated[User, Depends(require_admin)]``)."""
        if isinstance(annotation, ast.Name):
            hit = self._lookup(scope, annotation.id)
            if hit is not None and len(hit[1]) == 1 and hit[0].kind == "module":
                owner, binding = hit[0], hit[1][0]
                node = binding.node
                if binding.kind is BindingKind.ASSIGNMENT and isinstance(node, ast.Assign):
                    scope, annotation = owner, node.value
        if (
            isinstance(annotation, ast.Subscript)
            and self._surely(scope, annotation.value) in ANNOTATED
            and isinstance(annotation.slice, ast.Tuple)
            and annotation.slice.elts
        ):
            return scope, annotation.slice
        return scope, None

    def _add_target(self, scope: _Scope, expr: ast.expr | None, found: set[Symbol]) -> None:
        """Add what ``expr`` resolves to, or a marker for a dependency that is not
        read. A marker is no definition, so it meets no rule; it is there so that
        the differential sees when such a dependency is taken away."""
        if expr is None:
            return
        symbol = self._symbol(scope, expr)
        if symbol is None:
            node, parts = expr, list[str]()
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            parts.append(node.id if isinstance(node, ast.Name) else "")
            symbol = Symbol(scope.file, UNREAD + ".".join(reversed(parts)))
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
                for node, deferred in _evaluated_nodes(scope):
                    if isinstance(node, ast.Import | ast.ImportFrom):
                        self._router_import(scope, node)
                    elif isinstance(node, ast.Call):
                        self._framework_call(scope, node)
                    elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                        self._router_reference(scope, node, deferred)
                    elif isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
                        self._framework_store(scope, node)

    def _router_import(self, scope: _Scope, stmt: ast.Import | ast.ImportFrom) -> None:
        """An import that makes a router an attribute of a class, or a variable of
        another scope (``global``, ``nonlocal``). Uses through those places are
        not all read, so the import is the finding, as an assignment there is."""
        if scope.kind == "module":
            return
        elsewhere = scope.names.declared_global | scope.names.declared_nonlocal
        for name, target in import_targets(stmt, package_of(scope.file)):
            if (scope.kind == "class" or name in elsewhere) and self._imported_router(target):
                reason = UnresolvableRoute.ROUTER_ALIASED
                self.construct(reason, scope.file, _lines(stmt), scope.qualname)

    # Router uses (fail closed).

    def _statement_lines(self, node: ast.AST) -> tuple[int, int]:
        """The lines of the outermost expression around ``node`` below its
        statement (a decorator, a call statement, an assigned value).

        A node with no line number (``withitem``, ``arguments``,
        ``match_case``, ``keyword`` before 3.9) gives the lines of its nearest
        ancestor that has one, so a construct never carries line 0."""
        while True:
            parent = self._parents.get(id(node))
            if parent is None or isinstance(parent, ast.stmt):
                break
            node = parent
        current: ast.AST | None = node
        while current is not None:
            lineno = getattr(current, "lineno", None)
            if isinstance(lineno, int) and lineno >= 1:
                return _lines(current)
            current = self._parents.get(id(current))
        return 1, 1

    def _framework_store(self, scope: _Scope, attribute: ast.Attribute) -> None:
        """A store or delete on an attribute of an imported framework name
        (``APIRoute.get_route_handler = fn``) changes every route at once.

        The lines are those of the whole statement: ``_statement_lines`` of an
        assignment's target leaves its value out, and a changed value would not
        be new."""
        target = self._qualified(scope, attribute)
        if target is None or target.split(".")[0] not in FRAMEWORK_MODULES:
            return
        node: ast.AST = attribute
        while not isinstance(node, ast.stmt):
            node = self._parents[id(node)]
        reason = UnresolvableRoute.DYNAMIC_ATTRIBUTE
        self.construct(reason, scope.file, _lines(node), scope.qualname)

    def _framework_call(self, scope: _Scope, call: ast.Call) -> None:
        """Router factories not bound to one tracked name, their hook keywords,
        route objects and dynamic access to the framework."""
        func = self._qualified(scope, call.func)
        lines = self._statement_lines(call)
        if func in APP_FACTORIES | ROUTER_FACTORIES or self._may_make_router(scope, call.func):
            if id(call) not in self._factory_calls:
                self.construct(
                    UnresolvableRoute.UNTRACKED_ROUTER, scope.file, lines, scope.qualname
                )
            for keyword in call.keywords:
                if keyword.arg == "routes":
                    reason = UnresolvableRoute.ROUTES_ARGUMENT
                    self.construct(reason, scope.file, lines, scope.qualname)
                elif keyword.arg == "lifespan" and id(call) in self._read_lifespans:
                    continue  # sees no request, and what it does to the app is judged
                elif keyword.arg in _HOOK_KEYWORDS:
                    reason = _KEYWORD_REASONS.get(keyword.arg, UnresolvableRoute.ROUTER_HOOK)
                    self.construct(reason, scope.file, lines, scope.qualname)
            return
        parts = _dotted(call.func)
        last = parts[-1] if parts else None
        if func in _ROUTE_OBJECTS or (
            scope.file in self.framework_files and last in _ROUTE_OBJECT_NAMES
        ):
            self.construct(UnresolvableRoute.ROUTE_OBJECT, scope.file, lines, scope.qualname)
            return
        first: ast.expr | None = None
        if call.args and not isinstance(call.args[0], ast.Starred):
            first = call.args[0]
        builtin = (
            call.func.id
            if isinstance(call.func, ast.Name) and self._lookup(scope, call.func.id) is None
            else None
        )
        if func in _DYNAMIC_IMPORTS or builtin == "__import__":
            name = _string(first if first is not None else _keyword(call, "name"))
            if name is not None and name.split(".")[0] in FRAMEWORK_MODULES:
                reason = UnresolvableRoute.DYNAMIC_FRAMEWORK_IMPORT
                self.construct(reason, scope.file, lines, scope.qualname)
            return
        if builtin in _DYNAMIC_BUILTINS and first is not None:
            target = self._qualified(scope, first)
            if target is not None and target.split(".")[0] in FRAMEWORK_MODULES:
                reason = UnresolvableRoute.DYNAMIC_ATTRIBUTE
                self.construct(reason, scope.file, lines, scope.qualname)

    def _router_reference(self, scope: _Scope, name: ast.Name, deferred: bool) -> None:
        """A construct unless this reference to a known router is an understood
        form. A name with several meanings must be one under each of them."""
        for expr in self._router_parts(scope, name):
            reason = UnresolvableRoute.ROUTER_UNKNOWN_USE
            if not deferred:
                read = self._use_reason(scope, expr)
                if read is None:
                    continue
                reason = read
            lines = self._statement_lines(expr)
            span = self._loop_span(scope, expr) or self._hook_span(expr)
            self.construct(reason, scope.file, lines, scope.qualname, span=span)
            return

    def _loop_span(self, scope: _Scope, ref: ast.expr) -> tuple[int, int] | None:
        """For ``ref.routes`` as the iterable of a ``for`` statement, all the
        lines its loop name may be used on: the enclosing function, or outside a
        function the statement itself."""
        attribute = self._parents.get(id(ref))
        if not isinstance(attribute, ast.Attribute) or attribute.attr != "routes":
            return None
        loop = self._parents.get(id(attribute))
        if not isinstance(loop, ast.For | ast.AsyncFor) or loop.iter is not attribute:
            return None
        return self._span(scope.node) if isinstance(scope.node, _FUNCTIONS) else _lines(loop)

    def _span(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> tuple[int, int]:
        """``_definition_span``, worked out once: many decorators may ask."""
        if id(node) not in self._spans:
            self._spans[id(node)] = _definition_span(node)
        return self._spans[id(node)]

    def _hook_span(self, ref: ast.expr) -> tuple[int, int] | None:
        """For ``@ref.hook(...)`` on a ``def`` or a class, the whole definition: it
        is what answers the request, so a change of its body is a change of what
        the finding is about."""
        call = self._parents.get(id(self._parents.get(id(ref))))
        holder = self._decorated.get(id(call))
        return self._span(holder) if isinstance(holder, (*_FUNCTIONS, ast.ClassDef)) else None

    def _use_reason(self, scope: _Scope, ref: ast.expr) -> UnresolvableRoute | None:
        parent = self._parents.get(id(ref))
        if isinstance(parent, ast.Attribute):
            return self._attribute_reason(scope, parent)
        if isinstance(parent, ast.Return):
            return None
        call: ast.Call | None = None
        if isinstance(parent, ast.keyword):
            above = self._parents.get(id(parent))
            call = above if isinstance(above, ast.Call) else None
        elif isinstance(parent, ast.Call) and any(arg is ref for arg in parent.args):
            call = parent
        if call is not None and parent is not None:
            return self._argument_reason(scope, call, ref, parent)
        if isinstance(parent, ast.Assign | ast.AnnAssign | ast.NamedExpr) and parent.value is ref:
            return None if id(parent) in self._alias_nodes else UnresolvableRoute.ROUTER_ALIASED
        return UnresolvableRoute.ROUTER_UNKNOWN_USE

    def _argument_reason(
        self, scope: _Scope, call: ast.Call, ref: ast.expr, parent: ast.AST
    ) -> UnresolvableRoute | None:
        func = call.func
        child = (call.args and call.args[0] is ref) or (
            isinstance(parent, ast.keyword) and parent.arg == "router"
        )
        if isinstance(func, ast.Attribute) and func.attr == "include_router" and child:
            return None
        if isinstance(func, ast.Name) and func.id in _DYNAMIC_BUILTINS:
            return UnresolvableRoute.DYNAMIC_ATTRIBUTE
        if self._surely(scope, func) in _SERVERS:
            return None
        if self.is_test_path(scope.file):
            return None
        return UnresolvableRoute.ROUTER_PASSED

    def _attribute_reason(
        self, scope: _Scope, attribute: ast.Attribute
    ) -> UnresolvableRoute | None:
        name = attribute.attr
        above = self._parents.get(id(attribute))
        call = above if isinstance(above, ast.Call) and above.func is attribute else None
        decorates = call is not None and self._is_def_decorator(call)
        if name in _DECORATOR_METHODS:
            return None if decorates else UnresolvableRoute.ROUTE_METHOD_NOT_DECORATOR
        if name == "include_router" or name in _ADD_CALLS:
            return None if call is not None else UnresolvableRoute.ROUTER_UNKNOWN_USE
        if name in _PLAIN_ATTRIBUTES:
            return None
        if decorates and name in _DECORATOR_HOOKS:
            return _DECORATOR_HOOKS[name]
        if name in _ANSWER_CALLS and call is not None:
            if name == "add_middleware" and self._framework_middleware(scope, call):
                return None
            return _ANSWER_CALLS[name]
        if name in _HOOK_ATTRIBUTES:
            return UnresolvableRoute.ROUTER_HOOK
        if name == "routes" and self._routes_read_only(scope, attribute):
            return None
        if name in _INTERNAL_ATTRIBUTES:
            return UnresolvableRoute.ROUTER_INTERNALS
        return UnresolvableRoute.ROUTER_UNKNOWN_USE

    def _is_def_decorator(self, call: ast.Call) -> bool:
        """Whether ``call`` stands directly in the decorator list of a ``def``."""
        return isinstance(self._decorated.get(id(call)), _FUNCTIONS)

    def _framework_middleware(self, scope: _Scope, call: ast.Call) -> bool:
        """Whether an ``add_middleware`` call names one of ``_KNOWN_MIDDLEWARE``.

        The class is the first argument, or ``middleware_class=`` when there is
        none; a starred first argument may supply it, so the keyword does not
        count then. Anchor: the module's own import statement and the
        framework's module path. A class of the same name written in the
        repository does not satisfy it: it is a definition or an import of
        another module, a second binding of the name counts against it, and a
        module of the tree that provides the full name refuses it."""
        if _has_double_star(call):
            return False
        expr = call.args[0] if call.args else _keyword(call, "middleware_class")
        if expr is None:
            return False
        qualified = self._surely(scope, expr)
        if qualified is None or qualified not in _KNOWN_MIDDLEWARE:
            return False
        if qualified not in self._provided_elsewhere:
            found = resolve_qualified_name(self.tree, qualified)
            self._provided_elsewhere[qualified] = found is Unresolved.NOT_FOUND
        return self._provided_elsewhere[qualified]

    # Reading ``R.routes``.

    def _is_builtin(self, scope: _Scope, expr: ast.expr, names: frozenset[str]) -> bool:
        """Whether ``expr`` is the builtin of one of ``names``: a plain name no
        scope around it binds, and no ``lambda`` of the file has a parameter of."""
        return (
            isinstance(expr, ast.Name)
            and expr.id in names
            and expr.id not in self._lambda_parameters[scope.file]
            and self._lookup(scope, expr.id) is None
        )

    def _routes_read_only(self, scope: _Scope, attribute: ast.Attribute) -> bool:
        """Whether this ``R.routes`` is one of the read-only forms: ``len`` of it,
        or a loop over it whose name is only read (``_reads_a_fact``).

        A ``for`` counts in a function only, and every use of its name that sees
        the function's binding is asked, wherever it stands: the name stays bound
        after the loop, and nested functions see it. A comprehension's name lives
        in the comprehension."""
        parent = self._parents.get(id(attribute))
        if isinstance(parent, ast.Call):
            return (
                self._is_builtin(scope, parent.func, frozenset({"len"}))
                and len(parent.args) == 1
                and parent.args[0] is attribute
                and not parent.keywords
            )
        if not isinstance(parent, ast.For | ast.comprehension) or parent.iter is not attribute:
            return False
        if not isinstance(parent.target, ast.Name):
            return False
        name = parent.target.id
        if isinstance(parent, ast.For):
            return (
                scope.kind == "function"
                and self._followable(scope, name)
                and (id(scope), name) not in self._loop_index(scope.file).scopes
            )
        if parent.is_async:
            return False
        index = self._loop_index(scope.file)
        extent = index.extents.get(id(self._parents.get(id(parent))))
        if extent is None:
            return False
        numbers = index.numbers.get(name, [])
        at = bisect_left(numbers, extent[0])
        return at == len(numbers) or numbers[at] > extent[1]

    def _reads_a_fact(self, scope: _Scope, name: ast.Name) -> bool:
        """Whether this use of a loop name can only read: a closed list, decided
        by what stands directly around the name. A position nobody thought of is
        refused."""
        parent = self._parents.get(id(name))
        if isinstance(parent, ast.For | ast.comprehension):
            return parent.target is name
        if isinstance(parent, ast.Attribute):
            return isinstance(parent.ctx, ast.Load) and parent.attr in _ROUTE_FACTS
        if isinstance(parent, ast.FormattedValue):
            return True
        if not isinstance(parent, ast.Call) or not parent.args or parent.args[0] is not name:
            return False
        if self._is_builtin(scope, parent.func, _READING_BUILTINS):
            return True
        if len(parent.args) < 2:
            return False
        second = parent.args[1]
        if self._is_builtin(scope, parent.func, frozenset({"getattr"})):
            return _string(second) in _ROUTE_FACTS
        if self._is_builtin(scope, parent.func, frozenset({"isinstance"})):
            if len(parent.args) != 2 or parent.keywords:
                return False
            classes = second.elts if isinstance(second, ast.Tuple) else [second]
            return bool(classes) and all(self._framework_name(scope, c) for c in classes)
        return False

    def _framework_name(self, scope: _Scope, expr: ast.expr) -> bool:
        """Whether ``expr`` is a name imported from the framework. A class of the
        repository could run code on the route in ``__instancecheck__``."""
        parts = _dotted(expr)
        if parts is None or parts[0] in self._lambda_parameters[scope.file]:
            return False
        qualified = self._surely(scope, expr)
        return qualified is not None and qualified.split(".")[0] in FRAMEWORK_MODULES

    def _loop_index(self, rel: str) -> _LoopIndex:
        """The answers both loop rules need, from one pass over the file: asking
        again for each loop would be quadratic in the number of loops."""
        found = self._loop_indexes.get(rel)
        if found is not None:
            return found
        index = _LoopIndex(set(), {}, {})
        refused: list[tuple[_Scope, str]] = []
        number = 0
        for scope in self.file_scopes[rel]:
            last: dict[int, int] = {}
            visited: list[tuple[ast.AST, int]] = []
            for node, _ in _evaluated_nodes(scope):
                number += 1
                # ``ast.parse`` shares one object per kind of these, so ``_parents``
                # holds only the last place each stands, not this one.
                if not isinstance(node, _SHARED_LEAVES):
                    visited.append((node, number))
                if isinstance(node, ast.Name) and not self._reads_a_fact(scope, node):
                    refused.append((scope, node.id))
                    index.numbers.setdefault(node.id, []).append(number)
            # Backwards, so every part of a node has told it its last number.
            for node, at in reversed(visited):
                end = last.get(id(node), at)
                if isinstance(node, _COMPREHENSIONS):
                    index.extents[id(node)] = (at, end)
                parent = id(self._parents.get(id(node)))
                last[parent] = max(last.get(parent, 0), end)
        for scope, name in set(refused):
            index.scopes.update((id(s), name) for s in self._binders(scope, name))
        self._loop_indexes[rel] = index
        return index

    def _binders(self, scope: _Scope, name: str) -> Iterable[_Scope]:
        """The scopes whose ``name`` a use in ``scope`` may mean: the nearest one
        that binds it, and for a class body also the next one out. A class body
        reads the name around it until it binds its own, and a comprehension there
        never sees what the class binds."""
        current: _Scope | None = scope
        while current is not None:
            if current.names.binds(name) and (current is scope or current.kind != "class"):
                yield current
                if current.kind != "class":
                    return
            current = current.parent

    def _decorators(
        self,
        scope: _Scope,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        name = self.tree.written_name(fn)
        qualname = f"{scope.qualname}.{name}" if scope.qualname else name
        span = self._span(fn)
        lines = (span[0], fn.lineno)
        # Any decorator other than a route decorator of a known router may
        # replace the handler (below the route decorator it runs first), so
        # the parameters read from the ``def`` may not be the ones FastAPI
        # sees: every route of such a handler is a construct as well.
        decorated = any(
            not (
                isinstance(d, ast.Call)
                and isinstance(d.func, ast.Attribute)
                and d.func.attr in ROUTE_METHODS
                and self._router_for(scope, d.func.value) is not None
            )
            for d in fn.decorator_list
        )
        for decorator in fn.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            attr = decorator.func.attr
            if attr in _STARLETTE_DECORATORS:
                reason = UnresolvableRoute.STARLETTE_ROUTE_DECORATOR
                self.construct(reason, scope.file, lines, qualname, span=span)
                continue
            if attr not in ROUTE_METHODS:
                continue
            router = self._router_for(scope, decorator.func.value)
            if router is None or not router.followed:
                reason = UnresolvableRoute.UNRESOLVED_ROUTER
                self.construct(reason, scope.file, lines, qualname, span=span)
            if router is None:
                continue
            route = self._route_def(scope, fn, decorator, qualname, lines, span)
            if decorated and route.poison is None:
                route.poison = UnresolvableRoute.HANDLER_DECORATED
            router.routes.append(route)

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
            if scope.file in self.framework_files or self._may_be_router(scope, func.value):
                self.construct(_ADD_CALLS[func.attr], scope.file, lines, scope.qualname)
            return
        if func.attr != "include_router":
            self._answer_call(scope, func)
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
        if parent is None or child is None or not (parent.followed and child.followed):
            self.construct(UnresolvableRoute.UNRESOLVED_INCLUDE, scope.file, lines, scope.qualname)
        if parent is None or child is None:
            return
        prefix, dependencies, poison = self._router_options(scope, call)
        if poison is not None:
            self.construct(poison, scope.file, lines, scope.qualname)
        parent.includes.append(
            _Include(child.key, prefix, dependencies, poison, scope.file, lines, scope.qualname)
        )

    def _answer_call(self, scope: _Scope, func: ast.Attribute) -> None:
        """A middleware or an exception handler given to an object that is not a
        known router (``self.app``, ``create_app()``, a helper's parameter), in a
        file that imports the framework: the method's name says what the object
        is, as for ``_ADD_CALLS``. On a known router ``_router_reference`` asks."""
        if func.attr not in _ANSWER_CALLS and _DECORATOR_HOOKS.get(func.attr) is None:
            return
        if scope.file not in self.framework_files or self._may_be_router(scope, func.value):
            return
        reason = self._attribute_reason(scope, func)
        if reason is not None and reason is not UnresolvableRoute.ROUTER_HOOK:
            lines, span = self._statement_lines(func), self._hook_span(func.value)
            self.construct(reason, scope.file, lines, scope.qualname, span=span)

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
        if poison is UnresolvableRoute.ROUTER_REBOUND:
            # The route is read all the same, so that a guard taken from it
            # elsewhere is still seen.
            self.construct(poison, file, route.lines, route.qualname, span=route.span)
            poison = None
        reason = poison or route.poison
        if reason is not None:
            self.construct(reason, file, route.lines, route.qualname, span=route.span)
            if reason is not UnresolvableRoute.HANDLER_DECORATED:
                return
            # What the ``def`` declares is still read: a dependency missing
            # there is missing whatever the decorator does.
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

    def _off_cycles(self) -> set[_RouterKey]:
        """The routers from which no chain of includes leads into a cycle. What one
        of them adds to the table depends only on the prefix, the dependencies and
        the poison it is reached with, not on the chain."""
        order = TopologicalSorter(
            {router.key: [e.child for e in router.includes] for router in self.routers.values()}
        )
        with suppress(CycleError):  # it still gives every node no cycle holds back
            order.prepare()
        found: set[_RouterKey] = set()
        while ready := order.get_ready():
            found.update(ready)
            order.done(*ready)
        return found

    def walk(self) -> None:
        reached: set[_RouterKey] = set()
        visits = 0
        off_cycles = self._off_cycles()
        listed: set[tuple[_RouterKey, str, frozenset[Symbol], UnresolvableRoute | None]] = set()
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
                    child = self.routers[edge.child]
                    below = (
                        prefix + edge.prefix + child.prefix,
                        dependencies | edge.dependencies | child.dependencies,
                        _first_poison(poison, edge.poison, child.poison),
                    )
                    again = (child.key, *below) in listed
                    visits += 1 if again else 1 + sum(len(r.methods) for r in child.routes)
                    if visits > MAX_CHAIN_VISITS:
                        self.construct(UnresolvableRoute.INCLUDE_LIMIT, None, None, None)
                        stack.clear()
                        break
                    if again:
                        continue
                    if child.key in off_cycles:
                        listed.add((child.key, *below))
                    stack.append((child, *below, (*chain, child.key)))
        for router in self.routers.values():
            if router.key in reached:
                continue
            for route in router.routes:
                reason = UnresolvableRoute.UNREACHABLE_ROUTER
                file = route.scope.file
                self.construct(reason, file, route.lines, route.qualname, span=route.span)


_IMPORTABLE_SUFFIXES: Final = tuple(importlib.machinery.all_suffixes())


def _is_module(name: str, is_dir: bool, modules: frozenset[str]) -> bool:
    """Whether a file or directory of this name can be imported as one of ``modules``."""
    if is_dir:
        return name in modules
    stem = name.split(".", 1)[0]
    return stem in modules and name != stem and name.endswith(_IMPORTABLE_SUFFIXES)


def _shadowed_by(name: str, is_dir: bool) -> bool:
    return _is_module(name, is_dir, SHADOWABLE_MODULES)


@dataclass(frozen=True)
class _FrameworkNames:
    """Where a tree holds a name that ``_shadowed_by`` accepts, as (path,
    whether it is a directory)."""

    in_source_roots: tuple[tuple[str, bool], ...]
    in_packages: tuple[tuple[str, bool], ...]
    unreadable: bool
    """Whether some directory could not be listed."""
    own_contextlib: bool
    """Whether a module or package named ``contextlib`` stands anywhere."""


def _framework_names(tree: PythonTree) -> _FrameworkNames:
    root = os.fspath(tree.root)
    in_source_roots: list[tuple[str, bool]] = []
    in_packages: list[tuple[str, bool]] = []
    unreadable: list[OSError] = []
    own_contextlib = False
    contextlib = frozenset({LIFESPAN_DECORATOR.split(".")[0]})
    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable.append):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
        base = "" if rel == "." else rel + "/"
        package = dirpath != root and "__init__.py" in filenames
        found = in_packages if package else in_source_roots
        found.extend((base + d, True) for d in dirnames if _shadowed_by(d, True))
        found.extend((base + f, False) for f in sorted(filenames) if _shadowed_by(f, False))
        own_contextlib = (
            own_contextlib
            or any(_is_module(d, True, contextlib) for d in dirnames)
            or any(_is_module(f, False, contextlib) for f in filenames)
        )
    return _FrameworkNames(
        tuple(in_source_roots), tuple(in_packages), bool(unreadable), own_contextlib
    )


def framework_shadow(tree: PythonTree) -> tuple[bool, str | None]:
    """Whether ``tree`` holds a module or package that could shadow one of
    ``SHADOWABLE_MODULES`` at import time, and the first such file.

    Source roots are unknown (as for the resolver), so every directory that
    could be one is looked at: the repository root and every directory with no
    ``__init__.py`` (a directory inside a regular package is not put on the
    import path; ``framework_modules_in_packages`` reports those). In it, a
    directory named like a framework module, or a file
    ``fastapi.py``, ``fastapi.pyc``, ``fastapi.<abi>.so`` and so on, counts.
    A directory that cannot be listed counts too (fail closed). The anchor is
    the head tree's own file names: a pull request can add such a module, which
    makes its route table unresolvable, but cannot make a table resolve.
    """
    return _shadow(_framework_names(tree))


def _shadow(names: _FrameworkNames) -> tuple[bool, str | None]:
    if not names.in_source_roots:
        return names.unreadable, None
    files = sorted(path for path, is_dir in names.in_source_roots if not is_dir)
    return True, files[0] if files else None


def framework_modules_in_packages(tree: PythonTree) -> tuple[RouteConstruct, ...]:
    """One ``framework-module-in-package`` construct for every module or package
    named like one of ``SHADOWABLE_MODULES`` inside a regular package.

    It stands at the module's file, or a package's ``__init__.py``, over the
    whole file, with lines counted as the differential counts them; a directory
    with no ``__init__.py`` has no location. The anchor is the head tree's own
    file names: a pull request can add such a module, which gates through the
    differential, but cannot make a table resolve, and the routes are read all
    the same.
    """
    return _in_packages(tree, _framework_names(tree))


def _in_packages(tree: PythonTree, names: _FrameworkNames) -> tuple[RouteConstruct, ...]:
    found: list[RouteConstruct] = []
    for path, is_dir in names.in_packages:
        file: str | None = path
        # A link to a directory is one file of the repository.
        if is_dir and not os.path.islink(tree.root / path):
            file = f"{path}/__init__.py"
            init = tree.root / file
            if not (os.path.isfile(init) or os.path.islink(init)):
                file = None
        lines: tuple[int, int] | None = None
        if file is not None:
            source = tree.source(file)
            count = 1 if source is None else len(split_lines(source, python=True))
            lines = (1, max(1, count))
        reason = UnresolvableRoute.FRAMEWORK_MODULE_IN_PACKAGE
        found.append(RouteConstruct(reason, file, lines, None, lines))
    return tuple(found)


def extract_route_table(tree: PythonTree, *, is_test_path: Callable[[str], bool]) -> RouteTable:
    """Every route and every unresolvable construct of ``tree``, sorted.

    ``is_test_path`` says which files may use ``dependency_overrides`` and
    pass a router to a call (``route_check.is_test_surface``: the manifest's
    ``test`` surface outside the production import closure). Only ``ast`` over bytes the tree read
    with ``read_regular`` is used; no module is imported or executed.

    A tree that could shadow a framework module (``framework_shadow``) gives
    one ``framework-shadowed`` construct and no route: what ``Depends`` or
    ``FastAPI`` means there is decided by the tree, not by the framework. A
    framework-named module inside a regular package
    (``framework_modules_in_packages``) adds a construct, and the routes are read
    all the same.

    Never raises for any file content: if the analysis exhausts the stack or
    memory, the table is one ``analysis-limit`` construct without a location
    and no route; any other exception (``Exception``, so an interrupt still
    propagates) gives one ``analysis-error`` construct and no route (fail
    closed).
    """
    extractor = _Extractor(tree, is_test_path)
    try:
        names = _framework_names(tree)
        shadowed, where = _shadow(names)
        if shadowed:
            reason = UnresolvableRoute.FRAMEWORK_SHADOWED
            return RouteTable(routes=(), unresolvable=(RouteConstruct(reason, where, None, None),))
        extractor.constructs.update(_in_packages(tree, names))
        extractor.own_contextlib = names.own_contextlib
        extractor.load()
        extractor.scan()
        extractor.walk()
    except (RecursionError, MemoryError):
        limit = RouteConstruct(UnresolvableRoute.ANALYSIS_LIMIT, None, None, None)
        return RouteTable(routes=(), unresolvable=(limit,))
    except Exception:  # backstop: the stage must not raise on any tree
        error = RouteConstruct(UnresolvableRoute.ANALYSIS_ERROR, None, None, None)
        return RouteTable(routes=(), unresolvable=(error,))
    return RouteTable(
        routes=tuple(sorted(extractor.routes, key=Route.sort_key)),
        unresolvable=tuple(
            sorted(
                extractor.constructs,
                key=lambda c: (
                    c.reason.value,
                    c.file or "",
                    c.lines or (0, 0),
                    c.scope or "",
                    c.span or (0, 0),
                ),
            )
        ),
    )
