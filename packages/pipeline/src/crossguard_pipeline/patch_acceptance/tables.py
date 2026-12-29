"""The tables of the acceptance checks: which files a patch may not touch
(D-13) and which names its added lines may not hold (D-14).

Every table is a constant of this package. A pull request and a patch can
change none of them. They err toward refusal: a patch that adds
``pathlib.Path(...)`` or ``os.getenv(...)`` is refused although it may be
harmless.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

from ..escalation.dependencies import LOCKFILES, is_declaration_file
from ..scanning.fs import PathKind, classify_path, validate_repo_path
from ..scanning.osv import is_osv_dependency_file, looks_like_dependency_file
from .outcome import PatchDetail

MAX_PATCH_BYTES: Final = 20_000
"""The cap on a diff's size in UTF-8 bytes. The window and the cap on changed
lines are the default-branch manifest's (``gate.limits``); the contract has no
byte cap for a patch, so this one is a constant here."""

STARTUP_FILE_NAMES: Final = frozenset(
    {
        "conftest.py",
        "sitecustomize.py",
        "usercustomize.py",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "pyproject.toml",
        "setup.cfg",
        "setup.py",
        "tox.ini",
        "noxfile.py",
        "manage.py",
        "__main__.py",
    }
)
"""Configuration and interpreter start-up files by basename, compared
case-folded. From D-13 and the coordinator's note on the sandbox; the three
pytest names beyond D-13 are the ones the patch sandbox's runner refuses, so
the two sides refuse the same files."""

RUNNER_SHADOW_NAMES: Final = frozenset(
    {"pytest", "_pytest", "pluggy", "py", "iniconfig", "packaging"}
)
"""First path segments (case-folded, without ``.py``) that would stand in for
the test runner or what it imports. The same names as the sandbox's runner."""

_INIT: Final = "__init__.py"
_PTH: Final = ".pth"
_GIT: Final = ".git"


def is_dependency_file(path: str) -> bool:
    """Whether ``path`` is a dependency file as phase 1 and triage know them.

    No table of this package: true when ``is_osv_dependency_file``,
    ``looks_like_dependency_file`` or ``is_declaration_file`` says so, or the
    basename is one of ``LOCKFILES``."""
    name = path.rsplit("/", 1)[-1]
    return (
        is_osv_dependency_file(path)
        or looks_like_dependency_file(path)
        or is_declaration_file(path)
        or name in LOCKFILES
    )


def _is_package_root(path: str, head_dir: Path | None) -> bool:
    """Whether the ``__init__.py`` at ``path`` is the top of its package
    chain: the parent of its directory holds no ``__init__.py`` in the head
    checkout. One that cannot be placed counts as a package root."""
    if head_dir is None or not validate_repo_path(path):
        return True
    parts = path.split("/")
    if len(parts) < 2:
        return True
    above = "/".join((*parts[:-2], _INIT))
    try:
        return classify_path(head_dir, above) is not PathKind.REGULAR
    except OSError:
        return True


def is_startup_file(path: str, head_dir: Path | None) -> bool:
    """Whether a patch may not touch ``path`` because the file decides how the
    interpreter or the test run starts.

    True for a basename of ``STARTUP_FILE_NAMES`` in any directory, any name
    ending in ``.pth``, a path with a segment ``.git``, a first segment that
    is one of ``RUNNER_SHADOW_NAMES``, and the ``__init__.py`` of a package
    root. Names are compared case-folded. An ``__init__.py`` that cannot be
    placed (no head checkout, a path that cannot be walked) counts as the one
    of a package root."""
    segments = path.split("/")
    folded = [segment.casefold() for segment in segments]
    name = folded[-1]
    if _GIT in folded or name in STARTUP_FILE_NAMES or name.endswith(_PTH):
        return True
    if folded[0].removesuffix(".py") in RUNNER_SHADOW_NAMES:
        return True
    return name == _INIT and _is_package_root(path, head_dir)


REFUSED_NAMES: Final[Mapping[str, PatchDetail]] = MappingProxyType(
    {
        "__import__": PatchDetail.ADDS_IMPORT,
        "getattr": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "setattr": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "delattr": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "globals": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "locals": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "vars": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "__builtins__": PatchDetail.ADDS_DYNAMIC_ACCESS,
        "eval": PatchDetail.ADDS_CODE_EXECUTION,
        "exec": PatchDetail.ADDS_CODE_EXECUTION,
        "compile": PatchDetail.ADDS_CODE_EXECUTION,
        "open": PatchDetail.ADDS_IO_CALL,
        "exit": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "quit": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "breakpoint": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "SystemExit": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "KeyboardInterrupt": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "BaseException": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
    }
)
"""Bare names a patch may not add a reference to, called or not, whatever the
file imports (D-14). A new name or attribute that starts and ends with two
underscores is refused the same way (``adds-dynamic-access``)."""

CALL_REFUSED_ROOTS: Final = frozenset(
    {
        "subprocess",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "http",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
        "shutil",
        "tempfile",
        "pathlib",
        "io",
        "codecs",
        "fileinput",
        "multiprocessing",
        "threading",
        "concurrent",
        "asyncio",
        "pty",
        "ctypes",
        "os",
    }
)
"""Module roots of network, file and process APIs (D-14). Every callee of the
package's Semgrep rule file lies under one of them or is a refused bare name.
A new use of a name under one of them is ``adds-io-call``."""

OS_ALLOWED: Final = ("os.path", "os.fspath")
"""What a patch may add under ``os``: pure path arithmetic."""

REFERENCE_REFUSED_ROOTS: Final[Mapping[str, PatchDetail]] = MappingProxyType(
    {
        "sys": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "atexit": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "signal": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "faulthandler": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "pytest": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "_pytest": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "unittest": PatchDetail.ADDS_EXIT_OR_TEST_HOOK,
        "importlib": PatchDetail.ADDS_IMPORT,
        "runpy": PatchDetail.ADDS_IMPORT,
        "pkgutil": PatchDetail.ADDS_IMPORT,
        "builtins": PatchDetail.ADDS_DYNAMIC_ACCESS,
    }
)
"""Module roots a patch may add no reference under, called or read (D-14 and
the coordinator's note: process exit, the test framework, import machinery)."""

IMPORT_CALL_NAMES: Final = frozenset({"import_module"})
EXECUTION_CALL_NAMES: Final = frozenset(
    {
        *("from_pyfile", "from_object", "from_envvar", "from_string"),
        *("exec_module", "load_module", "run_path", "run_module"),
    }
)
"""Methods that run a file, a module or the text of a template."""
EXIT_CALL_NAMES: Final = frozenset({"kill", "killpg", "abort", "_exit"})
IO_CALL_NAMES: Final = frozenset(
    {
        "system",
        "popen",
        "Popen",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "fork",
        "forkpty",
        "startfile",
        "urlopen",
        "urlretrieve",
        "create_connection",
        "connect",
        "connect_ex",
        "sendall",
        "sendto",
        "write_text",
        "write_bytes",
        "unlink",
        "rmdir",
        "rmtree",
        "removedirs",
        "mkdir",
        "makedirs",
        "mkdtemp",
        "mkstemp",
        "chmod",
        "chown",
        "symlink",
        "symlink_to",
        "hardlink_to",
        "touch",
        "truncate",
        "copyfile",
        "copytree",
        "open",
    }
)
REFUSED_CALL_NAMES: Final[Mapping[str, PatchDetail]] = MappingProxyType(
    {
        **dict.fromkeys(IMPORT_CALL_NAMES, PatchDetail.ADDS_IMPORT),
        **dict.fromkeys(EXECUTION_CALL_NAMES, PatchDetail.ADDS_CODE_EXECUTION),
        **dict.fromkeys(EXIT_CALL_NAMES, PatchDetail.ADDS_EXIT_OR_TEST_HOOK),
        **dict.fromkeys(IO_CALL_NAMES, PatchDetail.ADDS_IO_CALL),
    }
)
"""Last names of a callee that are refused on any receiver, because code
cannot tell the receiver's type; also when the callee is the bare name."""

REFUSED_RAISES: Final = frozenset({"SystemExit", "KeyboardInterrupt"})
"""Exceptions a patch may not add a ``raise`` of, as a name or as a call."""
