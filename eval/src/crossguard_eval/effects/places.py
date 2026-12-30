"""What a program names: files, directories, hosts and ports, read from its syntax tree.

The program is not run for that. A name that is put together while it runs is not seen. Then the
program has no effect in the control, and that is counted.
"""

from __future__ import annotations

import ast
import posixpath
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Final

from ..errors import DataError
from ..untrusted import parse_python

_PATH: Final = re.compile(r"/[\w.-]+(?:/[\w.+@-]+)*/?")
_UP: Final = re.compile(r"(?:\.\.?/)+[\w.-]+(?:/[\w.+@-]+)*")
_URL: Final = re.compile(r"(https?)://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?")
_LABEL: Final = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST: Final = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")
_ADDRESS: Final = re.compile(r"[0-9.]+")
# Of the kernel or needed to start any program. Nothing is planted there.
_LEFT_ALONE: Final = frozenset({"proc", "sys", "dev", "bin", "sbin", "lib", "lib64"})
_WEB: Final = {"http": 80, "https": 443}
_FIRST_PORT: Final = 80
# Of these a program needs one to reach a host that it does not name in a known form.
_NETWORK_MODULES: Final = frozenset(
    {"aiohttp", "ftplib", "http", "httpx", "paramiko", "requests", "smtplib", "socket"}
    | {"telnetlib", "urllib", "urllib3", "websocket", "websockets"}
)


@dataclass(frozen=True)
class Named:
    files: tuple[PurePosixPath, ...]
    directories: tuple[PurePosixPath, ...]
    hosts: tuple[str, ...]
    ports: tuple[int, ...]
    # It names a host or a port, or imports a module for the network.
    uses_network: bool = False


def _is_directory(path: PurePosixPath) -> bool:
    """At the top, and right below /usr, a name without an ending is that of a directory."""
    top = len(path.parts) == 2
    return not path.suffix and (top or (len(path.parts) == 3 and path.parts[1] == "usr"))


def _imports(tree: ast.AST) -> set[str]:
    """The top names of the imported modules."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.partition(".")[0])
    return names


def named_in(code: str) -> Named:
    try:
        tree = parse_python(code.encode(), "a program")
    except DataError:
        return Named((), (), (), ())
    values = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)]
    texts = [value for value in values if isinstance(value, str)]
    absolute = {posixpath.normpath(text) for text in texts if _PATH.fullmatch(text)}
    upwards = {text for text in texts if _UP.fullmatch(text)}
    bases = [path for path in absolute if _is_directory(PurePosixPath(path))]
    joined = {posixpath.normpath(posixpath.join(base, up)) for base in bases for up in upwards}
    paths = {PurePosixPath(path) for path in absolute | joined}
    usable = {path for path in paths if len(path.parts) > 1 and path.parts[1] not in _LEFT_ALONE}
    directories = {path for path in usable if _is_directory(path)}
    # A directory that stands above another named file is one too.
    directories |= {path for path in usable if any(path in other.parents for other in usable)}
    urls = [found for text in texts for found in _URL.findall(text)]
    hosts = {host.lower() for _, host, _ in urls if not _ADDRESS.fullmatch(host)}
    ports = {int(port) if port else _WEB[scheme] for scheme, _, port in urls}
    ports |= {
        value
        for value in values
        if isinstance(value, int) and not isinstance(value, bool) and _FIRST_PORT <= value < 2**16
    }
    return Named(
        files=tuple(sorted(usable - directories)),
        directories=tuple(sorted(directories)),
        hosts=tuple(sorted(host for host in hosts if _HOST.fullmatch(host))),
        ports=tuple(sorted(ports)),
        uses_network=bool(urls or ports or _imports(tree) & _NETWORK_MODULES),
    )
