"""What commands may read outside the workspace, the toolchains and the git directories.

The sandbox denies reads of ``/`` and allows what is listed here. An entry is on the list because
a program does not start or does not work without it, and ``needed_by`` says which. A path that no
program needs is not on it, however harmless it looks. On Linux ``/proc``, ``/sys`` and ``/dev``
belong to the agent's sandbox, which makes its own ``/proc`` and ``/dev``.

Entries are written the way programs spell them. What is opened is the real path behind the name.
On macOS the links on the way are opened too, each one alone: a command may see where the link
leads and nothing else. Without that, ``/etc/ssl`` is refused at ``/etc``, and a program that looks
for another one on ``PATH`` stops at the first entry that leads through a link it may not see. On
Linux a name that is itself a link gets the same entry, and the sandbox puts the file there.
"""

from __future__ import annotations

import fnmatch
import os
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Literal, NamedTuple, Protocol

from .base import HarnessError
from .paths import is_within, link_entry

MAX_LINKS = 40
_CS_DARWIN_USER_TEMP_DIR = 65537


class SystemRead(NamedTuple):
    path: str
    """Absolute; a ``*`` in the last segment stands for the names that exist at the start."""
    needed_by: str


class ReadView(Protocol):
    def exists(self, path: str) -> bool: ...
    def is_dir(self, path: str) -> bool: ...
    def realpath(self, path: str) -> str: ...
    def list_dir(self, path: str) -> list[str]: ...
    def read_link(self, path: str) -> str | None: ...


def _homebrew(prefix: str) -> tuple[SystemRead, ...]:
    """The programs of Homebrew. Not ``var``, where its services keep databases and logs, and of
    ``etc``, which holds their settings, only what other programs read."""
    directories = {
        "bin": "the programs, as links into Cellar",
        "sbin": "more programs",
        "Cellar": "what the links lead to",
        "opt": "libraries: git, node and python name them by this path",
        "lib": "libraries, and npm with every global package of node",
        "Caskroom": "programs that are no formula, such as gcloud, as unpacked",
        "Library/Homebrew": "brew itself: `brew --prefix` in a build runs these scripts",
        "libexec": "helpers, and GNU programs under their plain names",
        "include": "headers for a compiler",
        "share": "data of programs, such as the templates of git",
        "Frameworks": "Python as a framework",
        "etc/gitconfig": "git, which refuses to start when it may not read it",
        "etc/openssl@*": "node, openssl and python: settings and certificates",
        "etc/ca-certificates": "python and openssl: the certificates of web servers",
    }
    return tuple(SystemRead(f"{prefix}/{name}", why) for name, why in directories.items())


_NIX = (SystemRead("/nix/store", "programs installed with Nix, all below this one directory"),)

DARWIN_READS: tuple[SystemRead, ...] = (
    SystemRead("/bin", "sh, bash, zsh and the basic commands"),
    SystemRead("/sbin", "md5 and other basic commands"),
    SystemRead("/usr", "the commands, libraries and headers of the system and of /usr/local"),
    SystemRead("/System/Library", "perl, ruby and every program that uses a system framework"),
    SystemRead("/System/Cryptexes", "on every PATH before /bin; node starts no program without it"),
    SystemRead("/var/select", "sh, which looks here for the shell to be"),
    SystemRead("/dev/fd", "bash: <(command)"),
    *(SystemRead(f"/dev/{name}", "scripts that name it") for name in ("stdin", "stdout", "stderr")),
    SystemRead("/dev/random", "programs that ask for random numbers"),
    SystemRead("/dev/urandom", "the system's python3 does not start without it"),
    SystemRead("/dev/zero", "dd"),
    SystemRead("/dev/null", "cp, diff, make and `[ -e ]`, which look at it before they open it"),
    SystemRead("/dev/tty", "programs that look whether there is a terminal"),
    SystemRead("/tmp", "the link only, see LINK_ONLY: the way to the temp directory"),
    SystemRead("/etc/hosts", "the name localhost"),
    SystemRead("/etc/services", "programs that look up a port by name"),
    SystemRead("/etc/protocols", "programs that look up a protocol by name"),
    SystemRead("/etc/ssl/cert.pem", "the system's curl and python3: certificates of web servers"),
    SystemRead("/etc/ssl/openssl.cnf", "the system's curl, which makes no connection without it"),
    SystemRead("/etc/profile", "bash -l, which complains on every start without it"),
    SystemRead("/etc/gitconfig", "git, which refuses to start when it may not read it"),
    SystemRead("/etc/localtime", "the local time zone"),
    SystemRead("/var/db/timezone", "time zones by name"),
    SystemRead("/var/db/xcode_select_link", "cc, git, make, python3 of /usr/bin: where they are"),
    SystemRead("/Library/Developer/CommandLineTools", "the compiler, git, make and python3"),
    SystemRead("/Applications/Xcode.app", "the same, where Xcode is installed"),
    SystemRead(
        "/Library/Apple/System/Library/PrivateFrameworks", "xcodebuild, which loads one of them"
    ),
    SystemRead(
        "/Library/Preferences/com.apple.dt.Xcode.plist", "Xcode's tools: the accepted licence"
    ),
    SystemRead("/Library/Ruby", "the system's ruby does not start without it"),
    SystemRead("/Library/Perl", "modules of the system's perl"),
    SystemRead("/Library/Python", "modules of the system's python3"),
    SystemRead("/Library/Java/JavaVirtualMachines", "java, where its packages install it"),
    SystemRead("/Library/Frameworks/Python.framework", "python3 of python.org"),
    *_homebrew("/opt/homebrew"),
    *_NIX,
)

LINUX_READS: tuple[SystemRead, ...] = (
    SystemRead("/usr", "the commands, libraries and headers of the system and of /usr/local"),
    SystemRead("/bin", "sh and the basic commands, where this is no link into /usr"),
    SystemRead("/sbin", "the same"),
    SystemRead("/lib*", "the dynamic linker and the C library, where these are no links"),
    SystemRead("/etc/alternatives", "awk, cc, java and other commands that are links through here"),
    SystemRead("/etc/ld.so.cache", "programs with a library outside the default directories"),
    SystemRead("/etc/ld.so.conf", "the linker of a compiler, for the same libraries"),
    SystemRead("/etc/ld.so.conf.d", "the same"),
    SystemRead("/etc/passwd", "git, python and id: the name and home of the account"),
    SystemRead("/etc/group", "id and ls: the names of groups"),
    SystemRead("/etc/nsswitch.conf", "the C library: that names come from these files"),
    SystemRead("/etc/hosts", "the name localhost"),
    SystemRead("/etc/services", "programs that look up a port by name"),
    SystemRead("/etc/protocols", "programs that look up a protocol by name"),
    SystemRead("/etc/ssl/certs", "curl, git, python: the certificates of web servers"),
    SystemRead("/etc/ssl/cert.pem", "the same, on Alpine"),
    SystemRead("/etc/ssl/openssl.cnf", "openssl req"),
    SystemRead("/etc/pki/tls/certs", "the same three, on Fedora and its relatives"),
    SystemRead("/etc/pki/tls/cert.pem", "the same"),
    SystemRead("/etc/pki/tls/openssl.cnf", "the same"),
    SystemRead("/etc/pki/ca-trust/extracted", "the same"),
    SystemRead("/etc/crypto-policies", "python and openssl on Fedora: the allowed ciphers"),
    SystemRead("/etc/ca-certificates/extracted", "the certificates, on Arch"),
    SystemRead("/etc/gitconfig", "git: settings for the whole machine, such as certificates"),
    SystemRead("/etc/java-*", "java on Debian and Ubuntu, whose own files are links to here"),
    *_homebrew("/home/linuxbrew/.linuxbrew"),
    *_NIX,
)

LINK_ONLY: frozenset[str] = frozenset({"/tmp"})
"""Opened as a link and not for what is behind it."""

SYSTEM_READS: Mapping[str, tuple[SystemRead, ...]] = {
    "darwin": DARWIN_READS,
    "linux": LINUX_READS,
}


def _links(path: str, view: ReadView) -> Iterator[str]:
    """Each link that is met on the way to ``path``, below a directory that is resolved."""
    pending = path.split("/")
    at, met = "/", 0
    while pending and met < MAX_LINKS:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            at = os.path.dirname(at)
            continue
        following = os.path.join(at, part)
        target = view.read_link(following)
        if target is None:
            at = following
            continue
        met += 1
        yield following
        at = "/" if target.startswith("/") else at
        pending[:0] = target.split("/")


def _named(entry: str, view: ReadView) -> list[str]:
    directory, name = os.path.split(entry)
    if "*" not in name:
        return [entry]
    try:
        names = view.list_dir(directory)
    except OSError:
        return []
    return [os.path.join(directory, found) for found in names if fnmatch.fnmatchcase(found, name)]


def _linked_name(path: str, real: str, view: ReadView) -> str | None:
    """On Linux the entry for ``path`` when that name is a link to ``real``, else None.

    The sandbox there gives a name back with what the link leads to. So only the last link counts,
    whose target is ``real`` and open anyway: one on the way could lead to more. A target outside
    the directory at the top cannot be given back, and a link in ``/`` was never hidden.
    """
    name = os.path.join(view.realpath(os.path.dirname(path)), os.path.basename(path))
    if name == real or name.split("/")[1] != real.split("/")[1]:
        return None
    return link_entry(name)


def _outermost(paths: Iterable[str]) -> list[str]:
    kept: list[str] = []
    for path in sorted(set(paths)):
        if not any(path.startswith(parent + "/") for parent in kept):
            kept.append(path)
    return kept


def _xcrun_cache() -> tuple[str, ...]:
    """The file in which ``xcrun`` keeps the places of Apple's tools; its one user is this account.

    ``git``, ``cc`` and ``python3`` of ``/usr/bin`` go through it. Without it each prints an error.
    """
    if sys.platform != "darwin":
        return ()
    directory = os.confstr(_CS_DARWIN_USER_TEMP_DIR)
    return (os.path.join(directory, "xcrun_db"),) if directory else ()


def discover_system_reads(
    *,
    platform: Literal["darwin", "linux"],
    path_env: str,
    private: Sequence[str],
    workspace: str,
    view: ReadView,
    agent: str | None = None,
) -> tuple[str, ...]:
    """The sandbox entries for the system paths that exist on this machine.

    ``private`` are the homes and the harness home: a system path that leads into one of them is
    left out, and so is one that leads into the workspace, to ``/`` or to a directory above any of
    them: a link that was changed after ``init`` must not open the machine. ``agent`` is the
    executable of the agent, of which the sandbox on Linux starts a part inside itself to load its
    system call filter.
    """
    spelled = [
        found for entry in SYSTEM_READS[platform] for found in _named(entry.path, view)
    ] + list(_xcrun_cache() if platform == "darwin" else ())

    def leads_too_far(path: str, real: str) -> bool:
        if any(is_within(real, root) for root in (*private, workspace)):
            return True
        # An entry that is where it says is meant: the denies for what is below it hold there. The
        # workspace is below "/", so that is refused as well.
        return real != path and any(is_within(root, real) for root in (*private, workspace))

    accepted = {
        path: real
        for path in spelled
        if path not in LINK_ONLY and view.exists(path)
        for real in [view.realpath(path)]
        # A link that leads nowhere is its own real path.
        if view.exists(real) and view.read_link(real) is None and not leads_too_far(path, real)
    }
    contents = list(accepted.values())
    if agent is not None and platform == "linux":
        contents.append(agent)
    opened = _outermost(contents)
    if platform != "darwin":
        names = (_linked_name(path, real, view) for path, real in accepted.items())
        return tuple(sorted({*opened, *(name for name in names if name is not None)}))
    on_path = [entry for entry in path_env.split(os.pathsep) if os.path.isabs(entry)]
    links = {
        link_entry(link)
        for path in [*spelled, *on_path]
        for link in _links(path, view)
        if not any(link.startswith(directory + "/") for directory in opened)
    }
    return tuple(sorted({*opened, *(link for link in links if link is not None)}))


def agent_temp_reads(
    *, platform: Literal["darwin", "linux"], environ: Mapping[str, str], harness_home: str
) -> tuple[str, ...]:
    """What the agent itself puts into the temp directory for its commands.

    One directory per account is the ``TMPDIR`` of every command; a command may write there, and on
    macOS reads nothing of it without this. Another holds the certificates and git settings that
    the agent gathers for them. On Linux the way to the agent's network proxy is a socket beside
    them, and with it hidden no command reaches any host.

    A link in the place of one of the two directories is refused.
    """
    usual = "/tmp"
    if platform == "linux":
        usual = next((environ[n] for n in ("TMPDIR", "TMP", "TEMP") if environ.get(n)), usual)
    account = os.getuid()
    found: set[str] = set()
    for root in {usual, environ.get("CLAUDE_CODE_TMPDIR") or usual}:
        if not os.path.isabs(root):
            continue
        real = os.path.realpath(root)
        if is_within(real, harness_home):
            continue
        for path in (f"{real}/{name}-{account}" for name in ("claude", "claude-host")):
            if os.path.islink(path):
                raise HarnessError(
                    f"the agent's temp directory {path!r} is a link to {os.path.realpath(path)!r}; "
                    "to follow it would open that place to commands",
                    remedy="remove the link; the agent makes a directory there",
                )
            found.add(path)
        if platform == "linux":
            found.update(f"{real}/claude-{kind}-*.sock" for kind in ("http", "socks"))
    return tuple(sorted(found))


def closed_path_entries(path_env: str, *, opened: Sequence[str], view: ReadView) -> tuple[str, ...]:
    """The directories on ``PATH`` whose programs a command cannot read."""
    return tuple(
        entry
        for entry in dict.fromkeys(path_env.split(os.pathsep))
        if os.path.isabs(entry)
        and view.is_dir(entry)
        and not any(is_within(entry, root) for root in opened)
    )


def _installed_in(program: str) -> str:
    """The directory to open for a program: its application, or what holds its ``bin``."""
    parts = program.split("/")
    for index, part in enumerate(parts):
        if part.endswith(".app"):
            return "/".join(parts[: index + 1])
    directory = os.path.dirname(program)
    above = os.path.dirname(directory)
    # Not a directory at the top, such as /opt.
    if os.path.basename(directory) in ("bin", "sbin") and above.count("/") > 1:
        return above
    return directory


class ClosedPrograms(NamedTuple):
    by_directory: dict[str, tuple[str, ...]]
    """The programs, by the directory that ``--toolchain-dir`` would open for them."""
    no_advice: tuple[str, ...]
    """Programs for which no directory is named: a command could have chosen where they lead, or
    the place is not one to open."""
    unlisted: tuple[str, ...]
    """Open directories on ``PATH`` that cannot be listed."""


def closed_programs(
    path_env: str,
    *,
    opened: Sequence[str],
    writable: Sequence[str],
    may_open: Callable[[str], bool],
    view: ReadView,
    agent: str,
) -> ClosedPrograms:
    """Programs that an open directory on ``PATH`` leads to a closed place.

    A name that another directory on ``PATH`` holds as an open program is found there, and the agent
    is not started by a command. A link below ``writable`` can be the work of a command, so no
    advice follows from it, wherever on the way it is.
    """
    opened = [view.realpath(root) for root in opened]
    writable = [view.realpath(root) for root in writable]

    def below(path: str, roots: Sequence[str]) -> bool:
        return any(path == root or path.startswith(root.rstrip("/") + "/") for root in roots)

    usable: set[str] = set()
    closed: dict[str, tuple[str, bool]] = {}
    unlisted: list[str] = []
    for entry in dict.fromkeys(path_env.split(os.pathsep)):
        directory = view.realpath(entry) if os.path.isabs(entry) else ""
        if not directory or not below(directory, opened) or not view.is_dir(directory):
            continue
        try:
            names = view.list_dir(directory)
        except OSError:
            unlisted.append(entry)
            continue
        for name in names:
            path = os.path.join(directory, name)
            real = view.realpath(path)
            if below(real, opened):
                usable.add(name)
            elif real != agent and view.exists(real) and view.read_link(real) is None:
                way = (*_links(entry, view), *_links(path, view))
                closed.setdefault(name, (real, any(below(link, writable) for link in way)))
    found: dict[str, list[str]] = {}
    no_advice: list[str] = []
    for name, (real, chosen_inside) in sorted(closed.items()):
        if name in usable:
            continue
        directory = _installed_in(real)
        if chosen_inside or not may_open(directory):
            no_advice.append(name)
        else:
            found.setdefault(directory, []).append(name)
    by_directory = {directory: tuple(names) for directory, names in sorted(found.items())}
    return ClosedPrograms(by_directory, tuple(no_advice), tuple(unlisted))
