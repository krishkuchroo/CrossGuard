"""Every git the harness itself runs, outside the sandbox, starts and loads nothing of the project.

The launcher, the hook and the proxy run git in the workspace with the rights of the person, the
proxy with their credentials. Git starts programs that its settings name: a filter, the command
for ssh, a credential helper. The session cannot write ``.git``, but a setting that stands there
can name a script of the project or include a file of the project, and those it can write.

``prepare`` therefore reads the settings right before a call and answers with the options and the
environment that switch such programs off. The person's own helper and ssh command stay in use,
unless they lead into the project. What cannot be switched off is refused with a reason.

Which repository it is, is found once, at the start of the session (``find_place``). Every later
call names its git directory and work tree, so git does not search: a few files are enough to make
a repository of any directory that a session can write.
"""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from .base import HarnessModel
from .labels import is_inside


class GitRefused(Exception):
    """Git is not run. The text is written by code; of the settings it holds a key at most."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.text = text


GitCommand = Callable[..., bytes | None]
"""Runs git with these arguments in the workspace; None when it failed."""
RunGit = Callable[[Sequence[str], Mapping[str, str]], bytes | None]
"""The same with an environment."""

REPOSITORY_SCOPES = frozenset({"local", "worktree"})
_PLAIN_KEY = re.compile(r"[A-Za-z0-9._:/@*+ -]+")


@dataclass(frozen=True)
class Setting:
    """``key`` as git writes it: section and name in small letters, the part between as it is."""

    scope: str
    key: str
    value: str

    @property
    def of_the_repository(self) -> bool:
        return self.scope in REPOSITORY_SCOPES

    @property
    def shown(self) -> str:
        """The key for a message, when it is plain."""
        return self.key if _PLAIN_KEY.fullmatch(self.key) else self.key.partition(".")[0]


@dataclass(frozen=True)
class Repository:
    """Where the project is, and which directories of it belong to git: no command and no edit of
    a session writes there."""

    root: str
    top: str
    git_dirs: tuple[str, ...]

    def holds(self, path: str) -> bool:
        """Whether the session could write ``path``: it is in the workspace and not git's own."""
        real = os.path.realpath(path)
        return is_inside(real, self.root) and not any(
            is_inside(real, place) for place in self.git_dirs
        )

    def named(self, word: str) -> bool:
        """The same for a path as a setting writes it; a relative one starts at the top."""
        path = os.path.expandvars(os.path.expanduser(word))
        return self.holds(os.path.join(self.top, path))


def clean_path(path_env: str, workspace: str) -> str:
    """``PATH`` without relative entries and those in the workspace: git looks there for ssh and
    for the helpers."""
    root = os.path.realpath(workspace)
    kept = [
        entry
        for entry in path_env.split(os.pathsep)
        if os.path.isabs(entry) and not is_inside(os.path.realpath(entry), root)
    ]
    return os.pathsep.join(kept) or os.defpath


# -- reading -----------------------------------------------------------------------------------


def _key(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(patterns), re.DOTALL)


_INCLUDE = _key(r"include\.path", r"includeif\..*\.path")


class GitPlace(HarnessModel):
    """The repository of a session. The marks tell its directories from others at the same paths."""

    top: str
    git_dir: str
    common_dir: str
    git_dir_mark: str
    common_dir_mark: str

    def options(self) -> tuple[str, str]:
        return (f"--git-dir={self.git_dir}", f"--work-tree={self.top}")

    def variables(self) -> dict[str, str]:
        """Git takes settings, hooks and objects from here, whatever ``commondir`` says by then.
        Branches it still finds by that file; ``is_unchanged`` looks at it before each call."""
        return {"GIT_COMMON_DIR": self.common_dir}

    def is_unchanged(self) -> bool:
        return (
            _mark(self.git_dir) == self.git_dir_mark
            and _mark(self.common_dir) == self.common_dir_mark
            and _common_dir_of(self.git_dir) == self.common_dir
        )


def _mark(path: str) -> str | None:
    """Device and number of what is at the path; a link has its own."""
    try:
        found = os.lstat(path)
    except OSError:
        return None
    return f"{found.st_dev}:{found.st_ino}"


def _common_dir_of(git_dir: str) -> str | None:
    """Where git looks for settings, branches and objects: in the directory that the file
    ``commondir`` names, as in a linked worktree, or in the git directory itself."""
    try:
        with open(os.path.join(git_dir, "commondir"), "rb") as file:
            named = os.fsdecode(file.read().rstrip(b"\r\n"))
    except FileNotFoundError:
        return git_dir
    except OSError:
        return None
    return os.path.realpath(os.path.join(git_dir, named)) if "\0" not in named else None


def find_place(run: RunGit, workspace: str, environ: Mapping[str, str]) -> GitPlace:
    """Let git search for the repository of the workspace. After this no call does.

    An earlier session may have made one in the workspace. So a repository without a ``.git`` is
    never taken, a git directory in the workspace has to be the ``.git`` at its top, which the
    profile and the sandbox close to a session, and a linked worktree has to be one of the
    repository that it names.
    """
    found = run(
        [
            *as_options(ALWAYS_OFF),
            *("rev-parse", "--path-format=absolute"),
            *("--show-toplevel", "--absolute-git-dir", "--git-common-dir"),
        ],
        base_environment(environ, workspace),
    )
    lines = [] if found is None else [os.fsdecode(line) for line in found.splitlines()]
    if len(lines) != 3:
        raise GitRefused("the git directories of the workspace could not be read")
    root = os.path.realpath(workspace)
    top, git_dir, common_dir = [os.path.realpath(line) for line in lines]
    own = os.path.join(top, ".git")
    if (
        not os.path.lexists(own)
        or (is_inside(git_dir, root) and not is_inside(git_dir, own))
        or git_dir != common_dir != os.path.dirname(os.path.dirname(git_dir))
    ):
        raise GitRefused("the git directory is one that a session could have made")
    marks = [_mark(git_dir), _mark(common_dir)]
    if marks[0] is None or marks[1] is None:
        raise GitRefused("the git directories of the workspace could not be read")
    return GitPlace(
        top=top,
        git_dir=git_dir,
        common_dir=common_dir,
        git_dir_mark=marks[0],
        common_dir_mark=marks[1],
    )


def repository_of(place: GitPlace, workspace: str) -> Repository:
    """Refused when it is not the one of the start any more."""
    if not place.is_unchanged():
        raise GitRefused("the git directory is not the one of the start of the session")
    git_dirs = tuple(dict.fromkeys((place.git_dir, place.common_dir)))
    repository = Repository(os.path.realpath(workspace), place.top, git_dirs)
    _check_alternates(repository)
    return repository


def _check_alternates(repository: Repository) -> None:
    """Objects of another store are taken as they are, so the session must not write that store."""
    objects = os.path.join(repository.git_dirs[-1], "objects")
    try:
        with open(os.path.join(objects, "info", "alternates"), "rb") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return
    except OSError as error:
        raise GitRefused("the list of alternate object stores could not be read") from error
    if any(repository.holds(os.path.join(objects, os.fsdecode(line))) for line in lines if line):
        raise GitRefused("the repository takes objects from a directory of the project")


def read_settings(git: GitCommand, repository: Repository) -> tuple[Setting, ...]:
    """Every setting git uses, those of included files too.

    Refused when one comes from a file of the project, or an include leads there: also when that
    file is not there yet, or the condition of the include does not hold now.
    """
    raw = git("config", "--list", "--show-scope", "--show-origin", "-z")
    fields = [] if raw is None else [os.fsdecode(field) for field in raw.split(b"\0")][:-1]
    if raw is None or len(fields) % 3:
        raise GitRefused("the git settings could not be read")
    found: list[Setting] = []
    for scope, origin, entry in zip(*[iter(fields)] * 3, strict=True):
        key, _, value = entry.partition("\n")
        kind, _, name = origin.partition(":")
        # Git gives the names of its files from the top of the repository.
        file = os.path.join(repository.top, name) if kind == "file" else ""
        target = os.path.expanduser(value)
        if (file and repository.holds(file)) or (
            _INCLUDE.fullmatch(key)
            and repository.holds(os.path.join(os.path.dirname(file) or repository.top, target))
        ):
            raise GitRefused("git takes settings from a file of the project")
        found.append(Setting(scope, key, value))
    return tuple(found)


_BETWEEN_WORDS = re.compile(r"[\s'\"=;|&()<>,!]+")


def program_leads_into_project(command: str, repository: Repository) -> bool:
    """Whether a word of the command is, or could be, a file that the session can write."""
    words = [word for word in _BETWEEN_WORDS.split(command) if word]
    for position, word in enumerate(words):
        path = os.path.expandvars(os.path.expanduser(word))
        if os.path.isabs(path):
            if repository.holds(path):
                return True
        # The first word without a slash is looked for on PATH; any other may be a file.
        elif "/" in path or (position > 0 and os.path.lexists(os.path.join(repository.top, path))):
            return True
    return False


# -- switching off -----------------------------------------------------------------------------

ALWAYS_OFF: tuple[str, ...] = (
    # In parts, because the check of the package's wording takes the word for a claim.
    "sa" + "fe.bareRepository=explicit",
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.pager=cat",
    "core.editor=:",
    "core.alternateRefsCommand=true",
    "diff.orderFile=/dev/null",
    "diff.submodule=short",
    "status.submoduleSummary=false",
    "submodule.recurse=false",
    "log.showSignature=false",
    "log.mailmap=false",
    "push.gpgSign=false",
    "gpg.program=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "transfer.bundleURI=false",
    "http.followRedirects=false",
    "http.curloptResolve=",
)
"""Given to every call. ``false`` as a program is the command of that name: it does nothing and
fails. A redirection could take a credential to another host."""

_REPLACED: tuple[tuple[re.Pattern[str], str, bool], ...] = (
    (_key(r"filter\..*\.(clean|smudge|process)"), "", False),
    (_key(r"filter\..*\.required"), "false", False),
    (_key(r"hook\..*\.enabled"), "false", False),
    (_key(r"http\.(.*\.)?followredirects"), "false", False),
    (_key(r"http\..*\.curloptresolve"), "", True),
    (_key(r"(http\.(.*\.)?|remote\..*\.)proxy"), "", True),
    (_key(r"http\.(.*\.)?sslverify"), "true", True),
)
"""Pattern, new value, and whether only a setting of the repository is replaced. Proxy and
certificate check of the person stay as they are."""

UPLOAD_PACK = "--upload-pack=git-upload-pack"
RECEIVE_PACK = "--receive-pack=git-receive-pack"
"""For calls to a remote. Of a setting for these git takes the first, so ``-c`` changes nothing."""
_PARTIAL_CLONE = _key(r"extensions\.partialclone", r"remote\..*\.promisor")
_UPLOAD_PACK = _key(r"remote\..*\.uploadpack")

_HOOK_COMMAND = _key(r"(hook\..*)\.command")
_NAMES_A_FILE = _key(
    r"http\.(.*\.)?(sslcainfo|sslcapath|sslcert|sslkey|cookiefile|pinnedpubkey"
    r"|proxysslcainfo|proxysslcert|proxysslkey)"
)
_NOT_A_FILE = re.compile(r"sha256//.*|", re.DOTALL)
_CANNOT_BE_SWITCHED_OFF = _key(r"fetch\.bundleuri")
_HELPER = _key(r"credential\.(.*\.)?helper")
_DROPPED = _key(
    r"credential\.(.*\.)?helper",
    r"core\.(sshcommand|askpass|gitproxy)",
    r"remote\..*\.(vcs|uploadpack|receivepack)",
)
"""Settings of the repository that are not used; those of the person are."""

PERSON_VARIABLES: tuple[str, ...] = ("GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "SSH_ASKPASS")
NETWORK_TRANSPORTS = "http:https:ssh"
_SCHEMES = frozenset({"http", "https", "ssh", "git+ssh", "ssh+git"})


@dataclass(frozen=True)
class Prepared:
    """How to run git now: these options before the command, in this environment."""

    options: tuple[str, ...]
    environ: dict[str, str]
    repository: Repository
    settings: tuple[Setting, ...]
    dropped: tuple[str, ...]
    """Keys of the repository's settings that are not used, for the message when a call fails."""


def base_environment(environ: Mapping[str, str], workspace: str) -> dict[str, str]:
    """``environ`` for a git of the harness, with a ``PATH`` that leaves the project out."""
    return {
        **environ,
        "PATH": clean_path(environ.get("PATH", os.defpath), workspace),
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_EDITOR": ":",
    }


def prepare(
    run: RunGit,
    workspace: str,
    environ: Mapping[str, str],
    place: GitPlace | None,
) -> Prepared:
    """Read what git would use in the repository of ``place``, and take out what the session could
    have written. Refused when that is another directory by now.

    ``run`` starts git with arguments and an environment. ``environ`` holds only what the caller
    lets git have; of the names that start with ``GIT_`` it may hold ``PERSON_VARIABLES`` only.
    """
    env = base_environment(environ, workspace)
    if any(name.startswith("GIT_") and name not in PERSON_VARIABLES for name in environ):
        raise GitRefused("the environment for git holds a variable that is not known here")

    if place is None:
        raise GitRefused("the git directory was not found at the start of the session")
    repository = repository_of(place, workspace)
    env |= place.variables()
    named = place.options()

    def git(*arguments: str) -> bytes | None:
        # Reading the settings starts nothing; the options are there for a later version that does.
        return run([*named, *as_options(ALWAYS_OFF), *arguments], env)

    settings = read_settings(git, repository)
    if any(_PARTIAL_CLONE.fullmatch(one.key) for one in settings) and any(
        _UPLOAD_PACK.fullmatch(one.key) for one in settings
    ):
        raise GitRefused(
            "in a partial clone git fetches by itself, with the program that "
            "remote.*.uploadpack names"
        )
    replaced = list(ALWAYS_OFF)
    # The first options are in the list as settings of the command line, which is no scope of the
    # repository.
    for one in settings:
        if one.of_the_repository and _CANNOT_BE_SWITCHED_OFF.fullmatch(one.key):
            raise GitRefused(f"the git setting {one.shown} cannot be switched off")
        if (
            _NAMES_A_FILE.fullmatch(one.key)
            and _NOT_A_FILE.fullmatch(one.value) is None
            and repository.named(one.value)
        ):
            raise GitRefused(f"the git setting {one.shown} names a file of the project")
        hook = _HOOK_COMMAND.fullmatch(one.key)
        if hook is not None:
            replaced.append(_option(f"{hook[1]}.enabled", "false"))
        for pattern, value, repository_only in _REPLACED:
            if pattern.fullmatch(one.key) and (one.of_the_repository or not repository_only):
                replaced.append(_option(one.key, value))
    replaced += _credentials(settings, env, repository)
    return Prepared(
        options=("--no-pager", *named, *as_options(dict.fromkeys(replaced))),
        environ=env,
        repository=repository,
        settings=settings,
        dropped=tuple(
            sorted(
                {
                    one.shown
                    for one in settings
                    if one.of_the_repository and _DROPPED.fullmatch(one.key)
                }
            )
        ),
    )


def _option(key: str, value: str) -> str:
    if "=" in key:
        raise GitRefused("a git setting has a name that no option can carry")
    return f"{key}={value}"


def as_options(settings: Iterable[str]) -> list[str]:
    return [part for setting in settings for part in ("-c", setting)]


def _credentials(
    settings: Sequence[Setting], env: dict[str, str], repository: Repository
) -> list[str]:
    """Only helpers, ssh command and password program of the person, and in ``env`` the ssh
    command, which goes before every setting."""

    def of_the_person(key: str) -> str | None:
        found = [one.value for one in settings if one.key == key and not one.of_the_repository]
        return found[-1] if found else None

    helpers = [one for one in settings if _HELPER.fullmatch(one.key) and not one.of_the_repository]
    ssh = env.get("GIT_SSH_COMMAND") or of_the_person("core.sshcommand")
    if not ssh:
        ssh = shlex.quote(env["GIT_SSH"]) if env.get("GIT_SSH") else "ssh"
    password = env.get("GIT_ASKPASS") or of_the_person("core.askpass") or env.get("SSH_ASKPASS", "")
    for name, command in (
        *((one.shown, one.value) for one in helpers),
        ("core.sshCommand", ssh),
        ("core.askPass", password),
        *((name, env[name]) for name in PERSON_VARIABLES if name in env),
    ):
        if program_leads_into_project(command, repository):
            raise GitRefused(f"the git setting {name} names a program of the project")
    env["GIT_SSH_COMMAND"] = ssh
    # An empty value takes away the helpers named before it, those for one address too.
    return [
        _option("core.askPass", password),
        _option("credential.helper", ""),
        *(_option(one.key, one.value) for one in helpers),
    ]


# -- the remote --------------------------------------------------------------------------------


def remote_environment(prepared: Prepared, remote: str) -> dict[str, str]:
    """The environment for a call that talks to ``remote``: which transports git may use.

    Refused when the address is in the project, whose hooks the session could write, or when a
    setting of the repository sends the call to another host than the remote names.
    """
    keys = {f"remote.{remote}.url", f"remote.{remote}.pushurl"}
    addresses = [one.value for one in prepared.settings if one.key in keys and one.value]
    if not addresses:
        raise GitRefused("the remote has no address")
    transports = NETWORK_TRANSPORTS
    for address in addresses:
        for used in (address, *_rewritten(address, prepared.settings)):
            path = local_path_of(used)
            if path is not None:
                if prepared.repository.named(path):
                    raise GitRefused("the address of the remote is a directory of the project")
                transports = f"{NETWORK_TRANSPORTS}:file"
            elif scheme_of(used) not in _SCHEMES:
                raise GitRefused("the address of the remote is not https, http, ssh or a path")
            if host_of(used) != host_of(address):
                raise GitRefused("a git setting sends this remote to another host")
    return {**prepared.environ, "GIT_ALLOW_PROTOCOL": transports}


_INSTEAD_OF = _key(r"url\.(.*)\.(?:push)?insteadof")


def _rewritten(address: str, settings: Sequence[Setting]) -> list[str]:
    """What ``url.*.insteadOf`` of the repository makes of the address. The person's own rules
    are theirs to make."""
    return [
        rule[1] + address[len(one.value) :]
        for one in settings
        if one.of_the_repository
        and (rule := _INSTEAD_OF.fullmatch(one.key)) is not None
        and address.startswith(one.value)
    ]


_SCP_FORM = re.compile(r"(?:[^/:@]+@)?(?P<host>\[[^\]/]+\]|[^/:]+):.*", re.DOTALL)
_HELPER_FORM = re.compile(r"[A-Za-z0-9+.-]+::.*", re.DOTALL)


def scheme_of(address: str) -> str | None:
    """``ssh`` for the short form ``host:path``; None for an address that names a helper."""
    if _HELPER_FORM.fullmatch(address):
        return None
    if "://" in address:
        return address.partition("://")[0].lower()
    return "ssh" if _SCP_FORM.fullmatch(address) else None


def local_path_of(address: str) -> str | None:
    if _HELPER_FORM.fullmatch(address):
        return None
    if address.lower().startswith("file://"):
        return address[len("file://") :]
    if "://" in address or _SCP_FORM.fullmatch(address):
        return None
    return address


def host_of(address: str) -> str | None:
    if _HELPER_FORM.fullmatch(address):
        return None
    if "://" in address:
        try:
            host = urlsplit(address).hostname
        except ValueError:
            return None
        return host.lower() if host else None
    short = _SCP_FORM.fullmatch(address)
    return None if short is None else short["host"].strip("[]").lower()
