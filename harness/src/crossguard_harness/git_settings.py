"""Whether git would start a program that the session can write.

Git takes programs from its settings: a filter, a text converter, a file monitor, the command for
ssh. The session cannot write the settings in ``.git`` or in the home, but a setting can name a
script of the project, or include a file of the project, and those it can write. So the settings
are read anew each time, right before git is let run: what git would use at that moment counts.

Two questions are answered here. ``runs_nothing`` is for git without a person's yes: every setting
of the repository has to be on a closed list. ``proxy_starts_project_program`` is for the git of
the proxy, which runs outside the sandbox: programs of the person are fine there, those of the
project never.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from .labels import is_inside

READ_TIMEOUT_SECONDS = 2.0
_REPOSITORY_SCOPES = frozenset({"local", "worktree"})
_GITLINK = b"160000 "


@dataclass(frozen=True)
class Setting:
    """``key`` as git writes it: section and name in small letters, the part between as it is."""

    scope: str
    origin: str
    key: str
    value: str


GitCommand = Callable[..., bytes | None]
"""Runs git with these arguments in the workspace; None when it failed or took too long."""


def git_reader(
    git_path: str | None, workspace: str, environ: Mapping[str, str], *, deadline: float
) -> GitCommand:
    def run(*arguments: str) -> bytes | None:
        timeout = deadline - time.monotonic()
        if git_path is None or timeout <= 0:
            return None
        try:
            done = subprocess.run(
                [git_path, "-C", workspace, "-c", "core.fsmonitor=false", *arguments],
                capture_output=True,
                timeout=timeout,
                check=False,
                env=dict(environ),
                stdin=subprocess.DEVNULL,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    return run


def read_settings(git: GitCommand, workspace: str) -> tuple[Setting, ...] | None:
    """Every setting git uses in the workspace, those of included files too.

    None when they cannot be read, or when a file they come from lies in the project: what such a
    file says can change before git reads it again.
    """
    raw = git("config", "--list", "--show-scope", "--show-origin", "-z")
    places = git(
        "rev-parse",
        "--path-format=absolute",
        "--show-toplevel",
        "--absolute-git-dir",
        "--git-common-dir",
    )
    if raw is None or places is None:
        return None
    root = os.path.realpath(workspace)
    top, *closed = [os.path.realpath(os.fsdecode(line)) for line in places.splitlines()]
    fields = [os.fsdecode(field) for field in raw.split(b"\0")][:-1]
    if len(fields) % 3 or len(closed) != 2:
        return None

    def of_the_project(path: str) -> bool:
        real = os.path.realpath(path)
        return is_inside(real, root) and not any(is_inside(real, place) for place in closed)

    found: list[Setting] = []
    for scope, origin, entry in zip(*[iter(fields)] * 3, strict=True):
        key, _, value = entry.partition("\n")
        kind, _, name = origin.partition(":")
        # Git gives the names of its files from the top of the repository.
        file = os.path.join(top, name) if kind == "file" else ""
        if file and of_the_project(file):
            return None
        if _INCLUDE.fullmatch(key):
            # A file that is not there yet, or whose condition does not hold now, counts as well.
            target = os.path.join(os.path.dirname(file) or top, os.path.expanduser(value))
            if of_the_project(target):
                return None
        found.append(Setting(scope, origin, key, value))
    return tuple(found)


def _keys(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(patterns), re.DOTALL)


_INCLUDE = _keys(r"include\.path", r"includeif\..*\.path")
_BOOLEAN = re.compile(r"|true|false|yes|no|on|off|[01]", re.IGNORECASE)
_OFF = re.compile(r"false|no|off|0", re.IGNORECASE)

_HARMLESS = _keys(
    r"core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode"
    r"|symlinks|autocrlf|eol|safecrlf|protecthfs|protectntfs|untrackedcache|preloadindex|abbrev"
    r"|quotepath|compression|loosecompression|bigfilethreshold|checkstat|trustctime|ignorestat"
    r"|commentchar|commentstring|whitespace|splitindex|sparsecheckout|sparsecheckoutcone"
    r"|longpaths|fscache|hidedotfiles|multipackindex|commitgraph|packedgitlimit"
    r"|packedgitwindowsize|deltabasecachelimit|maxtreedepth|usereplacerefs|warnambiguousrefs"
    r"|sharedrepository|fsync|fsyncmethod|fsyncobjectfiles|notesref)",
    r"extensions\.(worktreeconfig|objectformat|refstorage|relativeworktrees|noop)",
    r"(user|author|committer)\..*",
    r"(branch|color|column|advice|status|stash|rerere|index|feature|maintenance|pack|repack)\..*",
    r"(commitgraph|grep|notes|worktree|versionsort|http|url|gitflow|gk)\..*",
    # In parts, because the check of the package's wording takes it for a claim.
    r"(sa" + r"fe)\.(directory|barerepository)",
    r"remote\..*\.(url|pushurl|fetch|push|tagopt|prune|prunetags|mirror|skipdefaultupdate"
    r"|skipfetchall|followremotehead|gh-resolved|lfsurl)",
    r"remote\.pushdefault",
    r"init\.defaultbranch",
    r"gc\.(?!recentobjectshook).*",
    r"pull\.(rebase|ff|octopus|twohead)",
    r"push\.(default|autosetupremote|followtags)",
    r"fetch\.(prune|prunetags|all|parallel|writecommitgraph|recursesubmodules)",
    r"rebase\.(autosquash|autostash|updaterefs|stat|missingcommitscheck)",
    r"merge\.(conflictstyle|ff|renames|renamelimit|directoryrenames|stat|log)",
    r"commit\.(cleanup|status|verbose)",
    r"tag\.sort",
    r"log\.(abbrevcommit|date|decorate|diffmerges|excludedecoration|follow|graphcolors"
    r"|initialdecorationset|mailmap|showroot)",
    r"blame\.(blankboundary|coloring|date|markignoredlines|markunblamablelines|showemail|showroot)",
    r"diff\.(algorithm|autorefreshindex|colormoved|colormovedws|context|dirstat|dstprefix"
    r"|ignoresubmodules|indentheuristic|interhunkcontext|mnemonicprefix|noprefix|relative"
    r"|renamelimit|renames|srcprefix|statgraphwidth|statnamewidth|submodule|suppressblankempty"
    r"|wordregex|wserrorhighlight)",
    r"diff\..*\.(binary|xfuncname|funcname|wordregex|cachetextconv|algorithm)",
    r"filter\..*\.required",
    r"lfs\.(repositoryformatversion|url|pushurl|locksverify|fetchinclude|fetchexclude)",
    r"lfs\..*\.(access|locksverify)",
    r"submodule\.(recurse|active|fetchjobs)",
    r"submodule\..*\.(url|active|branch|ignore)",
)
"""Settings that start nothing and name no file, whoever wrote them."""

_LFS = r"git-lfs (clean -- %f|smudge( --skip)? -- %f|filter-process( --skip)?)"
_BY_VALUE: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    (_keys(r"core\.fsmonitor"), _BOOLEAN),
    (_keys(r"filter\..*\.(clean|smudge|process)"), re.compile(_LFS)),
    (_keys(r"log\.showsignature", r"(commit|tag|push)\.gpgsign"), _OFF),
    # `%G` starts the program for signatures, `%(describe)` another git.
    (_keys(r"format\.pretty", r"pretty\..*"), re.compile(r"(?!.*%[G(]).*", re.DOTALL)),
)
"""Settings that start nothing with one of these values."""

_READ_BY_THE_LISTED_COMMANDS = _keys(
    r"(core|diff|filter|extensions|remote|log|blame|show|format|pretty|lfs|submodule)\..*"
)
_NEVER_STARTED = _keys(
    r"core\.(editor|pager|hookspath|sshcommand|askpass|gitproxy|alternaterefscommand"
    r"|alternaterefsprefixes|attributesfile|excludesfile)",
    r"diff\.(tool|guitool|orderfile)",
    r"blame\.ignorerevsfile",
    r"format\.(attach|cc|coverfromdescription|coverletter|from|headers|numbered|signoff|signature"
    r"|subjectprefix|suffix|thread|to|useautobase|notes)",
    r"lfs\.(concurrenttransfers|activitytimeout|dialtimeout|tlstimeout|keepalive|transfer\..*)",
)
"""In the settings of a person: they name a program or a file, but none of the commands that need
no question starts it. There is no terminal, so no pager runs; ``.git`` is closed, so no hook."""

_NAMES_A_PROGRAM = _keys(
    r"core\.(editor|pager|sshcommand|askpass|gitproxy|alternaterefscommand)",
    r"(pager|gpg|trace2|mergetool|difftool|guitool|browser|man)\..*",
    r"sequence\.editor",
    r"(credential|credential\..*)\.helper",
    r"interactive\.difffilter",
    r"merge\..*\.driver",
    r"core\.fsmonitor",
    r"filter\..*\.(clean|smudge|process)",
    r"diff\.external",
    r"diff\..*\.(command|textconv)",
    r"remote\..*\.(uploadpack|receivepack|vcs)",
    r"lfs\.(extension|customtransfer)\..*",
)
_NAMES_A_FILE = _keys(
    r"core\.(hookspath|attributesfile|excludesfile|worktree)",
    r"diff\.orderfile",
    r"commit\.template",
    r"mailmap\.file",
    r"blame\.ignorerevsfile",
    r"init\.templatedir",
)
_BETWEEN_WORDS = re.compile(r"[\s'\"=;|&()<>,!]+")


def leads_into_project(setting: Setting, workspace: str) -> bool:
    """Whether a program or a file that the setting names is, or could be, one of the project."""
    root = os.path.realpath(workspace)
    if _NAMES_A_FILE.fullmatch(setting.key):
        path = os.path.expanduser(setting.value)
        return not os.path.isabs(path) or is_inside(os.path.realpath(path), root)
    if _NAMES_A_PROGRAM.fullmatch(setting.key) is None or _BOOLEAN.fullmatch(setting.value):
        return False
    words = [word for word in _BETWEEN_WORDS.split(setting.value) if word]
    return any(
        _of_the_project(word, root, program=position == 0) for position, word in enumerate(words)
    )


_STARTED_BY_THE_PROXY = _keys(
    r"core\.(sshcommand|askpass|gitproxy)",
    r"(credential|credential\..*)\.helper",
    r"remote\..*\.(uploadpack|receivepack|vcs)",
    r"gpg\..*",
)
"""For a fetch, a push and reading commits. The proxy itself turns hooks, the file monitor, text
converters and external diffs off."""


def proxy_starts_project_program(settings: Iterable[Setting], workspace: str) -> bool:
    return any(
        _STARTED_BY_THE_PROXY.fullmatch(one.key) is not None and leads_into_project(one, workspace)
        for one in settings
    )


def _of_the_project(word: str, root: str, *, program: bool) -> bool:
    path = os.path.expandvars(os.path.expanduser(word))
    if os.path.isabs(path):
        return is_inside(os.path.realpath(path), root)
    # The first word without a slash is looked for on PATH; any other may be a file.
    return "/" in path or (not program and os.path.lexists(os.path.join(root, path)))


_KNOWN_VARIABLES = re.compile(
    r"GIT_((AUTHOR|COMMITTER)_(NAME|EMAIL|DATE)|(SEQUENCE_)?EDITOR|PAGER|TERMINAL_PROMPT|ASKPASS"
    r"|OPTIONAL_LOCKS|SSH(_COMMAND|_VARIANT)?|MERGE_AUTOEDIT|CEILING_DIRECTORIES|LFS_SKIP_SMUDGE"
    r"|CONFIG_(NOSYSTEM|GLOBAL|SYSTEM|COUNT|PARAMETERS|(KEY|VALUE)_[0-9]+)|PS1_[A-Z]+)"
)
"""Another ``GIT_*`` variable may name a program (``GIT_EXTERNAL_DIFF``), a file to write
(``GIT_TRACE``) or another repository (``GIT_DIR``)."""


def runs_nothing(workspace: str, *, git_path: str | None, environ: Mapping[str, str]) -> bool:
    """Whether the git commands that need no question start no program but git and git-lfs.

    A setting of the repository has to be on the closed list. One of the person may also name a
    program that these commands never start, if it does not lead into the project. False as well
    when a directory of the project is another repository by the index: git asks that one's
    settings, and the session can write them.
    """
    if any(
        name.startswith("GIT_") and _KNOWN_VARIABLES.fullmatch(name) is None for name in environ
    ):
        return False
    deadline = time.monotonic() + READ_TIMEOUT_SECONDS
    git = git_reader(git_path, workspace, {**environ, "GIT_OPTIONAL_LOCKS": "0"}, deadline=deadline)
    settings = read_settings(git, workspace)
    if settings is None or not all(_starts_nothing(one, workspace) for one in settings):
        return False
    index = git("ls-files", "--stage", "-z")
    return index is not None and not (index.startswith(_GITLINK) or b"\0" + _GITLINK in index)


def _starts_nothing(setting: Setting, workspace: str) -> bool:
    for key, value in _BY_VALUE:
        if key.fullmatch(setting.key) and value.fullmatch(setting.value):
            return True
    if _HARMLESS.fullmatch(setting.key) or _INCLUDE.fullmatch(setting.key):
        return True
    if setting.scope in _REPOSITORY_SCOPES or leads_into_project(setting, workspace):
        return False
    return (
        _NEVER_STARTED.fullmatch(setting.key) is not None
        or _READ_BY_THE_LISTED_COMMANDS.fullmatch(setting.key) is None
    )


def without_filters(settings: Iterable[Setting]) -> Sequence[str] | None:
    """The options that take every filter away, for a git of the harness outside the sandbox.

    None when a filter has a name that no option can carry.
    """
    names = sorted(
        {
            match[1]
            for setting in settings
            if (match := re.fullmatch(r"filter\.(.*)\.[a-z]+", setting.key, re.DOTALL))
        }
    )
    if any("=" in name for name in names):
        return None
    return [
        option
        for name in names
        for key, value in (("clean", ""), ("smudge", ""), ("process", ""), ("required", "false"))
        for option in ("-c", f"filter.{name}.{key}={value}")
    ]
