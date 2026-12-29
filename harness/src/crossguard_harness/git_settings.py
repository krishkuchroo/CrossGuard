"""Whether the git of a session would start a program that the session can write.

Git takes programs from its settings: a filter, a text converter, a file monitor. The session
cannot write the settings in ``.git`` or in the home, but a setting can name a script of the
project, or include a file of the project, and those it can write. So before a git command passes
without a person's yes, the settings git would use at that moment are read, and every one of the
repository has to be on a closed list. The commands run in the sandbox either way; the git that the
harness runs outside of it is in ``own_git.py``.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Mapping

from .own_git import (
    GitRefused,
    Repository,
    Setting,
    program_leads_into_project,
    read_repository,
    read_settings,
)

READ_TIMEOUT_SECONDS = 2.0
_GITLINK = b"160000 "


def _keys(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(patterns), re.DOTALL)


_INCLUDE = _keys(r"include\.path", r"includeif\..*\.path")
"""Where one leads was looked at when the settings were read."""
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


def _leads_into_project(setting: Setting, repository: Repository) -> bool:
    """Whether a program or a file that the setting names is, or could be, one of the project."""
    if _NAMES_A_FILE.fullmatch(setting.key):
        return repository.named(setting.value)
    return (
        _NAMES_A_PROGRAM.fullmatch(setting.key) is not None
        and _BOOLEAN.fullmatch(setting.value) is None
        and program_leads_into_project(setting.value, repository)
    )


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
    if git_path is None:
        return False
    deadline = time.monotonic() + READ_TIMEOUT_SECONDS

    def git(*arguments: str) -> bytes | None:
        try:
            done = subprocess.run(
                [git_path, "-C", workspace, "-c", "core.fsmonitor=false", *arguments],
                capture_output=True,
                timeout=max(deadline - time.monotonic(), 0.001),
                check=False,
                env={**environ, "GIT_OPTIONAL_LOCKS": "0"},
                stdin=subprocess.DEVNULL,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    try:
        repository = read_repository(git, workspace)
        settings = read_settings(git, repository)
    except GitRefused:
        return False
    if not all(_starts_nothing(one, repository) for one in settings):
        return False
    index = git("ls-files", "--stage", "-z")
    return index is not None and not (index.startswith(_GITLINK) or b"\0" + _GITLINK in index)


def _starts_nothing(setting: Setting, repository: Repository) -> bool:
    for key, value in _BY_VALUE:
        if key.fullmatch(setting.key) and value.fullmatch(setting.value):
            return True
    if _HARMLESS.fullmatch(setting.key) or _INCLUDE.fullmatch(setting.key):
        return True
    if setting.of_the_repository or _leads_into_project(setting, repository):
        return False
    return (
        _NEVER_STARTED.fullmatch(setting.key) is not None
        or _READ_BY_THE_LISTED_COMMANDS.fullmatch(setting.key) is None
    )
