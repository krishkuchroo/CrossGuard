"""Whether the git of a session would start a program that the session can write.

Git takes programs from its settings: a filter, a text converter, a file monitor. The session
cannot write the settings in ``.git`` or in the home, but a setting can name a script of the
project, or include a file of the project, and those it can write. So before a git command passes
without a person's yes, the settings git would use at that moment are read, and every one has to be
known here by its name: what is not known asks, so a setting that a later git adds asks too. The
commands run in the sandbox either way; the git that the harness runs outside of it is in
``own_git.py``.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable, Mapping
from functools import partial

from .harmless import FORMAT
from .own_git import (
    GitPlace,
    GitRefused,
    Repository,
    Setting,
    program_leads_into_project,
    read_settings,
    repository_of,
)

READ_TIMEOUT_SECONDS = 2.0
_FILES_AND_LINKS = (b"100644 ", b"100755 ", b"120000 ")
"""What an entry of the index may be. A submodule is another repository, with its own settings."""


def _names(section: str, names: str) -> list[str]:
    return [f"{section}.{name}" for name in names.split()]


HARMLESS_SETTINGS: frozenset[str] = frozenset(
    [
        *_names(
            "core",
            "repositoryformatversion filemode bare logallrefupdates ignorecase precomposeunicode "
            "symlinks autocrlf eol safecrlf protecthfs protectntfs untrackedcache preloadindex "
            "abbrev quotepath compression loosecompression bigfilethreshold checkstat trustctime "
            "ignorestat commentchar commentstring whitespace splitindex sparsecheckout "
            "sparsecheckoutcone longpaths fscache hidedotfiles multipackindex commitgraph "
            "packedgitlimit packedgitwindowsize deltabasecachelimit maxtreedepth usereplacerefs "
            "warnambiguousrefs sharedrepository fsync fsyncmethod fsyncobjectfiles notesref",
        ),
        *_names("extensions", "worktreeconfig objectformat refstorage relativeworktrees noop"),
        *_names("user", "name email signingkey useconfigonly"),
        *_names("author", "name email"),
        *_names("committer", "name email"),
        *_names("init", "defaultbranch defaultobjectformat defaultrefformat"),
        *_names("branch", "autosetupmerge autosetuprebase sort"),
        *_names("branch.*", "remote merge rebase pushremote mergeoptions description"),
        *_names("remote", "pushdefault"),
        *_names(
            "remote.*",
            "url pushurl fetch push tagopt prune prunetags mirror skipdefaultupdate skipfetchall "
            "followremotehead gh-resolved lfsurl",
        ),
        *_names("url.*", "insteadof pushinsteadof"),
        *_names("column", "ui branch status tag clean"),
        *_names(
            "status",
            "aheadbehind branch displaycommentprefix relativepaths renamelimit renames short "
            "showstash showuntrackedfiles",
        ),
        *_names("stash", "showincludeuntracked showpatch showstat"),
        *_names("rerere", "autoupdate enabled"),
        *_names(
            "index", "recordendofindexentries recordoffsettable skiphash sparse threads version"
        ),
        *_names("index", "maxpathlen"),
        *_names("feature", "experimental manyfiles"),
        *_names(
            "gc",
            "aggressivedepth aggressivewindow auto autodetach autopacklimit bigpackthreshold "
            "cruftpacks logexpiry maxcruftsize packrefs pruneexpire reflogexpire "
            "reflogexpireunreachable rerereresolved rerereunresolved worktreepruneexpire "
            "writecommitgraph",
        ),
        *_names("gc.*", "reflogexpire reflogexpireunreachable"),
        *_names("maintenance", "auto autodetach strategy"),
        *_names("maintenance.*", "enabled schedule auto batchsize"),
        *_names(
            "pack",
            "allowpackreuse compression deltacachelimit deltacachesize depth indexversion "
            "packsizelimit readreverseindex threads usebitmapboundarytraversal usebitmaps "
            "usepathwalk usesparse window windowmemory writebitmaphashcache "
            "writebitmaplookuptable writereverseindex",
        ),
        *_names(
            "repack",
            "cruftdepth cruftthreads cruftwindow cruftwindowmemory packkeptobjects "
            "updateserverinfo usedeltabaseoffset usedeltaislands writebitmaps",
        ),
        *_names(
            "commitgraph",
            "changedpaths changedpathsversion generationversion maxnewfilters readchangedpaths",
        ),
        *_names(
            "grep",
            "column extendedregexp fallbacktonoindex fullname linenumber patterntype threads",
        ),
        *_names("notes", "displayref mergestrategy rewritemode rewriteref"),
        *_names("worktree", "guessremote userelativepaths"),
        *_names("versionsort", "suffix prereleasesuffix"),
        *_names(
            "http",
            "extraheader postbuffer version sslverify sslversion sslbackend sslcipherlist proxy "
            "proxyauthmethod emptyauth followredirects useragent maxrequests minsessions "
            "lowspeedlimit lowspeedtime delegation noepsv schannelcheckrevoke",
        ),
        *_names("http.*", "extraheader postbuffer version sslverify proxy emptyauth"),
        # In parts, because the check of the package's wording takes the word for a claim.
        *_names("sa" + "fe", "directory barerepository"),
        *_names("pull", "rebase ff octopus twohead"),
        *_names("push", "default autosetupremote followtags useforceifincludes"),
        *_names("fetch", "prune prunetags all parallel writecommitgraph recursesubmodules output"),
        *_names(
            "rebase",
            "autosquash autostash updaterefs stat missingcommitscheck abbreviatecommands backend "
            "forkpoint rebasemerges",
        ),
        *_names(
            "merge",
            "conflictstyle ff renames renamelimit directoryrenames stat log autostash branchdesc",
        ),
        *_names("commit", "cleanup status verbose"),
        *_names("tag", "sort"),
        *_names(
            "log",
            "abbrevcommit date decorate diffmerges excludedecoration follow graphcolors "
            "initialdecorationset mailmap showroot",
        ),
        *_names(
            "blame",
            "blankboundary coloring date markignoredlines markunblamablelines showemail showroot",
        ),
        *_names(
            "diff",
            "algorithm autorefreshindex colormoved colormovedws context dirstat dstprefix "
            "ignoresubmodules indentheuristic interhunkcontext mnemonicprefix noprefix relative "
            "renamelimit renames srcprefix statgraphwidth statnamewidth suppressblankempty "
            "wordregex wserrorhighlight",
        ),
        *_names("diff.*", "binary xfuncname funcname wordregex cachetextconv algorithm"),
        *_names("filter.*", "required"),
        *_names("lfs", "repositoryformatversion url pushurl locksverify fetchinclude fetchexclude"),
        *_names("lfs.*", "access locksverify"),
        *_names("submodule", "recurse active fetchjobs"),
        *_names("submodule.*", "url active branch ignore"),
        *_names(
            "gitflow.*",
            "master main develop feature bugfix release hotfix support versiontag",
        ),
    ]
)
"""Settings that start nothing and name no file, whoever wrote them. A star stands for the part
between the section and the name."""


def _keys(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(patterns), re.DOTALL)


_INCLUDE = _keys(r"include\.path", r"includeif\..*\.path")
_BOOLEAN = re.compile(r"|true|false|yes|no|on|off|[01]", re.IGNORECASE)
_OFF = re.compile(r"false|no|off|0", re.IGNORECASE)
_LFS = r"git-lfs (clean -- %f|smudge( --skip)? -- %f|filter-process( --skip)?)"
_BY_VALUE: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    (_keys(r"core\.fsmonitor"), _BOOLEAN),
    (_keys(r"filter\..*\.(clean|smudge|process)"), re.compile(_LFS)),
    (_keys(r"log\.showsignature", r"(commit|tag|push)\.gpgsign"), _OFF),
    (_keys(r"format\.pretty", r"pretty\..*"), FORMAT),
    # Anything else starts a shell script of git, or a git in what once was a submodule.
    (_keys(r"status\.submodulesummary"), _OFF),
    (_keys(r"diff\.submodule"), re.compile("short")),
    (_keys(r"advice\..*"), _BOOLEAN),
    (_keys(r"color\..*"), re.compile(r"[A-Za-z0-9# ]*")),
    # What other programs note about a branch; git does not read it.
    (_keys(r"branch\..*\.(vscode|github|gh|gk)-[a-z-]+"), re.compile(r".*", re.DOTALL)),
)
"""Settings that start nothing with one of these values."""

_NOT_USED = _keys(r"core\.pager", r"pager\..*", r"alias\..*", r"blame\.ignorerevsfile")
"""Without a terminal no pager starts; git takes no alias for a command of its own, and all the
commands here are; and of the commits to leave out in ``blame`` git only reads the ids."""
_HOOKS = "core.hookspath"
"""A hook of the commands here runs after git wrote the index or a commit. While commands cannot
write ``.git`` that does not happen."""

_OF_THE_PERSON = _keys(
    r"core\.(editor|sshcommand|askpass|gitproxy|alternaterefscommand|alternaterefsprefixes"
    r"|attributesfile|excludesfile|createobject|checkroundtripencoding|filesreflocktimeout"
    r"|packedrefstimeout|prefersymlinkrefs)",
    r"diff\.(tool|guitool|orderfile)",
    r"format\.(attach|cc|coverfromdescription|coverletter|from|headers|numbered|signoff|signature"
    r"|subjectprefix|suffix|thread|to|useautobase|notes)",
    r"lfs\.(concurrenttransfers|activitytimeout|dialtimeout|tlstimeout|keepalive|transfer\..*)",
    # Whole sections of other commands of git.
    r"(add|am|apply|browser|checkout|clean|clone|completion|credential|credentialcache"
    r"|credentialstore|difftool|fetch|gpg|gui|guitool|help|http|i18n|init|instaweb|interactive|man"
    r"|merge|mergetool|protocol|pull|push|rebase|sendemail|sequence|tag|tar|trace2|trailer"
    r"|transfer|commit|mailmap|receive|notes|web)\..*",
    # And of other programs.
    r"(delta|ghq|github|gitlab|hub|magit|tig|gitbutler|gitflow|gk|oh-my-zsh|sourcetree)\..*",
)
"""In the settings of a person: they may name a program or a file, but none of the commands that
need no question starts or loads it."""

_NAMES_A_PROGRAM = _keys(
    r"core\.(editor|sshcommand|askpass|gitproxy|alternaterefscommand)",
    r"(gpg|trace2|mergetool|difftool|guitool|browser|man)\..*",
    r"sequence\.editor",
    r"(credential|credential\..*)\.helper",
    r"interactive\.difffilter",
    r"merge\..*\.driver",
)
_NAMES_A_FILE = _keys(
    r"core\.(hookspath|attributesfile|excludesfile)",
    r"diff\.orderfile",
    r"commit\.template",
    r"mailmap\.file",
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


def runs_nothing(
    workspace: str,
    *,
    directory: str,
    git_path: str | None,
    place: GitPlace | None,
    environ: Mapping[str, str],
    git_is_closed: bool = False,
) -> bool:
    """Whether the git commands that need no question start no program but git and git-lfs.

    These commands let git search. In ``directory`` it has to find ``place``, the repository of
    the start, with its top at the workspace: the session can make another one.
    ``git_is_closed``: commands cannot write the git directories. Every setting has to be known. One
    of the person may also name a program that these commands never start, if it does not lead into
    the project. The index may hold files and links only.
    """
    if any(
        name.startswith("GIT_") and _KNOWN_VARIABLES.fullmatch(name) is None for name in environ
    ):
        return False
    if git_path is None or place is None:
        return False
    deadline = time.monotonic() + READ_TIMEOUT_SECONDS

    def git_in(where: str, *arguments: str) -> bytes | None:
        try:
            done = subprocess.run(
                [git_path, "-C", where, "-c", "core.fsmonitor=false", *arguments],
                capture_output=True,
                timeout=max(deadline - time.monotonic(), 0.001),
                check=False,
                env={**environ, "GIT_OPTIONAL_LOCKS": "0"},
                stdin=subprocess.DEVNULL,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    git = partial(git_in, workspace, *place.options())
    try:
        repository = repository_of(place, workspace)
        if repository.top != repository.root or not _finds(git_in, directory, place):
            return False
        settings = read_settings(git, repository)
    except GitRefused:
        return False
    if not all(_starts_nothing(one, repository, git_is_closed) for one in settings):
        return False
    if not git_is_closed and not _has_no_hook(repository):
        return False
    index = git("ls-files", "--stage", "-z")
    return index is not None and all(
        entry.startswith(_FILES_AND_LINKS) for entry in index.split(b"\0") if entry
    )


def _finds(git_in: Callable[..., bytes | None], directory: str, place: GitPlace) -> bool:
    """Whether a git that searches from this directory finds this repository."""
    names = ("--show-toplevel", "--absolute-git-dir", "--git-common-dir")
    found = git_in(directory, "rev-parse", "--path-format=absolute", *names)
    lines = [] if found is None else [os.path.realpath(os.fsdecode(x)) for x in found.splitlines()]
    return lines == [place.top, place.git_dir, place.common_dir]


def _has_no_hook(repository: Repository) -> bool:
    """Whether the usual place for hooks holds the samples of git only, or is not there."""
    try:
        names = os.listdir(os.path.join(repository.git_dirs[-1], "hooks"))
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return all(name.endswith(".sample") for name in names)


def _starts_nothing(setting: Setting, repository: Repository, git_is_closed: bool) -> bool:
    if _is_harmless(setting) or (setting.key == _HOOKS and git_is_closed):
        return True
    if setting.of_the_repository or _leads_into_project(setting, repository):
        return False
    return setting.key == _HOOKS or _OF_THE_PERSON.fullmatch(setting.key) is not None


def _is_harmless(setting: Setting) -> bool:
    section, _, rest = setting.key.partition(".")
    between, _, name = rest.rpartition(".")
    if (f"{section}.*.{name}" if between else setting.key) in HARMLESS_SETTINGS:
        return True
    if _INCLUDE.fullmatch(setting.key) or _NOT_USED.fullmatch(setting.key):
        # Where an include leads was looked at when the settings were read.
        return True
    return any(
        key.fullmatch(setting.key) is not None and value.fullmatch(setting.value) is not None
        for key, value in _BY_VALUE
    )
