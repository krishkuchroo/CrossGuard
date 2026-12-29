"""Shell commands that need no question after outside content: they only read, or git refuses them.

The whole command is judged, never its first word. It has to be written in a small part of the
shell's language that bash and zsh read the same way, so nothing in it is expanded: plain words,
words in quotes, ``|``, ``&&``, ``;``, ``2>&1`` and ``2>/dev/null``. Then each program needs a rule
here, and each of its options a place in that rule. What a rule does not know is asked about.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from .labels import is_inside

# -- the shell's language ----------------------------------------------------------------------

_PLAIN = r"[A-Za-z0-9_@%+=:,./~-]"
# Without `^`, which zsh can be told to read as a wildcard.
_WORD = re.compile(
    rf"(?P<head>{_PLAIN}*)"
    r"(?:'(?P<single>[^'\x00-\x1f\x7f]*)'|\"(?P<double>[^\"$`\\!\x00-\x1f\x7f]*)\")?"
    rf"(?P<tail>{_PLAIN}*)"
)
_NEXT = re.compile(r" *(\||&&|;)? *")
_QUIET = re.compile(r"2>(?:&1|/dev/null)(?=[ ;|&]|$)")
"""Errors go where the output goes, or nowhere. Any other redirection may write a file."""
_PROGRAM_PATH = "="
"""To zsh a plain word that begins so is the path of a program."""


@dataclass
class SimpleCommand:
    """``after`` is what joins it to the command before it."""

    after: str
    words: list[str] = field(default_factory=list[str])


def simple_commands(command: str) -> list[SimpleCommand] | None:
    """The commands of a chain; None for anything that is not in the small part of the language."""
    found = [SimpleCommand("")]
    at = _NEXT.match(command, 0)
    position = 0 if at is None else at.end()
    if at is None or at[1]:
        return None
    while position < len(command):
        words = found[-1].words
        quiet = _QUIET.match(command, position) if words and command[position - 1] == " " else None
        if quiet is not None:
            end = quiet.end()
        else:
            word = _WORD.match(command, position)
            if word is None or word.end() == position or word["head"].startswith(_PROGRAM_PATH):
                return None
            quoted = word["single"] if word["single"] is not None else word["double"]
            if not words and quoted is not None:
                return None
            words.append(word["head"] + (quoted or "") + word["tail"])
            end = word.end()
        gap = _NEXT.match(command, end)
        if gap is None or (gap.end() == end and end < len(command)):
            return None
        if gap[1]:
            found.append(SimpleCommand(gap[1]))
        position = gap.end()
    return found if all(one.words for one in found) else None


_HEREDOC_MESSAGE = re.compile(
    r"(?P<before>[^\n]* )\"\$\(cat <<'EOF'\n"
    r"(?P<text>[^'\"`$\\()\x00-\x09\x0b-\x1f\x7f]*)\nEOF\n\)\""
)


def _without_heredoc(command: str) -> str:
    """``git commit -m "$(cat <<'EOF' ...)"`` at the end of a command, as agents write a commit
    message, with a plain word in the place of the message.

    Only there: anywhere else the text could be an option. The command before it has to be
    ``git commit``, then options that take no value, then ``-m``. Nothing in the message is
    expanded, because ``EOF`` is quoted. Quotes, backslashes and brackets are not allowed in it all
    the same: the bash of macOS (3.2) looks for the end of ``$(`` without knowing the heredoc. Any
    other form stays as it is, and asks.
    """
    found = _HEREDOC_MESSAGE.fullmatch(command)
    if found is None or "<<" in found["text"] or "EOF" in found["text"].split("\n"):
        return command
    lead = simple_commands(found["before"])
    if lead is None or lead[-1].words[:2] != ["git", "commit"] or len(lead[-1].words) < 3:
        return command
    *options, last = lead[-1].words[2:]
    commit = _GIT_REFUSED["commit"]
    if not all(map(commit.flags.fullmatch, options)) or _MESSAGE.fullmatch(last) is None:
        return command
    return f"{found['before']}'message'"


# -- the programs ------------------------------------------------------------------------------

_ANY = re.compile(r".*", re.DOTALL)
_NONE = re.compile(r"(?!)")
_NUMBER = re.compile(r"[+-]?[0-9]+")


@dataclass(frozen=True)
class _Rule:
    """``flags`` match a whole word that needs nothing after it. The word after one that matches
    a key of ``values`` belongs to it and has to match the value. All other words that begin with
    ``-`` are unknown; the rest are operands."""

    flags: re.Pattern[str] = _NONE
    values: Mapping[re.Pattern[str], re.Pattern[str]] = field(
        default_factory=dict[re.Pattern[str], re.Pattern[str]]
    )
    first: re.Pattern[str] = _ANY
    operand: re.Pattern[str] = _ANY
    most: int | None = None
    needs: re.Pattern[str] | None = None
    ends_options: bool = True
    reads_operands: bool = True

    def allows(self, arguments: Sequence[str], cwd: str) -> bool:
        operands = self._operands(arguments)
        if operands is None or (self.most is not None and len(operands) > self.most):
            return False
        if self.needs is not None and not any(map(self.needs.fullmatch, arguments)):
            return False
        if operands and self.first.fullmatch(operands[0]) is None:
            return False
        return all(
            self.operand.fullmatch(operand) is not None
            and (not self.reads_operands or _is_ordinary(operand, cwd))
            for operand in operands
        )

    def _operands(self, arguments: Sequence[str]) -> list[str] | None:
        found: list[str] = []
        words = iter(arguments)
        for word in words:
            if word == "--" and self.ends_options:
                return [*found, *words]
            if self.flags.fullmatch(word) is not None:
                continue
            wanted = next((v for k, v in self.values.items() if k.fullmatch(word)), None)
            if wanted is not None:
                value = next(words, None)
                if value is None or wanted.fullmatch(value) is None:
                    return None
            elif word.startswith("-") and word != "-":
                return None
            else:
                found.append(word)
        return found


def _is_ordinary(name: str, cwd: str) -> bool:
    """False for what is there and is no file or directory: a device or a pipe can hold the
    command up, or give more than it should."""
    try:
        mode = os.stat(os.path.join(cwd, os.path.expanduser(name))).st_mode
    except (OSError, ValueError):
        return True
    return stat.S_ISREG(mode) or stat.S_ISDIR(mode)


def _c(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.DOTALL)


_PRINTS = _Rule(flags=_ANY, reads_operands=False)
_LINES = r"-q|-v|-[0-9]+|-[nc][+-]?[0-9]+"
_READERS: Mapping[str, _Rule] = {
    "ls": _PRINTS,
    "pwd": _PRINTS,
    "echo": _PRINTS,
    "true": _PRINTS,
    "cat": _Rule(flags=_c(r"-[AbEenstTuv]+")),
    "head": _Rule(flags=_c(_LINES), values={_c("-[nc]"): _NUMBER}),
    # Without `-f`, also in its old form `+5f`: it waits for ever.
    "tail": _Rule(flags=_c(_LINES), values={_c("-[nc]"): _NUMBER}, operand=_c(r"[\w./~-].*")),
    "wc": _Rule(flags=_c("-[clmwL]+")),
    "grep": _Rule(
        flags=_c(
            r"-[aEFGHIhiLlnocqRrsvwx]+|-[ABCm][0-9]+|--(include|exclude|exclude-dir)=.*"
            r"|--colou?r(=(never|always|auto))?"
        ),
        values={
            _c("-[aEFGHIhiLlnocqRrsvwx]*e"): _ANY,
            _c("-[aEFGHIhiLlnocqRrsvwx]*[ABCm]"): _NUMBER,
        },
    ),
    # Without `--pre`, `--hostname-bin` and `-z`, which start programs.
    "rg": _Rule(
        flags=_c(
            r"-[FHIilnNoPsSUvwxc]+|-[ABCm][0-9]+|--files|--hidden|--no-ignore|--(glob|type)=.*"
        ),
        values={
            _c("-[FHIilnNoPsSUvwxc]*[egt]"): _ANY,
            _c("-[FHIilnNoPsSUvwxc]*[ABCm]"): _NUMBER,
        },
    ),
    # Only line numbers to print: `w`, `r` and `e` of the script write, read and run.
    "sed": _Rule(
        flags=_c("-n"),
        first=_c(r"([0-9]+|\$)(,([0-9]+|\$))?p(; *([0-9]+|\$)(,([0-9]+|\$))?p)*"),
    ),
    # Its tests follow the directories, and `--` ends the options but not the tests.
    "find": _Rule(
        flags=_c("-not|-a|-o|-print|-prune"),
        values={
            _c("-i?name|-i?path"): _ANY,
            _c("-type"): _c("[fdl]"),
            _c("-(max|min)depth"): _c("[0-9]+"),
        },
        ends_options=False,
    ),
    # Without `-o`, which writes, and `--compress-program`, which runs.
    "sort": _Rule(
        flags=_c(r"-[bdfghiMnrRuV]+|-k[0-9.,bdfghiMnRrV]+|-t."),
        values={_c("-k"): _c("[0-9.,bdfghiMnRrV]+"), _c("-t"): _c(".")},
    ),
    # Only behind a pipe: a second name is the file it writes, on macOS also an option that comes
    # after the first name.
    "uniq": _Rule(flags=_c("-[cdiu]+"), most=0),
    "cut": _Rule(
        flags=_c("-s|-d.|-[fc][0-9,-]+"), values={_c("-d"): _c("."), _c("-[fc]"): _c("[0-9,-]+")}
    ),
    "tr": _Rule(flags=_c("-[cCds]+"), reads_operands=False),
}
"""Not here: programs that run others or that write by one of their operands or a part of their
script (``awk``, ``less``, ``xargs``, ``tee``, ``file``, ``env``)."""

_COLOUR = r"C(?:red|green|blue|reset|\([a-z0-9#, ]*\))"
_COLUMN = r"(?:<|>|>>|><)\|?\(-?[0-9]+(?:,(?:trunc|ltrunc|mtrunc))?\)"
_PLACE = (
    r"(?:%|[-+ ]?(?:[HhTtPpDdSesfbBNmn]|a[nNeElLdDrtiIsh]|c[nNeElLdDrtiIsh]|g[DdnNeEs]"
    rf"|x[0-9a-fA-F]{{2}}|w\([0-9, ]*\)|{_COLOUR}|{_COLUMN}))"
)
_TEXT = rf"(?:[^%\x00-\x1f]|%{_PLACE})*"
FORMAT = re.compile(
    r"(?:oneline|short|medium|full|fuller|reference|email|mboxrd|raw)?"
    rf"|t?format:{_TEXT}|(?=[^%]*%){_TEXT}",
    re.DOTALL,
)
"""A form for ``git log``: its own names, or text with placeholders that print something of the
commit. Not here: ``%G`` starts the program for signatures and ``%(...)`` can start another git.
After ``+``, ``-`` or a blank no second ``%`` may come: git then reads on from there. A single word
that is no name of git is one of the settings, which has to be asked for by its text."""
_FORMAT = rf"--(?:format|pretty)=(?:{FORMAT.pattern})"
_COMMON = r"--no-color|--stat|--shortstat|--numstat|--name-only|--name-status|--summary|-p"
_GIT_LOOKS: Mapping[str, _Rule] = {
    "status": _Rule(
        flags=_c(
            r"-s|-b|-sb|--short|--branch|--long|--porcelain(=v?[12])?|-u(no|normal|all)?"
            r"|--untracked-files(=(no|normal|all))?|--ignored"
        ),
        reads_operands=False,
    ),
    "diff": _Rule(
        flags=_c(
            _COMMON
            + r"|--cached|--staged|--check|--quiet|--exit-code|--word-diff|-w|-b|-M|-U[0-9]+"
        ),
        reads_operands=False,
    ),
    "log": _Rule(
        flags=_c(
            _COMMON + r"|--oneline|--graph|--all|--decorate|--no-merges|--merges|--reverse|--follow"
            r"|--first-parent|--abbrev-commit|-n?[0-9]+|--max-count=[0-9]+|" + _FORMAT
        ),
        values={_c("-n"): _c("[0-9]+")},
        reads_operands=False,
    ),
    "show": _Rule(
        flags=_c(_COMMON + r"|--oneline|--no-patch|-s|-q|--quiet|-w|-U[0-9]+|" + _FORMAT),
        reads_operands=False,
    ),
    "blame": _Rule(
        flags=_c(r"-[wMCeltsn]+|-L[0-9]+(,\+?[0-9]+)?|--show-email|--porcelain|--line-porcelain"),
        values={_c("-L"): _c(r"[0-9]+(,\+?[0-9]+)?")},
        reads_operands=False,
    ),
    "merge-base": _Rule(
        flags=_c("-a|--all|--octopus|--independent|--is-ancestor|--fork-point"),
        reads_operands=False,
    ),
    "rev-parse": _Rule(
        flags=_c(
            r"--(verify|quiet|short(=[0-9]+)?|abbrev-ref(=(strict|loose))?|symbolic(-full-name)?"
            r"|show-toplevel|show-prefix|show-cdup|git-dir|absolute-git-dir|git-common-dir"
            r"|is-inside-work-tree|is-inside-git-dir|is-bare-repository|is-shallow-repository)|-q"
        ),
        reads_operands=False,
    ),
    # A name after `git branch` makes a branch.
    "branch": _Rule(
        flags=_c("-a|-r|-v|-vv|--all|--remotes|--verbose|--list|--show-current"), most=0
    ),
}
"""The options that only look. Another may write a file (``--output``), run a program
(``--ext-diff``) or delete a branch (``-D``)."""

_MESSAGE = _c("-[aqs]*m")
_GIT_REFUSED: Mapping[str, _Rule] = {
    "add": _Rule(flags=_c("-[Auvn]+|--all|--update|--verbose|--dry-run"), reads_operands=False),
    # Without a message git starts an editor.
    "commit": _Rule(
        flags=_c("-[aqs]+|--all|--quiet|--signoff|--allow-empty|--message=.*"),
        values={_MESSAGE: _ANY},
        needs=_c("-[aqs]*m|--message=.*"),
        reads_operands=False,
    ),
}
"""While commands cannot write ``.git``, these change nothing: git cannot make its lock. It may have
started a file monitor by then, so its settings count here too. An option that loads or runs
something is not here."""


def command_is_harmless(
    command: str,
    *,
    cwd: str,
    workspace_root: str,
    git_is_closed: bool = False,
    environ: Mapping[str, str] | None = None,
    git_runs_nothing: Callable[[str], bool] = lambda _directory: False,
) -> bool:
    """Whether the whole command only reads, and runs nothing that a file of the project names.

    ``git_is_closed``: the settings of the session close the git directories to commands.
    ``environ``: where the shell finds ``PATH``. ``git_runs_nothing``: whether git, in the directory
    given, takes the workspace's own repository and would start no program, by its settings; asked
    only for a git command that passes otherwise. Tests and linters are on no list: they run code
    and settings of the project, which the session can write.
    """
    plain = _without_heredoc(command)
    commands = simple_commands(plain)
    if commands is None:
        return False
    env: Mapping[str, str] = {} if environ is None else environ
    if commands[0].words[0] == "cd" and len(commands) > 1:
        # Behind `|` it would change the directory of its own shell only.
        if commands[1].after == "|" or "CDPATH" in env:
            return False
        moved = _plain_directory(commands[0].words[1:], cwd, workspace_root)
        if moved is None:
            return False
        cwd, commands = moved, commands[1:]

    def harmless(argv: Sequence[str]) -> bool:
        if argv[0] != "git":
            rule = _READERS.get(argv[0])
            return rule is not None and rule.allows(argv[1:], cwd)
        name = argv[1] if len(argv) > 1 else ""
        rule = _GIT_LOOKS.get(name) or (_GIT_REFUSED.get(name) if git_is_closed else None)
        return rule is not None and rule.allows(argv[2:], cwd)

    if not all(harmless(one.words) for one in commands):
        return False
    programs = {one.words[0] for one in commands}
    if plain != command:
        programs.add("cat")
    if "git" in programs:
        programs.add("git-lfs")
    if any(_is_of_the_project(name, cwd, workspace_root, env.get("PATH", "")) for name in programs):
        return False
    return "git" not in programs or git_runs_nothing(cwd)


def _plain_directory(arguments: Sequence[str], cwd: str, workspace_root: str) -> str | None:
    """Where ``cd`` goes, when that is a directory of the workspace that no link leads to."""
    if len(arguments) != 1 or arguments[0].startswith(("-", "~")):
        return None
    path = os.path.normpath(os.path.join(cwd, arguments[0]))
    if not is_inside(path, os.path.realpath(workspace_root)) or os.path.realpath(path) != path:
        return None
    return path if os.path.isdir(path) else None


def _is_of_the_project(name: str, cwd: str, workspace_root: str, path_env: str) -> bool:
    """Whether ``PATH`` leads to a program in the workspace, which the session can overwrite."""
    root = os.path.realpath(workspace_root)
    for directory in path_env.split(os.pathsep):
        path = os.path.join(cwd, directory, name)
        if os.access(path, os.X_OK) and not os.path.isdir(path):
            place = os.path.realpath(os.path.dirname(path))
            return is_inside(place, root) or is_inside(os.path.realpath(path), root)
    return False
