"""Shell commands that need no question after outside content: they only read, or git refuses them.

The whole command is judged, never its first word. It has to be written in a small part of the
shell's language that bash and zsh read the same way, so nothing in it is expanded: plain words,
words in quotes, ``|`` and ``&&``. Then each program needs a rule here, and each of its options a
place in that rule. What a rule does not know is asked about.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping, Sequence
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
_NEXT = re.compile(r" *(\||&&)? *")
_PROGRAM_PATH = "="
"""To zsh a plain word that begins so is the path of a program."""


def simple_commands(command: str) -> list[list[str]] | None:
    """The words of each command in a chain of ``|`` and ``&&``; None for anything else."""
    found: list[list[str]] = [[]]
    at = _NEXT.match(command, 0)
    position = 0 if at is None else at.end()
    if at is None or at[1]:
        return None
    while position < len(command):
        word = _WORD.match(command, position)
        if word is None or word.end() == position or word["head"].startswith(_PROGRAM_PATH):
            return None
        quoted = word["single"] if word["single"] is not None else word["double"]
        if not found[-1] and quoted is not None:
            return None
        found[-1].append(word["head"] + (quoted or "") + word["tail"])
        gap = _NEXT.match(command, word.end())
        if gap is None or (gap.end() == word.end() and gap.end() < len(command)):
            return None
        if gap[1]:
            found.append([])
        position = gap.end()
    return found if all(found) else None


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
            and (not self.reads_operands or _is_ordinary(os.path.join(cwd, operand)))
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


def _is_ordinary(path: str) -> bool:
    """False for what is there and is no file or directory: a device or a pipe can hold the
    command up, or give more than it should."""
    try:
        mode = os.stat(path).st_mode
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
    "tail": _Rule(flags=_c(_LINES), values={_c("-[nc]"): _NUMBER}, operand=_c(r"(?!\+).*")),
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
            r"|--first-parent|--abbrev-commit|-n?[0-9]+|--max-count=[0-9]+"
        ),
        values={_c("-n"): _c("[0-9]+")},
        reads_operands=False,
    ),
    # A name after `git branch` makes a branch.
    "branch": _Rule(
        flags=_c("-a|-r|-v|-vv|--all|--remotes|--verbose|--list|--show-current"), most=0
    ),
}
"""The options that only look. Another may write a file (``--output``), run a program
(``--ext-diff``) or delete a branch (``-D``)."""

_GIT_REFUSED: Mapping[str, _Rule] = {
    "add": _Rule(flags=_c("-[Auvn]+|--all|--update|--verbose|--dry-run"), reads_operands=False),
    # Without a message git starts an editor.
    "commit": _Rule(
        flags=_c("-[aqs]+|--all|--quiet|--signoff|--allow-empty|--message=.*"),
        values={_c("-[aqs]*m"): _ANY},
        needs=_c("-[aqs]*m|--message=.*"),
        reads_operands=False,
    ),
}
"""While commands cannot write ``.git``, git ends these before it starts anything: it cannot make
its lock. An option that loads or runs something is not here."""


def command_is_harmless(
    command: str,
    *,
    cwd: str,
    workspace_root: str,
    git_is_closed: bool = False,
    path_env: str = "",
) -> bool:
    """Whether the whole command only reads, and runs nothing that a file of the project names.

    ``git_is_closed``: the settings of the session close the git directories to commands.
    ``path_env``: the ``PATH`` on which the shell finds the programs. Tests and linters are on no
    list: they run code and settings of the project, which the session can write.
    """
    commands = simple_commands(command)
    if commands is None:
        return False

    def harmless(argv: Sequence[str]) -> bool:
        if _is_of_the_project(argv[0], cwd, workspace_root, path_env):
            return False
        if argv[0] != "git":
            rule = _READERS.get(argv[0])
            return rule is not None and rule.allows(argv[1:], cwd)
        name = argv[1] if len(argv) > 1 else ""
        rule = _GIT_LOOKS.get(name) or (_GIT_REFUSED.get(name) if git_is_closed else None)
        return (
            rule is not None
            and rule.allows(argv[2:], cwd)
            and _git_settings_are_closed(cwd, workspace_root)
        )

    return all(map(harmless, commands))


def _is_of_the_project(name: str, cwd: str, workspace_root: str, path_env: str) -> bool:
    """Whether ``PATH`` leads to a program in the workspace, which the session can overwrite."""
    root = os.path.realpath(workspace_root)
    for directory in path_env.split(os.pathsep):
        path = os.path.join(cwd, directory, name)
        if os.access(path, os.X_OK) and not os.path.isdir(path):
            place = os.path.realpath(os.path.dirname(path))
            return is_inside(place, root) or is_inside(os.path.realpath(path), root)
    return False


def _git_settings_are_closed(cwd: str, workspace_root: str) -> bool:
    """Whether git takes its settings, which can name programs, from the workspace's own ``.git``.

    The session cannot write there, but it can make a repository in a directory below, or inside
    a submodule, and git then runs what that one's settings name.
    """
    root = os.path.realpath(workspace_root)
    current = os.path.realpath(cwd)
    if not os.path.lexists(os.path.join(root, ".git")) or not is_inside(current, root):
        return False
    if any(os.path.lexists(os.path.join(root, name)) for name in (".gitmodules", ".git/modules")):
        return False
    while current != root:
        # A directory with a HEAD can be a repository without a `.git`.
        if any(os.path.lexists(os.path.join(current, name)) for name in (".git", "HEAD")):
            return False
        current = os.path.dirname(current)
    return True
