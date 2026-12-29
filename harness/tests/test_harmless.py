"""Which shell commands need no question, and the ways around each entry of the list."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from crossguard_harness.harmless import command_is_harmless, simple_commands
from crossguard_harness.labels import KNOWN_CLEAN_COMMANDS


@pytest.fixture
def repository(real_tmp: Path) -> str:
    root = real_tmp / "repo"
    (root / ".git").mkdir(parents=True)
    (root / "src").mkdir()
    return str(root)


def _harmless(command: str, cwd: str, *, closed: bool = True) -> bool:
    return command_is_harmless(command, cwd=cwd, workspace_root=cwd, git_is_closed=closed)


READS = r"""
ls
ls -la src
pwd
true
echo done
echo 'a b'
cat src/app.py
cat -n 'a file.py' "b file.py"
head -50 src/app.py
head -n 5 -- src/app.py
tail -n +5 src/app.py
tail -c 100 src/app.py
wc -l src/app.py
grep -rn retry src
grep -rnE 'def (get|put)\(' --include='*.py' src
grep -rn "two words" .
grep -A 3 -m1 -ie -x src
grep -- -f src
rg -n 'a|b' src
rg --files -g '*.py'
sed -n 1,40p src/app.py
sed -n '3p;10,$p' src/app.py
find . -name '*.py' -type f -maxdepth 3
find src -not -name -delete
sort -t, -k2,2n src/app.py
sort -k 2 -t ',' src/app.py
sort src/app.py | uniq -c
cut -d ' ' -f 1,3-5 src/app.py
cat src/app.py | head -50
grep -rn retry src|sort|uniq -c | sort -rn | head
ls && pwd
git log --oneline | head -5 && git status
git status
git status -sb
git status --porcelain=v2
git diff
git diff --stat HEAD~1 -- src/app.py
git diff 'HEAD^'
git diff --cached -- '*.py'
git log --oneline -5
git log -n 3 main..HEAD
git branch
git branch --show-current
""".strip().split("\n")

# Each one runs, writes, waits for ever, or is not understood.
ASKS = r"""
pytest
uv run pytest
ruff check .
uv run ruff check
pyright
make
python -c x
cat src/app.py | sh
grep -rh --include='*.sh' x . | sh
grep -rl x src | xargs rm
grep -f patterns src
grep --file=patterns src
grep -rnf patterns src
grep -A -f src
grep -z x src
grep --include
sed -i s/a/b/ src/app.py
sed -n 1p src/app.py -i
sed -ni 1p src/app.py
sed -n -i.bak 1p src/app.py
sed s/a/b/ src/app.py
sed 's/a/b/w x' src/app.py
sed -n '1,40p;w x' src/app.py
sed -n '1,40p;1e id' src/app.py
sed -n '1r /etc/hosts' src/app.py
sed -n 1e src/app.py
sed '1,40pw x' src/app.py
sed -e 1p -e 'w x' src/app.py
sed -f script src/app.py
sed -n --expression='w x' 1p
tail -f src/app.py
tail -F src/app.py
tail -5f src/app.py
tail +5f src/app.py
tail --follow src/app.py
tail -n 5 -f src/app.py
head -n -f src/app.py
cat /dev/zero
cat pipe
cat src/../pipe
head -c 5 /dev/random
grep x pipe
ls | cat - pipe
find . -exec id ;
find . -exec id '{}' +
find . -name x -delete
find . -- -delete
find -- . -delete
find . -fprint out
find . -fprintf out x
find . -fls out
find . -ok id
find . -execdir id
find . -type f -name
find . -type delete
find . -files0-from x
find -f . -delete
rg --pre ./x a
rg --pre=./x a
rg --hostname-bin=./x a
rg -z a
rg --search-zip a
rg -nz a
rg -f patterns
sort -o src/app.py src/app.py
sort src/app.py -o src/app.py
sort -ro out src/app.py
sort -oout src/app.py
sort --output=out src/app.py
sort --compress-program=./x src/app.py
sort -T src src/app.py
sort --files0-from=x
uniq src/app.py
uniq src/app.py -d
uniq src/app.py out
uniq -- src/app.py out
uniq -c src/app.py out
cut -d x --output-delimiter=y src/app.py
awk 1 src/app.py
awk 'BEGIN{system("id")}'
less src/app.py
more src/app.py
xargs rm
ls | xargs rm
ls | tee out
tee out
file -C -m x
env ls
command ls
exec ls
eval ls
time ls
/bin/ls
./ls
'ls'
l's'
sudo ls
lsof
A=b ls
GIT_EXTERNAL_DIFF=./x git diff
echo x > run.sh
echo x >> run.sh
echo x >| run.sh
echo x 2> run.sh
cat < x
cat <(id)
cat =(id)
cat =ls
=ls
cat ^app.py
git diff HEAD^
cat <<< x
echo `id`
echo $(id)
echo $HOME
echo ${x@P}
echo {a,b}
echo *
echo src/?pp.py
echo [a]
echo **(e:id:)
echo *(e:'id':)
echo x(e:id:)
echo "$(id)"
echo "`id`"
echo "$x"
echo "a\nb"
echo "a!b"
echo a\ b
echo 'a''b'
echo 'a'"b"
echo $'a'
echo #
echo "unclosed
echo 'unclosed
git status; id
ls; id
ls;id
echo x ;id
id && ls
make | head
sh x | cat | wc -l
ls && id && ls
git status & id
git status || id
git status |& id
git status && id
git status | id
git status |
| ls
&& ls
ls | | ls
ls &&& ls
ls &
(ls)
{ ls }
! ls
git
git push
git stash
git -C sub status
git -c core.fsmonitor=./x status
git --git-dir=sub/.git status
git --no-pager log
git diff --output=src/app.py
git diff --ext-diff
git diff --textconv
git diff --no-index a b
git diff --statx
git log --output=x
git log --show-signature
git log -n --output=x
git branch new
git branch -D main
git branch -rd origin/main
git branch --list -- new
git branch --edit-description
git status -v
""".strip().split("\n")

GIT_REFUSED = r"""
git add .
git add -A
git add -- src/app.py
git add -n 'a b'
git commit -m fix
git commit -am "fix the retry"
git commit -qam 'fix (it); really | now'
git commit --message='a b'
git add -A && git commit -m "fix"
""".strip().split("\n")

GIT_STILL_ASKS = r"""
git commit
git commit -a
git commit -m
git commit -F message.txt
git commit --file=message.txt
git commit -m x -F message.txt
git commit -t template -m x
git commit --template=x -m x
git commit -m x -e
git commit -m x --edit
git commit -p -m x
git commit -m x -S
git commit -m x --gpg-sign=x
git commit --amend -m x
git commit -c HEAD
git commit -C HEAD
git commit -m x --no-verify
git commit -nm x
git commit -m x --trailer=a
git commit -m "$(cat x)"
git add -p
git add -i
git add -e
git add --patch
git add --pathspec-from-file=x
git add --chmod=+x src/app.py
git -c core.hooksPath=x commit -m x
git --git-dir=sub/.git add .
git --work-tree=/ add .
GIT_DIR=sub/.git git add .
GIT_EDITOR=./x git commit -m x
git add . && ./x
git add . | sh
""".strip().split("\n")


@pytest.fixture
def filled(repository: str) -> str:
    root = Path(repository)
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    os.mkfifo(root / "pipe")
    return repository


@pytest.mark.parametrize("command", READS)
def test_a_command_that_only_reads_is_harmless(filled: str, command: str) -> None:
    assert _harmless(command, filled, closed=False)


@pytest.mark.parametrize(
    "command",
    [*ASKS, "", " ", "git status\nid", "git status\rid", "ls\x00", "ls\tsrc", "ls ü", "ls 'a\nb'"],
)
def test_any_other_command_is_not(filled: str, command: str) -> None:
    assert not _harmless(command, filled)


@pytest.mark.parametrize("command", GIT_REFUSED)
def test_what_git_refuses_is_harmless_only_while_the_git_directory_is_closed(
    filled: str, command: str
) -> None:
    assert _harmless(command, filled)
    assert not _harmless(command, filled, closed=False)


@pytest.mark.parametrize("command", GIT_STILL_ASKS)
def test_an_option_of_git_that_runs_or_loads_something_asks(filled: str, command: str) -> None:
    assert not _harmless(command, filled)


def test_the_words_are_those_of_the_shell() -> None:
    assert simple_commands("""a 'b c'|d --e="f g"h && i""") == [
        ["a", "b c"],
        ["d", "--e=f gh"],
        ["i"],
    ]


def test_of_the_known_clean_commands_those_that_run_code_of_the_project_ask(
    repository: str,
) -> None:
    """The older list decides about labels only."""
    asks = {
        prefix for prefix in KNOWN_CLEAN_COMMANDS if not _harmless(" ".join(prefix), repository)
    }
    tools = {("pytest",), ("ruff",), ("pyright",)}
    # Without a message `git commit` starts an editor.
    assert asks == tools | {("uv", "run", *tool) for tool in tools} | {("git", "commit")}


@pytest.mark.parametrize("command", ["git status", "git add ."])
@pytest.mark.parametrize("planted", ["src/.git", "src/HEAD", ".gitmodules", ".git/modules"])
def test_git_asks_where_settings_the_session_can_write_would_count(
    repository: str, planted: str, command: str
) -> None:
    """A repository made in a directory below can name a program that `git status` starts."""
    inside = os.path.join(repository, "src")

    def harmless(text: str) -> bool:
        return command_is_harmless(text, cwd=inside, workspace_root=repository, git_is_closed=True)

    assert harmless(command)
    Path(repository, planted).mkdir()
    assert not harmless(command)
    assert harmless("ls")


def test_git_asks_outside_the_workspace_and_without_a_repository(
    repository: str, real_tmp: Path
) -> None:
    outside = str(real_tmp)
    assert not command_is_harmless("git status", cwd=outside, workspace_root=repository)
    Path(repository, ".git").rmdir()
    assert not command_is_harmless("git status", cwd=repository, workspace_root=repository)


@pytest.mark.parametrize("entry", ["{root}/bin", "bin", "{outside}/link"])
def test_a_program_of_the_project_on_the_path_asks(
    repository: str, real_tmp: Path, entry: str
) -> None:
    """The session can overwrite it, and it keeps its right to run."""
    program = Path(repository, "bin", "rg")
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    (real_tmp / "link").mkdir()
    (real_tmp / "link" / "rg").symlink_to(program)
    system = real_tmp / "system"
    system.mkdir()
    (system / "rg").write_text("#!/bin/sh\n", encoding="utf-8")
    (system / "rg").chmod(0o755)
    path = os.pathsep.join([entry.format(root=repository, outside=real_tmp), str(system)])

    def harmless(command: str, path_env: str) -> bool:
        return command_is_harmless(
            command, cwd=repository, workspace_root=repository, path_env=path_env
        )

    assert harmless("rg x", path)
    program.chmod(0o755)
    assert not harmless("rg x", path)
    assert not harmless("ls | rg x", path)
    assert harmless("ls", path)
    # A link in the project to a program outside can be replaced as well.
    program.unlink()
    program.symlink_to(system / "rg")
    if "link" not in entry:
        assert not harmless("rg x", path)
    # The one that comes first runs.
    assert harmless("rg x", os.pathsep.join([str(system), path]))
