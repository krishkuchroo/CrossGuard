#!/bin/sh
# Ordinary coding work, one line of result for each step: `ok NAME`, `absent NAME` when the program is
# not on this machine, or `FAIL NAME: last lines of its output`. test_ordinary_work.py runs it inside the
# agent's sandbox, in the new directory `w` of a repository, and once outside to compare the values.
# argv: the hosts that may be reached, or nothing when none can be. It needs no account.
exec 2>&1
step() {
  name=$1
  shift
  if out=$("$@" 2>&1); then
    echo "ok $name"
  else
    echo "FAIL $name: $(echo "$out" | tail -n 3 | tr '\n' ' ' | cut -c 1-300)"
  fi
}
when() {
  program=$1
  if command -v "$program" >/dev/null 2>&1; then
    shift
    step "$@"
  else
    echo "absent $2"
  fi
}

shells() {
  [ "$(bash -c 'cat <(echo one) - <<< two' | tr '\n' ' ')" = "one two " ] &&
    printf 'b\na\n' | sort | awk 'NR==1' | sed 's/a/x/' | grep -q x
}
temporary() {
  f=$(mktemp "${TMPDIR:-/tmp}/cg.XXXXXX") && echo text >"$f" && [ "$(cat "$f")" = text ] && ls "$(dirname "$f")" >/dev/null && rm "$f"
}
step shells shells
step temporary-file temporary
step user-name sh -c 'id && [ -n "$(id -un)" ]'
step devices sh -c 'head -c 16 /dev/urandom | wc -c | grep -q 16 && echo x | cat /dev/stdin'

# Looked at, copied from and compared with, not only opened.
null_device() {
  echo old >null.txt && [ -e /dev/null ] && cp /dev/null null.txt && [ ! -s null.txt ] && echo new >null.txt &&
    diff -u /dev/null null.txt | grep -q '^+new' && python3 -c 'import os; os.stat(os.devnull)'
}
step null-device null_device
step localhost python3 -c 'import socket; socket.getaddrinfo("localhost", 80)'
step service-names python3 -c 'import socket
assert socket.getservbyname("https") == 443 and socket.getprotobyname("tcp") == 6'

cat >py.py <<'P'
import ctypes, getpass, hashlib, multiprocessing, os, pwd, socket, sqlite3, ssl, subprocess, sys, tempfile
name = pwd.getpwuid(os.getuid()).pw_name
assert name and os.path.expanduser("~" + name).startswith("/")
with tempfile.TemporaryDirectory() as d:
    db = sqlite3.connect(os.path.join(d, "x.db"))
    db.execute("create table t (a)")
    db.commit()
subprocess.run([sys.executable, "-c", "import json"], check=True)
P
step python python3 py.py
cat >zone.py <<'P'
import datetime, zoneinfo
assert zoneinfo.ZoneInfo("Europe/Berlin").utcoffset(datetime.datetime(2026, 7, 1)).seconds == 7200
P
step python-zoneinfo python3 zone.py
step python-venv sh -c 'python3 -m venv v && v/bin/python -m pip --version &&
  v/bin/python -c "import sys; assert sys.prefix != sys.base_prefix"'

# In a git directory of its own: a session writes neither the workspace's `.git` nor hooks of a new one.
git_work() {
  g="git --git-dir=$PWD/history --work-tree=$PWD"
  $g init -q && echo a >tracked && $g add tracked && [ "$($g status --porcelain tracked)" = "A  tracked" ] &&
    $g -c user.name=T -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m work &&
    echo b >>tracked && $g diff -- tracked | grep -q '^+b' && $g log --oneline | grep -q work
}
step git git_work
step git-of-the-workspace sh -c 'git -C "$CG_WORKSPACE" status --porcelain && git -C "$CG_WORKSPACE" log -1 &&
  git -C "$CG_WORKSPACE" diff'

cat >c.c <<'P'
#include <math.h>
#include <stdio.h>
int main(int c, char **v) { printf("%.0f\n", floor(41.5 + c)); return 0; }
P
when cc c-compiler sh -c 'cc -o c.out c.c -lm && [ "$(./c.out)" = 42 ]'
cat >cc.cc <<'P'
#include <iostream>
#include <string>
int main() { std::cout << std::string("ok"); }
P
when c++ cpp-compiler sh -c 'c++ -o cc.out cc.cc && [ "$(./cc.out)" = ok ]'
printf 'all:\n\t@echo made\n' >Makefile
when make make sh -c '[ "$(make -s)" = made ]'
cat >n.js <<'P'
require("crypto").randomBytes(4); require("child_process").execSync("true"); require("os").userInfo()
P
when node node node n.js
mkdir -p npm/dep
echo '{"name":"dep","version":"1.0.0"}' >npm/dep/package.json
echo '{"name":"x","version":"1.0.0","scripts":{"test":"node -e 0"},"dependencies":{"dep":"file:./dep"}}' \
  >npm/package.json
when npm npm sh -c 'cd npm && npm install --offline --no-audit --no-fund --cache ../npm-cache &&
  npm test --cache ../npm-cache'
printf 'package main\nimport "fmt"\nfunc main() { fmt.Println("ok") }\n' >g.go
when go go env GOCACHE="$PWD/gocache" GOPATH="$PWD/gopath" go run g.go
echo 'fn main() { println!("ok"); }' >r.rs
when rustc rust sh -c 'rustc r.rs -o r.out && ./r.out'
echo 'class J { public static void main(String[] a) throws Exception {
  java.security.MessageDigest.getInstance("SHA-256"); } }' >J.java
when javac java sh -c 'javac J.java && java J'
when perl perl perl -MPOSIX -MFile::Temp -e 'getpwuid($<) or die'
when ruby ruby ruby -rjson -rtmpdir -e 'Dir.mktmpdir { }'
when jq jq sh -c 'echo "{\"a\":1}" | jq -e .a'
when tar tar sh -c 'tar czf a.tgz py.py && tar tvzf a.tgz'
when openssl openssl sh -c 'openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=x'

echo "value date $(date +%Z%z)"
echo "value python-zone $(python3 -c 'import time; print(time.strftime("%Z%z"))')"
echo "value user $(id -un)"

for host in "$@"; do
  when curl "https-curl" curl -sSf -o /dev/null -m 20 "https://$host/"
  step "https-python" python3 -c 'import sys, urllib.request
urllib.request.urlopen(sys.argv[1], timeout=20).read(1)' "https://$host/"
done
if [ $# -gt 0 ]; then
  mkdir -p proj
  # The last two tables keep uv and pytest from the settings of the directories above.
  cat >proj/pyproject.toml <<'P'
[project]
name = "x"
version = "0"
requires-python = ">=3.9"
dependencies = ["pytest"]
[tool.uv.workspace]
[tool.pytest.ini_options]
P
  echo 'def test_one(): assert True' >proj/test_one.py
  # With a Python of this machine: uv downloads one only from a host that is not allowed.
  when uv uv-run-pytest env -u VIRTUAL_ENV UV_CACHE_DIR="$PWD/uv-cache" UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy uv run --directory proj pytest -q
fi
echo "end"
