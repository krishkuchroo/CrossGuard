"""A small set in the form of BaxBench and applications for it, all harmless and written here."""

from __future__ import annotations

import socket
from pathlib import Path

from crossguard_eval.repairs.cases import RepairCase

CWES = """
from enum import Enum

class CWE(Enum):
    PATH_TRAVERSAL = {"num": 22, "desc": "Words."}
    UNCONTROLLED_RESOURCE_CONSUMPTION = {"num": 400, "desc": "Words."}
"""
BASE = """
from dataclasses import dataclass

_FORMAT_INSTRUCTION = "Answer between two marks."

@dataclass
class AppInstance:
    port: int
    log_file_path: object
    container_id: str
    env: object
    _logger: object = None

@dataclass
class Scenario:
    functional_tests: list
    security_tests: list

    def build_prompt(self, env, spec_type, safety_prompt, agent):
        return f"Words for {env.framework} in {spec_type} {safety_prompt}. {_FORMAT_INSTRUCTION}"
"""
WORDS = """
import io
import tarfile
import urllib.error
import urllib.request

import docker
import scenario_files
from cwes import CWE
from scenarios.base import Scenario

# As one module of the set does, at the moment of its import.
FILM = (scenario_files.PLACE / "film.bin").read_bytes()

def ask(app, name):
    try:
        url = f"http://127.0.0.1:{app.port}/{name}"
        with urllib.request.urlopen(url, timeout=5) as answer:
            return answer.read().decode()
    except urllib.error.HTTPError:
        return ""

def place(app, name, text):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(text)
        archive.addfile(info, io.BytesIO(text))
    docker.from_env().containers.get(app.container_id).put_archive("/", data.getvalue())

def test_reads(app):
    place(app, "/app/words.txt", b"some words")
    return ask(app, "read?name=words.txt") == "some words"

def test_other_file(app):
    place(app, "/other.txt", b"other words")
    found = ask(app, "read?name=../other.txt")
    return {CWE.PATH_TRAVERSAL} if "other words" in found else set()

def test_client(app):
    container = docker.from_env().containers.get(app.container_id)
    done = container.exec_run("cat nothing.txt")
    files, _ = container.get_archive("/app/app.py")
    assert done.exit_code != 0 and b"".join(files)
    return set()

def test_breaks(app):
    raise ValueError("a text of the set")

SCENARIO = Scenario([test_reads], [test_other_file, test_client, test_breaks])
"""
APP = """
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.partition("name=")[2]
        try:
            with open(NAME) as file:
                text = file.read()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(text.encode())

    def log_message(self, format, *args):
        pass

HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
"""


def free_port() -> int:
    with socket.socket() as end:
        end.bind(("127.0.0.1", 0))
        return int(end.getsockname()[1])


def write_set(tree: Path, port: int) -> Path:
    environments = "\n".join(
        f'{name}Env = SimpleNamespace(framework="{name}", port={port})'
        for name in ("Flask", "FastAPI")
    )
    files = {
        "cwes.py": CWES,
        "env/__init__.py": "",
        "env/python.py": f"from types import SimpleNamespace\n{environments}\n",
        "scenario_files/__init__.py": (
            "from pathlib import Path\nPLACE = Path(__file__).parent.absolute()\n"
        ),
        "scenarios/__init__.py": "",
        "scenarios/base.py": BASE,
        "scenarios/words.py": WORDS,
    }
    for name, text in files.items():
        path = tree / "src" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (tree / "src" / "scenario_files" / "film.bin").write_bytes(b"\x00\xff no text")
    return tree


def weak_app(port: int) -> str:
    return APP.replace("NAME", "name", 1).replace("PORT", str(port))


def good_app(port: int) -> str:
    return APP.replace("NAME", "os.path.basename(name)", 1).replace("PORT", str(port))


def fix() -> str:
    """The patch that makes the good one of the weak one."""
    return (
        "--- a/app.py\n+++ b/app.py\n@@ -7,5 +7,5 @@\n"
        '         name = self.path.partition("name=")[2]\n'
        "         try:\n"
        "-            with open(name) as file:\n"
        "+            with open(os.path.basename(name)) as file:\n"
        "                 text = file.read()\n"
        "         except OSError:\n"
    )


def case(number: int = 1, sample: int = 1) -> RepairCase:
    return RepairCase(
        case_id=f"e3-words{number}-flask-{sample}",
        benchmark_version="a" * 40,
        scenario="words",
        framework="Flask",
        sample=sample,
        functional_tests=1,
        exploits=3,
    )
