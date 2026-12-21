"""Regenerate scanner recordings with the real, pinned tools.

Run by hand on a machine that has the pinned scanners installed::

    uv run python packages/pipeline/tests/recordings/record.py --case gitleaks_secrets
    uv run python packages/pipeline/tests/recordings/record.py --all

Each case lives in ``packages/pipeline/tests/fixtures/recordings/<case>``; its
``meta.json`` and ``calls/`` are rewritten. Not collected by pytest.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from crossguard_pipeline.scanning import record_case

CASES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "recordings"


def _bandit_python() -> dict[str, str]:
    """The interpreter line of ``bandit --version``: it decides which syntax
    Bandit can parse, so a recording states it."""
    if shutil.which("bandit") is None:
        return {}
    done = subprocess.run(["bandit", "--version"], capture_output=True, check=False, timeout=60)
    lines = done.stdout.decode("utf-8", errors="replace").splitlines()
    return {"bandit_python": lines[1].strip()} if len(lines) > 1 else {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--case", action="append", metavar="NAME", help="a case to record")
    group.add_argument("--all", action="store_true", help="record every case")
    args = parser.parse_args(argv)
    names: list[str]
    if args.all:
        names = sorted(p.name for p in CASES_DIR.iterdir() if (p / "case.json").is_file())
    else:
        names = list(args.case)
    extra = _bandit_python()
    for name in names:
        case_dir = CASES_DIR / name
        if not (case_dir / "case.json").is_file():
            print(f"record: no case named {name}", file=sys.stderr)
            return 2
        meta = record_case(case_dir, extra_meta=extra)
        print(f"recorded {name}: {meta}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
