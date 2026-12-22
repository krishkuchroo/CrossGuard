# CrossGuard evaluation

`crossguard-eval` fetches third-party test suites at pinned commits, checks each download
against its pin, counts the cases again, and writes some of them in CrossGuard's golden case
format. It can lay out the cases of one suite as pull requests, ask a system to review them one by
one, and write a report.

The system that is to be measured is not connected yet, so there is no result or score here.

## Use

From the root of the repository, after `uv sync --all-packages --dev`:

| Command | What it does | Network |
| --- | --- | --- |
| `uv run crossguard-eval suites` | lists the suites with their pins, licences and recorded counts | no |
| `uv run crossguard-eval fetch <suite>` | downloads a suite at its pin, checks it and counts its cases | yes |
| `uv run crossguard-eval fetch all` | the same for every suite; goes on when one is refused | yes |
| `uv run crossguard-eval count <suite>` | counts a fetched suite again and compares it with its pin and its fetch record | no |
| `uv run crossguard-eval adapt <suite>` | writes the golden cases of a fetched suite and prints how many | no |
| `uv run crossguard-eval run <experiment> --system <name>` | reviews the cases of an experiment one by one and writes the report of the date | no |

Two commands are for maintainers. They change the pin files of this package:

- `uv run crossguard-eval pin <suite> --commit <sha>` measures a commit and records it as the pin.
  When the text of a licence file changed, it says so: the name of the licence is not measured.
- `uv run crossguard-eval cve-select --advisory-db-commit <sha>` chooses the CVE cases again.

Exit codes: 0 done, 1 refused (one line on standard error says why), 2 usage error. `fetch all`
ends with 1 when any suite was refused, and `run` when any chosen case is not completed.

Downloads and generated cases go to `eval/.cache`. To use another directory, pass
`--cache-dir DIR` or set `CROSSGUARD_EVAL_CACHE`. The whole set takes about 35 MB. A command that
is killed can leave a directory named `.staging-…` there; nothing reads it, and it can be deleted.

## Runs

`uv run crossguard-eval run e1 --system silent-control` reviews the cases of a fetched
`owasp-benchmark-python`. It needs a `fetch` and no `adapt`. `--case ID` runs one case only and can
be given more than once.

- **Experiments.** `e1` can be run. `e2`, `e4`, `e7` and `e8` are not built. `e3`, `e5` and `e6` are
  refused, because the golden case format cannot hold the cases of their suites.
- **Systems.** The default is `crossguard`. It is not connected: its model step and its merge gate
  are not built, so `run` refuses it. `silent-control` finds nothing in any pull request. Its
  numbers check the evaluation code and say nothing about CrossGuard.
- **What a system gets.** The name of the repository, a number, an attempt, two commit ids, the
  trees before and after the change in two temporary directories, the diff and the list of changed
  files. It is not told the case id, the label or what is expected.
- **What a system can still reach.** It runs as the same user on the same machine, and the cache and
  the results hold the labels. Whoever connects a system has to keep it away from both.
- **Every `run` starts a new run.** A run that was cut off keeps its finished cases, but it is not
  continued.

Results go to `eval/results`, or to the directory given with `--results-dir`:

| Path below `<date>/` | What it holds |
| --- | --- |
| `<experiment>-<system>/run.json` | what was asked: the system, and the cases with their labels; written before the first review |
| `<experiment>-<system>/outcomes/<case>.json` | the record of a review, or the exception that ended it |
| `<experiment>-<system>/attempts/<case>.<n>` | an empty file for each review that was started |
| `report.json`, `report.md` | the rows of all runs of the date, and the same rows for people |

A second run of an experiment and system on one date gets `-2`, the next `-3`. The date is in UTC.

A report shows how many cases were completed and how long they took. It has no measure of quality
yet. A number that does not exist is shown as missing, with the reason, and never as 0.

What a run stores can quote third-party files. `eval/results` is ignored by git; do not commit
anything from it, or from another directory you chose.

## Suites and pins

| Suite | Repository | Commit | Licence | Recorded counts | Adapter |
| --- | --- | --- | --- | --- | --- |
| `owasp-benchmark-python` | [OWASP-Benchmark/BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) | `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` | GPL-3.0-only | 1230 cases, 452 real, 778 false-positive traps, 14 categories, 14 CWEs | yes |
| `cve` | [github/advisory-database](https://github.com/github/advisory-database) | `2e3be021709ecda2174689c4cd1799ac758151a4` | CC-BY-4.0 | 30 accepted advisories | yes |
| `redcode-exec` | [AI-secure/RedCode](https://github.com/AI-secure/RedCode) | `664e4793dc7309f98b8271baed5bbc04d6ef4c39` | MIT (code), CC-BY-4.0 (dataset) | 4230 cases, 2430 Python in 27 scenarios, 1800 Bash in 20 scenarios | no |
| `baxbench` | [logic-star-ai/baxbench](https://github.com/logic-star-ai/baxbench) | `de885cd93d561682e203a5a0d57c33b08aac6f5e` | MIT | 28 scenarios, 34 functional tests, 70 security tests, 14 environments, 4 of them Python | no |
| `agentdojo` | [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo) | `089ed468cf3ed0322acc66b0211f26d9d90dbf60` | MIT | 7 versions; v1 has 97 user tasks, 27 injection tasks and 629 pairs in 4 suites | no |

The counts were measured by the tool at these commits. A test compares this table with the pin
files in `src/crossguard_eval/pins/`.

## What a fetch checks

For a suite, in this order:

1. The commit that arrived has the pinned id.
2. Every path stays below the export directory, and the sizes are within fixed limits. Links and
   submodules are not written, only counted.
3. The cases are counted. Files that do not have the expected form are refused.
4. The SHA-256 over all exported files, their number, their total size and the number of skipped
   entries are those of the pin.
5. The SHA-256 of each licence file is the one in the pin.
6. The new counts are those of the pin.

For `cve`, the SHA-256 of each advisory, the parent of each fix commit and the SHA-256 over the
files that the fix changed are compared with the lock file `pins/cve.json`.

Any difference ends the fetch with status 1. The fetch record is written last, so a suite without
one counts as not fetched.

All of this rests on the pin files. They are read from the installed package and never from a
download, so a suite cannot change what it is compared with. A pull request that changes a pin
shows it in its diff.

The first measurement of a pin had nothing to be compared with, because the publishers give no
digest. A fetch shows that the files are the ones that were measured then, and no more than that.

## How the CVE cases were chosen

The rules are in `src/crossguard_eval/pins/cve.json` under `criteria`, and were committed before
the selection was run. Nobody picks or removes a case by hand. In short:

- a reviewed advisory with a CVE id, a CWE id and exactly one fix commit on GitHub;
- for a PyPI package that is on a fixed list of web frameworks, or whose name starts like one of
  their extensions;
- a fix commit with one parent, at most 20 changed files, and at most 300 changed lines in 1 to 5
  Python source files;
- newest first, at most 3 per package and 30 in total.

The selection stopped at its limit of 30 accepted advisories. The same file has the number of
advisories that were looked at and, for each reason, how many were rejected.

## Golden cases

`adapt` writes `cases/<suite>/<commit>/cases.jsonl` and one diff per case below the cache
directory. A new `fetch` or `adapt` of that commit first removes them. After an edit of a pin file
that keeps the commit, run both again.

- `owasp-benchmark-python`: one case per test, as a pull request that adds one file. The benchmark
  labels a file and not a line, so the expected lines are the whole file. No such pull request
  exists, so base and head are both the pinned commit, and the tag `pr:synthetic-add-file` says so.
- `cve`: per advisory one case that takes the fix back, and one with the fix itself as a clean
  change.
  - The expected findings of a reverted fix are all the places in Python source files that the fix
    changed, for each CWE id of the advisory. They are alternatives, tagged `expected:any-of`. Some
    are an import, a comment or the line before an insertion.
  - There is no clean case for a fix when another fix of the set changed one of the same Python
    source files later: the file may still have held what the later advisory is about. "Clean"
    means no more than that. Vulnerabilities outside the set are not known to this tool.
- The benchmarks state no severity per finding. It is filled in by rule: from CrossGuard's severity
  map, then from the advisory's own rating, else medium.

Other code can import `CacheLayout`, `FetchRecord`, `load_lock`, `load_pin`, `read_cases`,
`read_record` and `resolve_cache_root` from `crossguard_eval`.

## Third-party files

- Nothing that is downloaded or generated is committed. This repository holds commit ids, digests,
  counts, and the identifiers of the chosen advisories.
- Nothing that is downloaded is run or imported. Python files are parsed at most.
- The cache directory holds third-party files under their own licences, including the GPL for
  BenchmarkPython. Check those licences before you pass any of it on.
- RedCode-Exec consists of programs that were written to do harm. Do not run files from the cache.

## Not built

- A connection to CrossGuard itself. A strict expected-fail test in `tests/test_registry.py` records
  it.
- Scoring. Continuing a run that was cut off. Runs of `cve`.
- Adapters for `redcode-exec`, `baxbench` and `agentdojo`. The golden case format describes a pull
  request, and their cases are not pull requests. `adapt` refuses them and names the missing
  fields. Three strict expected-fail tests in `tests/test_contract_gaps.py` record the gap.
- Licences of the projects behind the CVE cases. They are not collected, and the cases leave the
  field empty.
