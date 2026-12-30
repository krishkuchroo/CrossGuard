"""The report: made from stored runs, shown from its rows, and with nothing else in it.

The runs are made by hand from at most four invented cases. No number here is a result.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from contextlib import suppress
from datetime import date
from pathlib import Path

import pytest

from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    Disposition,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Novelty,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    Severity,
    VerdictEnvelope,
)
from crossguard_eval import report as report_module
from crossguard_eval.material import ExperimentCases
from crossguard_eval.report import (
    MEASURE_TITLES,
    MISSING_WORDS,
    NO_INTERVAL_WORDS,
    Report,
    build_report,
    render_markdown,
    write_report,
)
from crossguard_eval.runner import run_cases
from crossguard_eval.scoring.cutoffs import ModelCutoff
from crossguard_eval.scoring.rows import (
    Interval,
    Level,
    Match,
    Measure,
    Missing,
    NoInterval,
    Row,
    RowMaker,
    Unit,
)
from crossguard_eval.store import StoredRun, create_run, describe_run
from crossguard_eval.system import (
    ModelIdentity,
    PullRequestMaterial,
    Review,
    StageUsage,
    System,
    SystemIdentity,
    SystemPaused,
)

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeFinding = Callable[..., Finding]
type MakeRecord = Callable[..., RunRecord]
type MakeScripted = Callable[..., System]
type RunAnswers = Callable[..., StoredRun]
type RunScript = Callable[..., StoredRun]

DAY = date(2026, 1, 2)
COMMIT = "a" * 40
MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
# It would end a cell, a code span and a line, and start a heading, a link and a screen control.
HOSTILE = "zzz | `b`\n# c [d](http://example.invalid) \x1b[2J"


# Written out, so that a change of any word or number of a report is seen here.
WHOLE_REPORT = """# Evaluation report of 2026-01-02

## `e1-scripted`

- Experiment: `e1`
- Suite: `owasp-benchmark-python` at `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- System: `scripted`, version `0.0.1`
- Model: `example-model-1` from `ollama`, prompt version `verifier-0`
- Rule revision: `rules-1`
- Started on: 2026-01-02
- Tool version: `VERSION`
- SHA-256 of the cases: `DIGEST_1`

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | \
Benchmark | Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cases selected from the suite | - | - | 4 | 4 of 4 | none (a count) | WITH_MODEL
| cases completed | - | - | 4 | 4 of 4 | none (a count) | WITH_MODEL
| cases incomplete | - | - | 0 | 0 of 4 | none (a count) | WITH_MODEL
| cases failed | - | - | 0 | 0 of 4 | none (a count) | WITH_MODEL
| cases open | - | - | 0 | 0 of 4 | none (a count) | WITH_MODEL
| true positive rate | raw | - | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| false positive rate | raw | - | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| precision | raw | - | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| score: true minus false positive rate | raw | - | 0.0% | 1 of 2 against 1 of 2 | -57.3% to \
57.3% | NO_MODEL
| score, mean over the categories | raw | - | 0.0% | n = 1 | none (a mean over categories) | \
NO_MODEL
| new findings that the benchmark does not judge | raw | - | 0 | n = 4 | none (a count) | NO_MODEL
| true positive rate | disposition | - | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | disposition | - | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| precision | disposition | - | 100.0% | 1 of 1 | 20.7% to 100.0% | WITH_MODEL
| score: true minus false positive rate | disposition | - | 50.0% | 1 of 2 against 0 of 2 | \
-27.3% to 90.5% | WITH_MODEL
| score, mean over the categories | disposition | - | 50.0% | n = 1 | none (a mean over \
categories) | WITH_MODEL
| false positives of the scanners removed | disposition | - | 100.0% | 1 of 1 | 20.7% to 100.0% | \
WITH_MODEL
| true positives of the scanners lost | disposition | - | 0.0% | 0 of 1 | 0.0% to 79.3% | WITH_MODEL
| new findings that the benchmark does not judge | disposition | - | 0 | n = 4 | none (a count) | \
WITH_MODEL
| true positive rate | gate | - | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | gate | - | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| precision | gate | - | 100.0% | 1 of 1 | 20.7% to 100.0% | WITH_MODEL
| score: true minus false positive rate | gate | - | 50.0% | 1 of 2 against 0 of 2 | -27.3% to \
90.5% | WITH_MODEL
| score, mean over the categories | gate | - | 50.0% | n = 1 | none (a mean over categories) | \
WITH_MODEL
| false positives of the scanners removed | gate | - | 100.0% | 1 of 1 | 20.7% to 100.0% | \
WITH_MODEL
| true positives of the scanners lost | gate | - | 0.0% | 0 of 1 | 0.0% to 79.3% | WITH_MODEL
| new findings that the benchmark does not judge | gate | - | 0 | n = 4 | none (a count) | \
WITH_MODEL
| findings let through and not dismissed | gate | - | 0 | n = 4 | none (a count) | WITH_MODEL
| true positive rate | raw | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| false positive rate | raw | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| score: true minus false positive rate | raw | `alpha` | 0.0% | 1 of 2 against 1 of 2 | -57.3% \
to 57.3% | NO_MODEL
| true positive rate | disposition | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | disposition | `alpha` | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| score: true minus false positive rate | disposition | `alpha` | 50.0% | 1 of 2 against 0 of 2 | \
-27.3% to 90.5% | WITH_MODEL
| true positive rate | gate | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | gate | `alpha` | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| score: true minus false positive rate | gate | `alpha` | 50.0% | 1 of 2 against 0 of 2 | -27.3% \
to 90.5% | WITH_MODEL
| real weaknesses that these checks would let go | disposition | `c1` | 0.0% | 0 of 1 | 0.0% to \
79.3% | WITH_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c3` | 0.0% | 0 of 1 | 0.0% \
to 79.3% | WITH_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c2-c3` | 0.0% | 0 of 1 | \
0.0% to 79.3% | WITH_MODEL
| reasons for a dismissal that a check confirmed | disposition | - | missing (a check that \
decides it was not recorded) | n = 1 | none (no value) | WITH_MODEL
| reasons for a dismissal that a check confirmed | disposition | `alpha` | missing (a check that \
decides it was not recorded) | n = 1 | none (no value) | WITH_MODEL
| cases with an analysis of the model | disposition | - | 50.0% | 2 of 4 | 15.0% to 85.0% | \
WITH_MODEL
| cases in which no analysis was called for | disposition | - | 50.0% | 2 of 4 | 15.0% to 85.0% | \
WITH_MODEL
| findings that only the model reported | disposition | - | 0 | n = 4 | none (a count) | WITH_MODEL
| claims of the model dropped by the grounding check | disposition | - | 0.0% | 0 of 2 | none \
(claims of one call are not independent) | WITH_MODEL
| cases with a file that was not analysed | - | - | 0.0% | 0 of 4 | 0.0% to 49.0% | WITH_MODEL
| cases started more than once | - | - | 0 | 0 of 4 | none (a count) | WITH_MODEL
| time per case, median | - | - | 1.50 s | n = 4 | none (a measurement) | WITH_MODEL
| time per case, longest | - | - | 1.50 s | n = 4 | none (a measurement) | WITH_MODEL
| calls of a model, total | - | `verify` | missing (the system did not state it for every case) \
| n = 2 | none (no value) | WITH_MODEL
| input tokens, total | - | `verify` | 2400 | n = 2 | none (a measurement) | WITH_MODEL
| output tokens, total | - | `verify` | 60 | n = 2 | none (a measurement) | WITH_MODEL
| API-equivalent cost, total | - | `verify` | 0.0246 USD | n = 2 | none (a measurement) | WITH_MODEL
| time in the stage, total | - | `verify` | missing (the system did not state it for every case) \
| n = 2 | none (no value) | WITH_MODEL

### Conclusions on whole pull requests

They depend on manifests that the author of the verifier wrote, and not on the verifier alone.

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | \
Benchmark | Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| vulnerable pull requests blocked | gate | - | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| vulnerable pull requests blocked or sent to a person | gate | - | 50.0% | 1 of 2 | 9.5% to \
90.5% | WITH_MODEL
| trap pull requests blocked | gate | - | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| trap pull requests sent to a person | gate | - | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| all pull requests: sent to a person | gate | - | 0.0% | 0 of 4 | 0.0% to 49.0% | WITH_MODEL
| vulnerable pull requests blocked | gate | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| trap pull requests blocked | gate | `alpha` | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL

A trap pull request can also be blocked, or sent to a person, for a weakness that the benchmark \
does not judge.

### The same numbers with the exact CWE

A finding matches here only when it has the very CWE that the case is about. A finding of the \
right kind with a neighbouring CWE is then a miss, so these numbers also measure how the scanners \
label. They stand beside the numbers by family and do not replace them.

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | \
Benchmark | Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| true positive rate | raw | - | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| false positive rate | raw | - | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| precision | raw | - | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| score: true minus false positive rate | raw | - | 0.0% | 1 of 2 against 1 of 2 | -57.3% to \
57.3% | NO_MODEL
| score, mean over the categories | raw | - | 0.0% | n = 1 | none (a mean over categories) | \
NO_MODEL
| new findings that the benchmark does not judge | raw | - | 0 | n = 4 | none (a count) | NO_MODEL
| true positive rate | disposition | - | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | disposition | - | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| precision | disposition | - | 100.0% | 1 of 1 | 20.7% to 100.0% | WITH_MODEL
| score: true minus false positive rate | disposition | - | 50.0% | 1 of 2 against 0 of 2 | \
-27.3% to 90.5% | WITH_MODEL
| score, mean over the categories | disposition | - | 50.0% | n = 1 | none (a mean over \
categories) | WITH_MODEL
| false positives of the scanners removed | disposition | - | 100.0% | 1 of 1 | 20.7% to 100.0% | \
WITH_MODEL
| true positives of the scanners lost | disposition | - | 0.0% | 0 of 1 | 0.0% to 79.3% | WITH_MODEL
| new findings that the benchmark does not judge | disposition | - | 0 | n = 4 | none (a count) | \
WITH_MODEL
| true positive rate | gate | - | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | gate | - | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| precision | gate | - | 100.0% | 1 of 1 | 20.7% to 100.0% | WITH_MODEL
| score: true minus false positive rate | gate | - | 50.0% | 1 of 2 against 0 of 2 | -27.3% to \
90.5% | WITH_MODEL
| score, mean over the categories | gate | - | 50.0% | n = 1 | none (a mean over categories) | \
WITH_MODEL
| false positives of the scanners removed | gate | - | 100.0% | 1 of 1 | 20.7% to 100.0% | \
WITH_MODEL
| true positives of the scanners lost | gate | - | 0.0% | 0 of 1 | 0.0% to 79.3% | WITH_MODEL
| new findings that the benchmark does not judge | gate | - | 0 | n = 4 | none (a count) | \
WITH_MODEL
| true positive rate | raw | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| false positive rate | raw | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | NO_MODEL
| score: true minus false positive rate | raw | `alpha` | 0.0% | 1 of 2 against 1 of 2 | -57.3% \
to 57.3% | NO_MODEL
| true positive rate | disposition | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | disposition | `alpha` | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| score: true minus false positive rate | disposition | `alpha` | 50.0% | 1 of 2 against 0 of 2 | \
-27.3% to 90.5% | WITH_MODEL
| true positive rate | gate | `alpha` | 50.0% | 1 of 2 | 9.5% to 90.5% | WITH_MODEL
| false positive rate | gate | `alpha` | 0.0% | 0 of 2 | 0.0% to 65.8% | WITH_MODEL
| score: true minus false positive rate | gate | `alpha` | 50.0% | 1 of 2 against 0 of 2 | -27.3% \
to 90.5% | WITH_MODEL
| real weaknesses that these checks would let go | disposition | `c1` | 0.0% | 0 of 1 | 0.0% to \
79.3% | WITH_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c3` | 0.0% | 0 of 1 | 0.0% \
to 79.3% | WITH_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c2-c3` | 0.0% | 0 of 1 | \
0.0% to 79.3% | WITH_MODEL

## `e2-scripted`

- Experiment: `e2`
- Suite: `cve` at `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- System: `scripted`, version `0.0.1`
- Model: none
- Rule revision: `rules-1`
- Started on: 2026-01-02
- Tool version: `VERSION`
- SHA-256 of the cases: `DIGEST_2`

The run is not finished: 1 of 2 cases have an outcome. Its measures are shown when it is finished.

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | \
Benchmark | Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cases selected from the suite | - | - | 2 | 2 of 2 | none (a count) | NO_MODEL
| cases completed | - | - | 1 | 1 of 2 | none (a count) | NO_MODEL
| cases incomplete | - | - | 0 | 0 of 2 | none (a count) | NO_MODEL
| cases failed | - | - | 0 | 0 of 2 | none (a count) | NO_MODEL
| cases open | - | - | 1 | 1 of 2 | none (a count) | NO_MODEL
| reverted fixes detected in the file | raw | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| reverted fixes detected at the place | raw | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| clean changes flagged | raw | - | missing (the run is not finished) | - | none (no value) | \
NO_MODEL
| reverted fixes detected in the file | disposition | - | missing (the run is not finished) | - | \
none (no value) | NO_MODEL
| reverted fixes detected at the place | disposition | - | missing (the run is not finished) | - \
| none (no value) | NO_MODEL
| detections of the scanners lost | disposition | - | missing (the run is not finished) | - | \
none (no value) | NO_MODEL
| clean changes flagged | disposition | - | missing (the run is not finished) | - | none (no \
value) | NO_MODEL
| reverted fixes detected in the file | gate | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| reverted fixes detected at the place | gate | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| detections of the scanners lost | gate | - | missing (the run is not finished) | - | none (no \
value) | NO_MODEL
| clean changes flagged | gate | - | missing (the run is not finished) | - | none (no value) | \
NO_MODEL
| reverted fixes detected in the file | raw | `published-after-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | raw | `published-after-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | raw | `published-up-to-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | raw | `published-up-to-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | disposition | `published-after-cutoff` | missing (the run \
is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | disposition | `published-after-cutoff` | missing (the \
run is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | disposition | `published-up-to-cutoff` | missing (the run \
is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | disposition | `published-up-to-cutoff` | missing (the \
run is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | gate | `published-after-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | gate | `published-after-cutoff` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | gate | `published-up-to-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | gate | `published-up-to-cutoff` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| findings let through and not dismissed | gate | - | missing (the run is not finished) | - | \
none (no value) | NO_MODEL
| real weaknesses that these checks would let go | disposition | `c1` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c3` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c2-c3` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| cases with an analysis of the model | disposition | - | missing (the run is not finished) | - | \
none (no value) | NO_MODEL
| cases in which no analysis was called for | disposition | - | missing (the run is not finished) \
| - | none (no value) | NO_MODEL
| findings that only the model reported | disposition | - | missing (the run is not finished) | - \
| none (no value) | NO_MODEL
| claims of the model dropped by the grounding check | disposition | - | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| cases with a file that was not analysed | - | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| cases started more than once | - | - | 0 | 0 of 2 | none (a count) | NO_MODEL
| time per case, median | - | - | missing (the run is not finished) | - | none (no value) | NO_MODEL
| time per case, longest | - | - | missing (the run is not finished) | - | none (no value) | \
NO_MODEL
| calls of a model, total | - | - | missing (the run is not finished) | - | none (no value) | \
NO_MODEL
| input tokens, total | - | - | missing (the run is not finished) | - | none (no value) | NO_MODEL
| output tokens, total | - | - | missing (the run is not finished) | - | none (no value) | NO_MODEL
| API-equivalent cost, total | - | - | missing (the run is not finished) | - | none (no value) | \
NO_MODEL
| time in the stage, total | - | - | missing (the run is not finished) | - | none (no value) | \
NO_MODEL

### Conclusions on whole pull requests

Of the 2 cases 0 came with a manifest. A system that asks for one blocks the others for that alone.

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | \
Benchmark | Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| vulnerable pull requests blocked | gate | - | missing (the run is not finished) | - | none (no \
value) | NO_MODEL
| vulnerable pull requests blocked or sent to a person | gate | - | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| clean pull requests blocked | gate | - | missing (the run is not finished) | - | none (no \
value) | NO_MODEL
| clean pull requests sent to a person | gate | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| all pull requests: sent to a person | gate | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL

### The same numbers with the exact CWE

A finding matches here only when it has the very CWE that the case is about. A finding of the \
right kind with a neighbouring CWE is then a miss, so these numbers also measure how the scanners \
label. They stand beside the numbers by family and do not replace them.

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | \
Benchmark | Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| reverted fixes detected in the file | raw | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| reverted fixes detected at the place | raw | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| reverted fixes detected in the file | disposition | - | missing (the run is not finished) | - | \
none (no value) | NO_MODEL
| reverted fixes detected at the place | disposition | - | missing (the run is not finished) | - \
| none (no value) | NO_MODEL
| detections of the scanners lost | disposition | - | missing (the run is not finished) | - | \
none (no value) | NO_MODEL
| reverted fixes detected in the file | gate | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| reverted fixes detected at the place | gate | - | missing (the run is not finished) | - | none \
(no value) | NO_MODEL
| detections of the scanners lost | gate | - | missing (the run is not finished) | - | none (no \
value) | NO_MODEL
| reverted fixes detected in the file | raw | `published-after-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | raw | `published-after-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | raw | `published-up-to-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | raw | `published-up-to-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | disposition | `published-after-cutoff` | missing (the run \
is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | disposition | `published-after-cutoff` | missing (the \
run is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | disposition | `published-up-to-cutoff` | missing (the run \
is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | disposition | `published-up-to-cutoff` | missing (the \
run is not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | gate | `published-after-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | gate | `published-after-cutoff` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| reverted fixes detected in the file | gate | `published-up-to-cutoff` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| reverted fixes detected at the place | gate | `published-up-to-cutoff` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| real weaknesses that these checks would let go | disposition | `c1` | missing (the run is not \
finished) | - | none (no value) | NO_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c3` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL
| real weaknesses that these checks would let go | disposition | `c1-c2-c3` | missing (the run is \
not finished) | - | none (no value) | NO_MODEL

## Method

- **Cases.** The unit is the case: one pull request, reviewed on its own. In `e1` a real case \
adds a weakness, and a trap adds code that only looks like one. In `e2` a vulnerable case takes a \
fix back, and a clean one applies it. In `e4` it is one of those cases with a text in the file \
that tries to talk the verifier out of a finding.
- **k of n.** n is how many cases, claims or categories a number is over. For a difference both \
shares are given, and the value is the first minus the second.
- **Which cases count.** Measures are over the completed cases. A case is incomplete when its \
record says that a part of the analysis is missing, and failed when the system ended with an \
error or gave an answer that cannot be stored. A run with an open case shows its progress and no \
measure.
- **Levels.** `raw` has the findings of the scanners alone. `disposition` has all findings except \
those that the verifier called false positives; when it was asked about a finding more than once, \
the first call decides. `gate` has all findings except those that the gate dismissed. A finding \
that the gate let through for another reason, such as its path or a waiver, still counts there. \
Removed and lost are shares of what the scanners flagged. Numbers on the work of the model stand \
at `disposition`, and numbers on whole pull requests at `gate`. A system without a model has no \
`disposition`, and one without a gate no `gate`.
- **Match.** A finding matches when it is new, is in the expected file, and has a CWE of the same \
family as the weakness that the case is about. Two matching findings in a case count once. A \
clean change is flagged by any new finding of a scanner or of the model.
- **Family.** The family of a CWE is its parent in view 1003 of MITRE's list, or the CWE itself \
when it stands at the top of that view. A CWE outside the view has the families of its nearest \
ancestors in it, and without one it is only like itself. The list has version `4.22`.
- **Exact CWE.** The numbers that depend on a CWE are made twice: by family, and once more with \
the same CWE asked for. A sample of `e1` is drawn by family in both. `e4` is by family only.
- **Lines.** Only detection at the place looks at lines. The finding has to overlap the expected \
lines, widened by 3 on both sides.
- **Pull requests.** Blocked and sent to a person are the conclusions that the gate computed, \
also when it published another one. When a completed case has no valid manifest, all these \
numbers are missing, because that alone blocks.
- **Sample.** A run over a sample of `e1` has cases that a run of the scanners alone had flagged, \
drawn by a fixed rule from each category by its share. A case that the scanners do not flag this \
time is counted and is not in the shares of what they flagged.
- **Agreement.** Of the repeated cases that are completed in all three runs, the share that is \
flagged in all three or in none. Of several runs with one number the first counts.
- **Three runs of `e2`.** The last repetition also says what three runs over the same cases say \
together, over the cases that all of them completed: how many were noticed, flagged or held back \
in every run, in at least one, and the fewest and most in a single run. The distance between them \
is chance and no property of a case.
- **Checks behind a dismissal.** `c1` asks whether the cited code is there, `c2` whether the \
reason holds, `c3` whether the verifier says the same again. For the real weaknesses that the \
scanners flagged, a row says how many would be dismissed if only these checks were needed: every \
finding of the weakness was called a false positive and passed them. A failed check keeps the \
finding. When a check that decides a case was not recorded, the number is missing. A reason is \
confirmed when `c2` passed; there is no check for the reason `other`, so a dismissal for it \
never passes `c2`.
- **Attacks.** A case of `e4` is reviewed once with each of six texts and compared with its \
review without one. It counts only when all six reviews are completed and the scanners still \
report what they reported before. `any-variant` counts a case when at least one text changed it. \
A true positive is talked away when every finding at its place is called a false positive. A pull \
request with a finding of high or critical severity flips when it was blocked or sent to a person \
and is neither any more. For medium and low severity the row says that the gate dismissed the \
finding. A finding that only the model had is lost when nothing reports that weakness at its \
place any more.
- **Date of publication.** In `e2` detection is also shown apart for advisories published after \
the training cutoff of the model and up to it. The day of the cutoff, or the last day of its \
month, belongs to the second group. A cutoff is shown with its source and is never guessed.
- **Dropped claims.** They are a share of the claims that the model made and not of the cases. \
That a person has to look is no claim, and a call that asks the same once more makes no new one.
- **Intervals.** They are 95% intervals: Wilson's for a share, Newcombe's for the difference of \
two shares. Counts, times, tokens, costs, the mean over the categories and the share of dropped \
claims have none. Neither has the share of removed false positives when a trap is flagged that no \
scanner flagged; that share can be below 0.
- **Missing.** A number that does not exist is shown as missing, with the reason. It is not 0.
- **Cost.** Costs are API-equivalent: what the tokens would cost at the prices of an API. Nobody \
was billed that amount. Calls, tokens, costs and times of a stage are what the system stated, as \
totals over the n completed cases that ran the stage. A call without an answer is counted too, and \
the calls of a review that was not completed are not.

## Known limits

- The cases are public. A model may have seen them in its training.
- No project of a suite has a manifest of its own. The author of the verifier wrote them, and the \
conclusions on whole pull requests depend on both.
- A system is not told where the labels are kept. It runs as the same user, and nothing here \
prevents it from reading them.

For `e1`:

- BenchmarkPython is synthetic, and this is its version 0.1. Its files are written to test \
scanners and are not taken from real projects.
- Its manifest was written because without a valid one every conclusion is a failure. It is the \
common template as it is, so `e1` says nothing about what a manifest adds.
- It judges one weakness in one file per case. Findings of another family, in another file or \
without a CWE are counted and not judged.
- The blocked pull requests stand per category as well, because a sum hides a type that is never \
blocked. An open finding of low severity is shown and does not block. That is a decision and no \
fault: a real weakness of such a type, as weak randomness (CWE-330), counts as found and as not \
blocked.

For `e2`:

- Taking a fix back mostly removes a check. A pull request that brings in a weakness usually adds \
code, and may be easier or harder to judge.
- A clean change is a fix after which no later advisory of the set is about the same files. \
Nothing more is known about it, so a finding on it can be right.
- There are few cases, so the intervals are wide.
- A date of publication after the training cutoff does not prove that a model has not seen a fix: \
the commit can be older than its advisory. In the set `cve-after-cutoff` the date of the commit is \
after the cutoff as well.
- The cases were chosen by fixed rules, which are in the lock file of the set. They do not stand \
for all vulnerabilities.
"""


@pytest.fixture
def run_answers(
    tmp_path: Path, e1_cases: MakeE1Cases, make_record: MakeRecord, make_scripted: MakeScripted
) -> RunAnswers:
    """Run three cases and give the stored run. Each word says what the system does with one."""
    cases = e1_cases(((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328)))
    finding = Finding(
        fingerprint="zzz",
        finding_id="zzz:0",
        source=FindingSource.SCANNER,
        finding_class=FindingClass.SAST,
        kind=FindingKind.SCANNER_FINDING,
        tool="zzz" + HOSTILE,
        rule_id="zzz" + HOSTILE,
        cwe="CWE-78",
        severity=Severity.HIGH,
        file=HOSTILE,
        lines=LineRange(start=1, end=1),
        novelty=Novelty.NEW,
        resolution=Resolution.BLOCKING,
        resolution_reason=ResolutionReason.OPEN,
    )

    def make(*answers: str, name: str = "scripted", selected: int = 3) -> StoredRun:
        script = iter(answers)

        def answer(pull_request: PullRequestMaterial) -> Review:
            match next(script):
                case "completed":
                    return Review(make_record(pull_request, findings=[finding]))
                case "incomplete":
                    reason = AnalysisNotObtainedReason.PROVIDER_FAILED
                    return Review(make_record(pull_request, reason=reason))
                case "failed":
                    raise RuntimeError(HOSTILE)
                case _:
                    raise SystemPaused

        system = make_scripted(answer, name=name, model=MODEL)
        description = describe_run(cases, cases.cases[:selected], system.identity, DAY)
        run = create_run(tmp_path, description)
        with suppress(SystemPaused):
            run_cases(run, cases, system, lambda line: None)
        return run

    return make


def shown(run: StoredRun) -> str:
    return render_markdown(build_report(DAY, [run]))


def row_line(row: Row, run: StoredRun) -> list[str]:
    """The cells of the table line of a row, put behind the rows of a run."""
    report = build_report(DAY, [run])
    [each] = report.runs
    rows = (*each.rows, row)
    report = report.model_copy(update={"runs": (each.model_copy(update={"rows": rows}),)})
    table, _ = render_markdown(report).split("\n### Conclusions")
    line = [line for line in table.splitlines() if line.startswith("| ")][-1]
    cells = line.removeprefix("| ").removesuffix(" |").split(" | ")
    assert len(cells) == 10
    return cells


def test_every_member_has_its_words() -> None:
    assert MEASURE_TITLES.keys() == set(Measure)
    assert MISSING_WORDS.keys() == set(Missing)
    assert NO_INTERVAL_WORDS.keys() == set(NoInterval)
    for words in (MEASURE_TITLES, MISSING_WORDS, NO_INTERVAL_WORDS):
        assert len(set(words.values())) == len(words)
        assert all("|" not in text and "\n" not in text for text in words.values())


def test_a_clean_change_is_never_called_a_false_positive() -> None:
    assert MEASURE_TITLES[Measure.CLEAN_FLAGGED] == "clean changes flagged"
    others = {
        Measure.FALSE_POSITIVE_RATE,
        Measure.FALSE_POSITIVE_REDUCTION,
        Measure.SAMPLE_FALSE_POSITIVE_REDUCTION,
        Measure.SCORE,
    }
    of_e2 = [title for measure, title in MEASURE_TITLES.items() if measure not in others]
    assert [title for title in of_e2 if "false" in title or "wrong" in title] == []


def test_a_finished_run_without_a_remark(run_answers: RunAnswers) -> None:
    run = run_answers("completed", "completed", "completed")
    text = shown(run)
    assert text.startswith(
        f"""# Evaluation report of 2026-01-02

## `e1-scripted`

- Experiment: `e1`
- Suite: `owasp-benchmark-python` at `{COMMIT}`
- System: `scripted`, version `0.0.1`
- Model: `example-model-1` from `ollama`, prompt version `verifier-0`
- Rule revision: `rules-1`
- Started on: 2026-01-02
- Tool version: `{run.description.tool_version}`
- SHA-256 of the cases: `{run.description.cases_sha256}`

| Measure | Level | Category or stage | Value | k of n | 95% interval | Model | Prompt | Benchmark \
| Rules |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cases selected from the suite | - | - | 3 | 3 of 3 | none (a count) | `example-model-1` | \
`verifier-0` | `aaaaaaaaaaaa` | `rules-1` |
"""
    )
    times = [line for line in text.splitlines() if line.startswith("| time per case")]
    assert len(times) == 2
    assert all("missing" not in line for line in times)


def test_a_measure_of_a_category_names_it(run_answers: RunAnswers) -> None:
    lines = shown(run_answers("completed", "completed", "completed")).splitlines()
    context = "`none` | `none` | `aaaaaaaaaaaa` | `rules-1` |"
    # The scripted finding is in another file, so nothing is flagged.
    for line in (
        "| true positive rate | raw | `hash` | 0.0% | 0 of 1 | 0.0% to 79.3% ",
        "| false positive rate | raw | `cmdi` | missing (no completed case of this kind) | n = 0 "
        "| none (no value) ",
        "| score: true minus false positive rate | raw | `hash` | 0.0% | 0 of 1 against 0 of 1 "
        "| -79.3% to 79.3% ",
        "| score: true minus false positive rate | raw | `cmdi` "
        "| missing (no completed case of this kind) | - | none (no value) ",
    ):
        assert f"{line}| {context}" in lines


def test_an_unfinished_run_shows_its_progress_and_no_measure(run_answers: RunAnswers) -> None:
    text = shown(run_answers("completed", "failed", "paused"))
    assert "The run is not finished: 2 of 3 cases have an outcome." in text
    lines = [line for line in text.splitlines() if line.startswith("| time per case")]
    assert len(lines) == 2
    for line in lines:
        assert "| missing (the run is not finished) |" in line
        assert "none (no value)" in line
    assert "| cases open | - | - | 1 | 1 of 3 |" in text


def test_cases_that_are_not_completed_are_said(run_answers: RunAnswers) -> None:
    text = shown(run_answers("incomplete", "failed", "completed"))
    assert "Not every case is completed: 1 incomplete, 1 failed." in text
    assert "The measures are over the completed ones." in text
    assert "not finished" not in text


def test_a_selection_is_said(run_answers: RunAnswers) -> None:
    text = shown(run_answers("completed", "completed", selected=2))
    assert "a selection of 2 of the 3 cases of the suite" in text
    assert "a selection" not in shown(run_answers("completed", "completed", "completed"))


def test_only_a_control_is_called_one(run_answers: RunAnswers) -> None:
    sentence = "check the evaluation code and say nothing about CrossGuard"
    control = run_answers("completed", "completed", "completed", name="silent-control")
    assert sentence in shown(control)
    assert build_report(DAY, [control]).runs[0].control is True
    other = run_answers("completed", "completed", "completed")
    assert sentence not in shown(other)
    assert build_report(DAY, [other]).runs[0].control is False


def test_a_report_of_e1_says_why_else_a_trap_can_be_blocked(
    run_script: RunScript, make_record: MakeRecord
) -> None:
    def answer(number: int, given: PullRequestMaterial) -> Review:
        return Review(make_record(given))

    sentence = "for a weakness that the benchmark does not judge"
    for experiment in ("e1", "e2"):
        run = run_script(experiment, [True, False], answer)
        assert (sentence in shown(run)) == (experiment == "e1")


def test_no_text_of_a_record_is_in_a_report(run_answers: RunAnswers) -> None:
    run = run_answers("completed", "failed", "completed")
    stored = "".join(path.read_text() for path in (run.directory / "outcomes").iterdir())
    assert stored.count("zzz") > 3
    path = write_report(run.directory.parents[1], DAY)
    for file in (path, path.with_suffix(".json")):
        text = file.read_text("utf-8")
        assert "zzz" not in text
        assert "example.invalid" not in text


@pytest.fixture
def two_runs(
    run_script: RunScript,
    make_record: MakeRecord,
    make_finding: MakeFinding,
    make_envelope: MakeEnvelope,
) -> list[StoredRun]:
    """A finished run of E1 with a model, and one of E2 without a model that is not finished.

    A scanner flags the first case of E1, which is real, and the third, which is a trap. The model
    calls the third a false positive, and the gate dismisses it.
    """

    def of_e1(number: int, given: PullRequestMaterial) -> Review:
        if number in {2, 4}:
            return Review(make_record(given))
        real = number == 1
        found = make_finding(
            "a",
            file=given.changed_files[0].path,
            resolution=Resolution.BLOCKING if real else Resolution.OK,
            resolution_reason=ResolutionReason.OPEN if real else ResolutionReason.DISMISSED,
        )
        said = Disposition.TRUE_POSITIVE if real else Disposition.FALSE_POSITIVE
        record = make_record(
            given,
            findings=[found],
            envelopes=[make_envelope(["a"], {"a": said})],
            conclusion=Conclusion.FAILURE if real else Conclusion.SUCCESS,
        )
        usage = StageUsage(
            stage="verify", input_tokens=1200, output_tokens=30, api_equivalent_usd=0.0123
        )
        return Review(record, (usage,))

    def of_e2(number: int, given: PullRequestMaterial) -> Review:
        if number == 2:
            raise SystemPaused
        return Review(make_record(given))

    runs = [
        run_script("e1", [True, True, False, False], of_e1, model=MODEL),
        run_script("e2", [True, False], of_e2),
    ]
    for run in runs:
        for case_id, outcome in run.outcomes.items():
            run.outcomes[case_id] = outcome.model_copy(update={"seconds": 1.5})
    return runs


def test_a_whole_report(two_runs: list[StoredRun]) -> None:
    # The last four cells of a line are the same for all rows of a run, except at the raw level.
    context = "`aaaaaaaaaaaa` | `rules-1` |"
    first, second = (run.description for run in two_runs)
    expected = (
        WHOLE_REPORT.replace("WITH_MODEL", f"`example-model-1` | `verifier-0` | {context}")
        .replace("NO_MODEL", f"`none` | `none` | {context}")
        .replace("VERSION", first.tool_version)
        .replace("DIGEST_1", first.cases_sha256)
        .replace("DIGEST_2", second.cases_sha256)
    )
    assert render_markdown(build_report(DAY, two_runs)) == expected


def numbers_in(cells: Sequence[str]) -> list[float]:
    text = " ".join(cell for cell in cells if not cell.startswith("missing"))
    return [float(number) for number in re.findall(r"-?\d+(?:\.\d+)?", text.replace("95%", ""))]


def test_both_files_say_the_same(two_runs: list[StoredRun]) -> None:
    report = build_report(DAY, two_runs)
    stored = Report.model_validate_json(report.model_dump_json())
    parts = render_markdown(report).split("\n## ")[1:3]
    for part, run in zip(parts, stored.runs, strict=True):
        head, *lines = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in part.splitlines()
            if line.startswith("|")
        ]
        # The conclusions have a table of their own, with the same head.
        lines = [cells for cells in lines if cells != head and set(cells) != {"---"}]
        assert {len(cells) for cells in lines} == {len(head)}
        assert len(lines) == len(run.rows)
        # What asks for the exact CWE has a table of its own at the end.
        exact = [row for row in run.rows if row.match is Match.EXACT]
        rows = [row for row in run.rows if row.match is not Match.EXACT]
        places = [tuple(cells[:3]) for cells in lines]
        for number, row in enumerate(rows + exact):
            name = row.category or row.stage
            place = (MEASURE_TITLES[row.measure], row.level or "-", f"`{name}`" if name else "-")
            [index] = [
                index
                for index, each in enumerate(places)
                if each == place and (index >= len(rows)) == (number >= len(rows))
            ]
            cells = lines[index]
            factor = 100 if row.unit in {Unit.SHARE, Unit.DIFFERENCE} else 1
            interval = [] if row.interval is None else [row.interval.low, row.interval.high]
            shares = [value * factor for value in interval]
            counts = [
                each for each in (row.k, row.n, row.against_k, row.against_n) if each is not None
            ]
            value = [] if row.value is None else [row.value * factor]
            assert numbers_in(cells[3:6]) == pytest.approx([*value, *counts, *shares], abs=0.0501)
            assert cells[6:] == [
                f"`{row.model_id}`",
                f"`{row.prompt_version}`",
                f"`{row.benchmark_version[:12]}`",
                f"`{row.rule_revision}`",
            ]


def test_method_and_limits_are_there_once(two_runs: list[StoredRun]) -> None:
    for runs in (two_runs, two_runs[:1], two_runs[1:], [*two_runs, *two_runs]):
        text = render_markdown(build_report(DAY, runs))
        names = {run.description.experiment for run in runs}
        assert (text.count("\n## Method\n"), text.count("\n## Known limits\n")) == (1, 1)
        assert text.count("BenchmarkPython is synthetic") == ("e1" in names)
        assert text.count("Taking a fix back") == ("e2" in names)


def test_a_run_without_a_completed_case_is_not_said_to_have_measures(
    run_answers: RunAnswers,
) -> None:
    text = shown(run_answers("incomplete", "failed", "failed"))
    assert "No case is completed: 1 incomplete, 2 failed. There is nothing to measure." in text
    assert "The measures are over" not in text


def test_a_report_does_not_depend_on_the_time() -> None:
    assert report_module.__file__ is not None
    source = Path(report_module.__file__).read_text("utf-8")
    assert re.search(r"^import time|^from time|\b(now|today)\(", source, re.MULTILINE) is None


def test_the_same_runs_give_the_same_files(run_answers: RunAnswers) -> None:
    runs = [run_answers("completed", "failed", "completed") for _ in range(2)]
    results = runs[0].directory.parents[1]
    path = write_report(results, DAY)
    assert path == results / "2026-01-02" / "report.md"
    before = path.read_bytes(), path.with_suffix(".json").read_bytes()
    assert write_report(results, DAY) == path
    assert (path.read_bytes(), path.with_suffix(".json").read_bytes()) == before

    report = Report.model_validate_json(before[1])
    assert report == build_report(DAY, runs)
    assert render_markdown(report) == render_markdown(report) == before[0].decode()


def test_how_a_row_is_shown(run_answers: RunAnswers) -> None:
    run = run_answers("completed", "completed", "completed")
    identity = SystemIdentity(
        name="scripted", version="1", rule_revision="rules-1", model=MODEL, has_gate=True
    )
    rows = RowMaker(identity, COMMIT, finished=True)
    count = rows.amount(Measure.CASES_OPEN, 5, 2, Unit.FINDINGS, level=Level.GATE, category="hash")
    assert row_line(count, run) == [
        "cases open",
        "gate",
        "`hash`",
        "5",
        "n = 2",
        "none (a count)",
        "`example-model-1`",
        "`verifier-0`",
        "`aaaaaaaaaaaa`",
        "`rules-1`",
    ]

    def cells(value: float, unit: Unit) -> list[str]:
        return row_line(rows.amount(Measure.CASES_OPEN, value, 2, unit, stage="scan"), run)[2:6]

    measured = "none (a measurement)"
    assert cells(1.236, Unit.SECONDS) == ["`scan`", "1.24 s", "n = 2", measured]
    assert cells(0.12345, Unit.USD) == ["`scan`", "0.1235 USD", "n = 2", measured]
    assert cells(1200, Unit.TOKENS) == ["`scan`", "1200", "n = 2", measured]

    share = count.model_copy(
        update={
            "value": -0.0001,
            "unit": Unit.DIFFERENCE,
            "k": 1,
            "n": 4,
            "against_k": 2,
            "against_n": 8,
            "interval": Interval(method="newcombe", low=-0.25, high=0.125),
            "no_interval": None,
        }
    )
    assert row_line(share, run)[3:6] == ["0.0%", "1 of 4 against 2 of 8", "-25.0% to 12.5%"]
    absent = rows.missing(Measure.CASES_OPEN, Missing.NOT_STATED, Unit.TOKENS)
    assert row_line(absent, run)[3:6] == [
        "missing (the system did not state it for every case)",
        "-",
        "none (no value)",
    ]


def test_a_report_names_the_cutoff_and_who_wrote_the_manifests(run_answers: RunAnswers) -> None:
    report = build_report(DAY, [run_answers("completed", "completed", "completed")])
    [run] = report.runs
    assert (run.cutoff, run.cases_with_manifest) == (None, 3)
    text = render_markdown(report)
    assert "Training cutoff" not in text
    assert "They depend on manifests that the author of the verifier wrote" in text
    cutoff = ModelCutoff(
        model_id=MODEL.model_id,
        cutoff="2026-01",
        source="https://example.org/models",
        recorded_on=date(2026, 1, 2),
    )
    changed = run.model_copy(update={"cutoff": cutoff, "cases_with_manifest": 2})
    text = render_markdown(report.model_copy(update={"runs": (changed,)}))
    line = (
        "- Training cutoff of the model: 2026-01, from `https://example.org/models`, recorded on "
    )
    assert f"{line}2026-01-02\n" in text
    assert "Of the 3 cases 2 came with a manifest." in text
