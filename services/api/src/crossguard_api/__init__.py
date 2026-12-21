"""CrossGuard service API: the GitHub App webhook receiver and, in later plans, the in-process
attempt runner.

Stated residual: until the Temporal driver lands, the API process both holds the GitHub App
key and runs the pipeline. Phase 5 moves the pipeline to workers that hold neither.
"""

from __future__ import annotations
