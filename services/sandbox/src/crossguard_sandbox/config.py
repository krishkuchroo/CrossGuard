"""Launcher configuration: resource limits, and (further down) the one TOML file that names them.

``RunLimits`` is defined here, not in ``runtime.py``, so that only ``launcher.py`` and ``cli.py``
import the module that talks to Docker. Nothing in this file touches Docker.
"""

from __future__ import annotations

import re
from typing import Final, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

# The one internal-only network a run may join. The rule matches a plain Docker network name:
# no colon (``container:<id>``), no leading dash, no whitespace.
NETWORK_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
RESERVED_NETWORKS: Final = frozenset({"none", "host", "bridge", "default"})

# How many commands the in-container runner may run one after another (proof before, patch,
# proof after, the test command). The per-command limit times this must stay below the whole
# run's limit, so the runner reports its own timeout before the launcher kills the container.
RUNNER_PHASES: Final = 4


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RunLimits(_Model):
    """Fixed resource limits for one run; a request may only lower ``timeout_seconds``."""

    memory_mb: int = Field(default=1024, gt=0)
    cpus: float = Field(default=1.0, gt=0)
    pids: int = Field(default=256, gt=0)
    # Wall clock for one run, and for one build. Larger than RUNNER_PHASES * phase_timeout_seconds
    # (D-03 recorded 600; the per-command budget of 150 seconds needs more than that).
    timeout_seconds: int = Field(default=720, gt=0)
    work_mb: int = Field(default=512, gt=0)
    max_output_bytes: int = Field(default=1_048_576, gt=0)
    # The runner's per-command limit. The launcher puts it in the job; a request never sets it.
    phase_timeout_seconds: int = Field(default=150, gt=0)

    @model_validator(mode="after")
    def _phases_fit(self) -> Self:
        if RUNNER_PHASES * self.phase_timeout_seconds >= self.timeout_seconds:
            raise ValueError(
                f"{RUNNER_PHASES} * phase_timeout_seconds must be below timeout_seconds"
            )
        return self
