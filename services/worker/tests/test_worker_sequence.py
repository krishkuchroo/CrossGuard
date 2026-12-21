"""The activities, called by hand in workflow order, leave a concluded Check Run (no server)."""

from __future__ import annotations

from pathlib import Path

from crossguard_api.context import attempt_dir
from crossguard_contracts import Conclusion
from crossguard_worker.messages import StageResult
from crossguard_worker.testing import run_by_hand, seeded_review

MARKER = "marker-7f3a91"


def test_activities_in_workflow_order_conclude_the_check_run(tmp_path: Path) -> None:
    seeded = seeded_review(tmp_path, marker=MARKER)

    messages = run_by_hand(seeded)

    assert seeded.github.check_run_list, "a Check Run was created"
    assert seeded.github.in_progress == []
    for run in seeded.github.check_run_list:
        assert run.conclusion is not None
        Conclusion(run.conclusion)
    assert seeded.sink.chain_is_intact()
    assert seeded.sink.chain_ids() == (seeded.run_id,)
    assert seeded.state.run_record(seeded.run_id) is not None
    assert not attempt_dir(seeded.checkouts_root, seeded.run_id).exists()
    assert seeded.state.in_flight(seeded.pr.repo, seeded.pr.pr_number) == ()
    last = messages[-1]
    assert isinstance(last, StageResult)
    assert last.status == "completed"
