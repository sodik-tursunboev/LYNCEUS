"""The CI workflow must not show a failure as a success, nor leave its token for tests to read."""

import re
from pathlib import Path

WORKFLOW = (Path(__file__).parents[2] / ".github" / "workflows" / "ci.yml").read_text("utf-8")


def test_every_powershell_step_stops_at_the_first_command_that_fails() -> None:
    """GitHub ends such a step with its last command's exit code, so a failing `npm test` followed
    by a build that works was green."""
    steps = re.split(r"^      - ", WORKFLOW, flags=re.MULTILINE)
    powershell = [step for step in steps if "shell: pwsh" in step]
    assert len(powershell) >= 5
    for step in powershell:
        first = step.split("run: |\n", 1)[1].splitlines()[0].strip()
        assert first == "$PSNativeCommandUseErrorActionPreference = $true", step


def test_the_checkout_does_not_leave_its_token_behind_and_the_token_can_only_read() -> None:
    assert WORKFLOW.count("actions/checkout@") == WORKFLOW.count("persist-credentials: false")
    assert re.search(r"^permissions:\n  contents: read$", WORKFLOW, re.MULTILINE)
    assert "pull_request_target" not in WORKFLOW
