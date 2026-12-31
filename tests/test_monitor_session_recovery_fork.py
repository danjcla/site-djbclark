"""Run the monitor's actual Inspect upstream step against offline GitHub fixtures."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/monitor-session-recovery-fork.yml"
UPSTREAM = "sm1ee/paseo-session-recovery"
FORK_BRANCH = "fix/accept-newer-prereleases"

pytestmark = pytest.mark.skipif(
    any(shutil.which(tool) is None for tool in ("bash", "jq", "openssl")),
    reason="the workflow uses bash, jq and openssl",
)


def _inspect(tmp_path, pr, behind=1, owner="frdminc"):
    wf = yaml.safe_load(WORKFLOW.read_text())
    step = next(s for s in wf["jobs"]["check"]["steps"] if s.get("id") == "inspect")
    output = tmp_path / "output"
    calls = tmp_path / "calls"
    # The shell function handles every gh invocation; unexpected requests fail
    # instead of reaching the network. Execute exactly the YAML step body.
    mock_gh = r'''
gh() {
  printf '%s\n' "$*" >> "$FIXTURE_CALLS"
  case "$1 $2" in
    'pr view') printf '%s\n' "$FIXTURE_PR" ;;
    "api repos/sm1ee/paseo-session-recovery/compare/main...${FIXTURE_OWNER}:paseo-session-recovery:fix/accept-newer-prereleases")
      printf '{"behind_by":%s}\n' "$FIXTURE_BEHIND" ;;
    'api repos/sm1ee/paseo-session-recovery/commits/main') printf '%040d\n' 1 ;;
    *) echo 'unexpected gh call' >&2; return 1 ;;
  esac
}
'''
    env = dict(os.environ)
    env.update({k: str(v) for k, v in wf["env"].items()})
    env.update(
        FIXTURE_PR=json.dumps(pr),
        FIXTURE_BEHIND=str(behind),
        FIXTURE_OWNER=owner,
        FIXTURE_CALLS=str(calls),
        GITHUB_OUTPUT=str(output),
        GITHUB_REPOSITORY="fixture/repo",
        GITHUB_WORKFLOW="Fixture monitor",
        GITHUB_RUN_ID="42",
    )
    result = subprocess.run(
        ["bash", "-c", mock_gh + step["run"]],
        env=env,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    return result, output.read_text() if output.exists() else "", calls.read_text().splitlines()


def _open_pr(**overrides):
    return {
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "headRepository": {"name": "paseo-session-recovery"},
        "headRepositoryOwner": {"login": "frdminc"},
        "headRefName": FORK_BRANCH,
        **overrides,
    }


def test_open_monitor_uses_transferred_fork_in_api_link_and_guidance(tmp_path):
    result, out, calls = _inspect(tmp_path, _open_pr())
    assert result.returncode == 0, result.stderr
    assert len(calls) == 3
    assert calls[1] == f"api repos/{UPSTREAM}/compare/main...frdminc:paseo-session-recovery:{FORK_BRANCH}"
    assert "event=behind\n" in out
    assert f"https://github.com/{UPSTREAM}/compare/main...frdminc:paseo-session-recovery:{FORK_BRANCH}" in out
    assert f"gh repo sync frdminc/paseo-session-recovery; rebase {FORK_BRANCH}" in out


def test_owner_is_derived_not_statically_replaced(tmp_path):
    result, out, calls = _inspect(
        tmp_path, _open_pr(headRepositoryOwner={"login": "future-owner"}), owner="future-owner"
    )
    assert result.returncode == 0, result.stderr
    assert calls[1] == f"api repos/{UPSTREAM}/compare/main...future-owner:paseo-session-recovery:{FORK_BRANCH}"
    assert "gh repo sync future-owner/paseo-session-recovery" in out


def test_up_to_date_fork_does_not_notify(tmp_path):
    result, out, _ = _inspect(tmp_path, _open_pr(), behind=0)
    assert result.returncode == 0, result.stderr
    assert out == "event=\nkey=\n"


@pytest.mark.parametrize(
    "overrides",
    [
        {"headRepositoryOwner": None},
        {"headRepositoryOwner": {"login": "invalid/owner"}},
        {"headRepositoryOwner": {"login": "good\nextra"}},
        {"headRepositoryOwner": {"login": "good\n"}},
        {"headRepository": None},
        {"headRepository": {"name": "other-repo"}},
        {"headRepository": {"name": "paseo-session-recovery\n"}},
        {"headRefName": "other-branch"},
        {"headRefName": FORK_BRANCH + "\n"},
    ],
)
def test_invalid_or_missing_head_metadata_fails_before_compare(tmp_path, overrides):
    result, out, calls = _inspect(tmp_path, _open_pr(**overrides))
    assert result.returncode != 0
    assert out == ""
    assert len(calls) == 1
    assert calls[0].startswith("pr view ")


def test_closed_pr_with_deleted_fork_still_notifies(tmp_path):
    pr = {"state": "CLOSED", "headRepository": None, "headRepositoryOwner": None}
    result, out, calls = _inspect(tmp_path, pr)
    assert result.returncode == 0, result.stderr
    assert len(calls) == 1
    assert "event=closed\n" in out
    assert "stays pinned to its current fork" in out
