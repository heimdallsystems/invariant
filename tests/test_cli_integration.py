"""
Integration tests through the cli.py discovery/run pipeline -- exercises
the NEEDS_REFERENCE split (a custom iam-policies/ file with no baseline
counterpart still gets INV_AWS_003, but not INV_AWS_001/002) and confirms
_suppressions still works for the new check IDs.
"""
import json
from pathlib import Path

import pytest
import z3

import invariant.policy_check as policy_check
from invariant.cli import BASELINE_DIR, discover_candidates, run


def write_policy(path, statements, suppressions=None):
    body = {"Version": "2012-10-17", "Statement": statements}
    if suppressions:
        body["_suppressions"] = suppressions
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body))


def test_custom_iam_policy_has_no_baseline_but_is_still_discovered(tmp_path):
    write_policy(
        tmp_path / "iam-policies" / "custom-role-policy.json",
        [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}],
    )

    entries = discover_candidates(str(tmp_path))
    assert len(entries) == 1
    assert entries[0]["reference"] is None
    assert entries[0]["candidate"].endswith("custom-role-policy.json")


def test_reference_free_check_runs_without_baseline_reference_needing_ones_skip(tmp_path):
    write_policy(
        tmp_path / "iam-policies" / "custom-role-policy.json",
        [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}],
    )
    entries = discover_candidates(str(tmp_path))

    results = run(entries)
    by_check = {r.check_id: r for r in results if not isinstance(r, str)}

    assert "INV_AWS_003" in by_check
    assert by_check["INV_AWS_003"].passed is False  # unconditional PassRole

    skip_lines = [r for r in results if isinstance(r, str) and "SKIPPED" in r]
    assert any("INV_AWS_002" in line and "no reference" in line
               for line in skip_lines)


def test_policy_dirs_are_found_at_any_depth_not_just_as_direct_children(tmp_path):
    write_policy(
        tmp_path / "modules" / "base" / "default" / "iam-policies" / "nested-policy.json",
        [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}],
    )

    entries = discover_candidates(str(tmp_path))
    assert len(entries) == 1
    assert entries[0]["reference"] is None
    assert entries[0]["candidate"].endswith("nested-policy.json")


def test_git_internals_are_not_descended_into(tmp_path):
    # A stray "iam-policies"-named path inside .git (e.g. a ref name or
    # object dir) must never be treated as a real policy directory.
    write_policy(
        tmp_path / ".git" / "iam-policies" / "not-a-real-policy.json",
        [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}],
    )

    entries = discover_candidates(str(tmp_path))
    assert entries == []


def test_suppression_silences_privilege_escalation_finding(tmp_path):
    write_policy(
        tmp_path / "iam-policies" / "custom-role-policy.json",
        [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}],
        suppressions=[{"check_id": "INV_AWS_003", "reason": "reviewed, intentional"}],
    )
    entries = discover_candidates(str(tmp_path))

    results = run(entries)
    skip_lines = [r for r in results if isinstance(r, str) and "suppressed" in r]
    assert any("INV_AWS_003" in line for line in skip_lines)


BASELINE_STATEMENTS = [
    pytest.param(path, i, id=f"{path.stem}-{i}")
    for path in sorted(Path(BASELINE_DIR).rglob("*.json"))
    for i in range(len(json.loads(path.read_text())["Statement"]))
]


@pytest.mark.parametrize("path,index", BASELINE_STATEMENTS)
def test_dropping_any_baseline_statement_is_a_regression(tmp_path, path, index):
    # Real guardrails, not toy ones: a z3 release that changes wildcard
    # semantics (as 5.0 did) or stops deciding these fails here.
    policy = json.loads(path.read_text())
    del policy["Statement"][index]
    write_policy(tmp_path / path.parent.name / path.name, policy["Statement"])

    results = run(discover_candidates(str(tmp_path)), only_checks=["INV_AWS_001"])

    assert [r.passed for r in results] == [False]
    assert results[0].counterexample


def test_unknown_solver_result_is_reported_as_a_failure(tmp_path, monkeypatch):
    class UnknownSolver(z3.Solver):
        def check(self, *assumptions):
            return z3.unknown

        def reason_unknown(self):
            return "timeout"

    monkeypatch.setattr(policy_check, "Solver", UnknownSolver)
    write_policy(
        tmp_path / "iam-policies" / "p.json",
        [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    )

    results = run(discover_candidates(str(tmp_path)), only_checks=["INV_AWS_003"])

    assert [r.passed for r in results] == [False]
    assert "Inconclusive" in results[0].message
