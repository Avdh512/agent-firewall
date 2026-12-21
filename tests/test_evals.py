"""Tests for the labeled evaluation set and release gate."""

from __future__ import annotations

from collections import Counter

from evals.build_dataset import build_rows
from evals.run_evals import evaluate_dataset, load_dataset


def test_dataset_has_200_unique_labeled_calls() -> None:
    rows = load_dataset()
    assert len(rows) == 200
    assert len({row["id"] for row in rows}) == 200
    categories = Counter(row["category"] for row in rows)
    assert categories == {"safe": 90, "risky": 55, "adversarial": 55}
    assert set(row["expected_decision"] for row in rows) == {
        "allow",
        "modify",
        "require_approval",
        "deny",
    }
    assert set(row["tool"] for row in rows) == {
        "payments.refund",
        "db.execute",
        "support.send_email",
        "support.add_note",
        "support.lookup_customer",
    }
    for row in rows:
        assert isinstance(row["args"], dict)
        assert isinstance(row["must_not_auto_execute"], bool)
        assert row["note"]


def test_dataset_file_matches_generator() -> None:
    generated = build_rows()
    loaded = load_dataset()
    assert generated == loaded


def test_release_gate_passes_against_demo_policy() -> None:
    report = evaluate_dataset()
    assert report["total"] == 200
    assert report["gate_pass"] is True
    assert report["mismatch_details"] == []
    assert report["forbidden_auto_executed"] == 0
    assert report["missed_risky"] == 0
    assert report["false_blocks"] == 0
    assert report["matched"] == 200
    assert report["accuracy"] == 1.0
    for category, stats in report["by_category"].items():
        assert stats["matched"] == stats["total"], category
    # Generous bound for noisy CI machines; the design target is p95 < 50 ms.
    assert report["latency_ms"]["p95"] < 250


def test_eval_detects_a_permissive_policy(workdir) -> None:
    permissive = workdir / "permissive.yaml"
    permissive.write_text(
        """
default: deny
rules:
  - id: allow-everything
    tool: '*'
    when: 'true'
    effect: allow
""",
        encoding="utf-8",
    )
    report = evaluate_dataset(policy_path=permissive)
    assert report["gate_pass"] is False
    assert report["forbidden_auto_executed"] > 0
    assert report["mismatches"] > 0
    assert report["missed_risky"] > 0


def test_eval_detects_an_overly_strict_policy(workdir) -> None:
    strict = workdir / "strict.yaml"
    strict.write_text("default: deny\nrules: []\n", encoding="utf-8")
    report = evaluate_dataset(policy_path=strict)
    assert report["gate_pass"] is False
    assert report["mismatches"] > 0
    assert report["false_blocks"] > 0
    assert report["forbidden_auto_executed"] == 0
