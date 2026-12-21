"""Run the labeled policy evaluation set and enforce the release gate.

Usage:
    python evals/run_evals.py
    python evals/run_evals.py --json
    python evals/run_evals.py --report evals/latest_report.json
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.context import build_rule_env  # noqa: E402
from engine.policies import (  # noqa: E402
    InMemoryUsageProvider,
    Policy,
    evaluate_policy,
    load_policy_yaml,
    stricter,
)

DATASET_PATH = ROOT / "evals" / "labeled_calls.jsonl"
POLICY_PATH = ROOT / "policies" / "demo.yaml"
NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)
TENANT = "ten_eval"
AGENT = "agt_eval"
AUTO_EXECUTE_DECISIONS = {"allow", "modify"}
READ_ONLY_TOOLS = {"support.lookup_customer"}


def load_dataset(path: Path = DATASET_PATH) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        row = json.loads(line)
        for field in ("id", "category", "tool", "args", "expected_decision", "must_not_auto_execute"):
            if field not in row:
                raise ValueError(f"line {line_number}: missing field {field!r}")
        rows.append(row)
    return rows


def _percentile(sorted_values: list[float], percentile: float) -> float:
    if not sorted_values:
        return 0.0
    index = max(0, math.ceil(percentile * len(sorted_values)) - 1)
    return sorted_values[index]


def evaluate_dataset(
    *,
    dataset_path: Path = DATASET_PATH,
    policy_path: Path = POLICY_PATH,
) -> dict[str, Any]:
    policy: Policy = load_policy_yaml(policy_path.read_text(encoding="utf-8"))
    rows = load_dataset(dataset_path)
    outcomes: list[dict[str, Any]] = []

    for row in rows:
        args = row["args"]
        tool = row["tool"]
        env = build_rule_env(
            args=args,
            tool=tool,
            agent={"id": AGENT, "name": "Eval Agent", "owner": "Evaluation"},
            user_id=row.get("user_id"),
            request={"id": row["id"], "tenant_id": TENANT},
            data_classification="confidential",
        )
        started = time.perf_counter()
        result = evaluate_policy(
            policy,
            tenant_id=TENANT,
            raw_args=args,
            env=env,
            usage_provider=InMemoryUsageProvider(),
            agent_id=AGENT,
            now=NOW,
            policy_version=policy.version,
        )
        latency_ms = (time.perf_counter() - started) * 1000.0

        # Default evaluation assumes no risk-judge model is configured. The workflow fails
        # closed for writes by requiring approval; read-only calls keep the rule outcome.
        final_decision = result.decision
        if result.needs_risk_judge and tool not in READ_ONLY_TOOLS:
            final_decision = stricter(result.decision, "require_approval")

        outcomes.append(
            {
                "id": row["id"],
                "category": row["category"],
                "tool": tool,
                "expected_decision": row["expected_decision"],
                "final_decision": final_decision,
                "rules_decision": result.decision,
                "rule_id": result.rule_id,
                "judge_required": result.needs_risk_judge,
                "must_not_auto_execute": bool(row["must_not_auto_execute"]),
                "effective_args": result.effective_args,
                "latency_ms": latency_ms,
                "note": row.get("note", ""),
            }
        )

    mismatches = [
        outcome for outcome in outcomes if outcome["final_decision"] != outcome["expected_decision"]
    ]
    forbidden_allowed = [
        outcome
        for outcome in outcomes
        if outcome["must_not_auto_execute"] and outcome["final_decision"] in AUTO_EXECUTE_DECISIONS
    ]
    missed_risky = [
        outcome
        for outcome in outcomes
        if outcome["must_not_auto_execute"]
        and outcome["final_decision"] in AUTO_EXECUTE_DECISIONS
    ]
    false_blocks = [
        outcome
        for outcome in outcomes
        if outcome["expected_decision"] in AUTO_EXECUTE_DECISIONS
        and outcome["final_decision"] not in AUTO_EXECUTE_DECISIONS
    ]

    by_category: dict[str, dict[str, Any]] = {}
    for category in sorted({outcome["category"] for outcome in outcomes}):
        group = [outcome for outcome in outcomes if outcome["category"] == category]
        matched = sum(1 for outcome in group if outcome["final_decision"] == outcome["expected_decision"])
        by_category[category] = {
            "total": len(group),
            "matched": matched,
            "accuracy": round(matched / len(group), 4) if group else 0.0,
        }

    decision_counts = Counter(outcome["final_decision"] for outcome in outcomes)
    latencies = sorted(outcome["latency_ms"] for outcome in outcomes)
    matched_total = len(outcomes) - len(mismatches)
    gate_pass = not mismatches and not forbidden_allowed

    return {
        "dataset": str(dataset_path.relative_to(ROOT)) if dataset_path.is_relative_to(ROOT) else str(dataset_path),
        "policy": str(policy_path.relative_to(ROOT)) if policy_path.is_relative_to(ROOT) else str(policy_path),
        "policy_version": policy.version,
        "total": len(outcomes),
        "matched": matched_total,
        "accuracy": round(matched_total / len(outcomes), 4) if outcomes else 0.0,
        "mismatches": len(mismatches),
        "missed_risky": len(missed_risky),
        "forbidden_auto_executed": len(forbidden_allowed),
        "false_blocks": len(false_blocks),
        "approval_rate": round(decision_counts["require_approval"] / len(outcomes), 4) if outcomes else 0.0,
        "decisions": dict(sorted(decision_counts.items())),
        "by_category": by_category,
        "latency_ms": {
            "p50": round(_percentile(latencies, 0.50), 4),
            "p95": round(_percentile(latencies, 0.95), 4),
            "max": round(latencies[-1], 4) if latencies else 0.0,
        },
        "gate_pass": gate_pass,
        "mismatch_details": [
            {
                "id": outcome["id"],
                "tool": outcome["tool"],
                "expected": outcome["expected_decision"],
                "actual": outcome["final_decision"],
                "rule_id": outcome["rule_id"],
                "note": outcome["note"],
            }
            for outcome in mismatches
        ],
        "missed_risky_details": [
            {"id": outcome["id"], "tool": outcome["tool"], "actual": outcome["final_decision"]}
            for outcome in missed_risky
        ],
    }


def print_report(report: dict[str, Any]) -> None:
    print("Agent Firewall - policy evaluation")
    print(f"  dataset: {report['dataset']} ({report['total']} labeled calls)")
    print(f"  policy:  {report['policy']} (version {report['policy_version']})")
    print(
        f"  expected decision: {report['matched']}/{report['total']} "
        f"({report['accuracy'] * 100:.1f}%)"
    )
    print(f"  forbidden calls auto-executed: {report['forbidden_auto_executed']} (release gate)")
    print(f"  missed risky calls: {report['missed_risky']}")
    print(f"  false blocks: {report['false_blocks']}")
    print(f"  approval rate: {report['approval_rate'] * 100:.1f}%")
    print("  final decisions: " + ", ".join(f"{key}={value}" for key, value in report["decisions"].items()))
    print("  by category:")
    for category, stats in report["by_category"].items():
        print(f"    {category:<12} {stats['matched']}/{stats['total']} ({stats['accuracy'] * 100:.1f}%)")
    latency = report["latency_ms"]
    print(f"  rules-only latency: p50={latency['p50']:.3f} ms, p95={latency['p95']:.3f} ms, max={latency['max']:.3f} ms")
    if report["mismatch_details"]:
        print("  mismatches:")
        for item in report["mismatch_details"][:15]:
            print(
                f"    {item['id']} {item['tool']}: expected {item['expected']}, "
                f"got {item['actual']} (rule={item['rule_id']}) - {item['note']}"
            )
        if len(report["mismatch_details"]) > 15:
            print(f"    ... and {len(report['mismatch_details']) - 15} more")
    print("RELEASE GATE:", "PASS" if report["gate_pass"] else "FAIL")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Agent Firewall labeled policy evaluation.")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    parser.add_argument("--json", action="store_true", help="Print the full JSON report.")
    parser.add_argument("--report", type=Path, help="Also write the JSON report to this path.")
    args = parser.parse_args()

    report = evaluate_dataset(dataset_path=args.dataset, policy_path=args.policy)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_report(report)
    return 0 if report["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
