"""Multi-seed acceptance gates and JSON/result report generation."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .campaign import run_chaos
from .model import EAST_WEST_SUCCESS_THRESHOLD, RECOVERY_DEADLINE_MS, SCHEMA_VERSION
from .scenario import SCRIPTED_SEED, run_narrative
from .verifier import gate_summary, iter_resource_reports

DEFAULT_SEEDS = (SCRIPTED_SEED, 82595, 82596, 82597)
QUICK_SEEDS = (SCRIPTED_SEED,)
QUICK_CHAOS_STEPS = 36
FULL_CHAOS_STEPS = 100


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def aggregate_resource_high(reports: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    high: dict[str, dict[str, Any]] = {}
    for report in reports:
        resource_report = report.get("resource_report", {})
        for path, resource in iter_resource_reports(resource_report):
            name = str(resource.get("resource") or path)
            entry = high.setdefault(
                name,
                {
                    "high_water_count": 0,
                    "limit_count": int(resource.get("limit_count", 0)),
                    "high_water_bytes": 0,
                    "byte_limit": resource.get("byte_limit"),
                },
            )
            entry["high_water_count"] = max(
                entry["high_water_count"], int(resource.get("high_water_count", 0))
            )
            entry["high_water_bytes"] = max(
                entry["high_water_bytes"], int(resource.get("high_water_bytes", 0))
            )
            if resource.get("byte_limit") is not None:
                entry["byte_limit"] = int(resource["byte_limit"])
            if resource.get("limit_count") is not None:
                entry["limit_count"] = int(resource["limit_count"])
    return high


def aggregate_gates(narratives: list[dict[str, Any]], chaos_reports: list[dict[str, Any]]) -> dict[str, Any]:
    audits = [narrative["audit"] for narrative in narratives] + [chaos["audit"] for chaos in chaos_reports]
    summary = gate_summary(audits)
    resource_high = aggregate_resource_high([*narratives, *chaos_reports])

    resource_bounds_passed = summary["resource_bound_violations"] == 0 and all(
        item["high_water_count"] <= item["limit_count"]
        and (item.get("byte_limit") is None or item["high_water_bytes"] <= item["byte_limit"])
        for item in resource_high.values()
    )
    timing_passed = summary["max_recovery_ms"] <= RECOVERY_DEADLINE_MS
    success_rate_passed = summary["east_west_success_rate"] >= EAST_WEST_SUCCESS_THRESHOLD

    narrative_passed = bool(narratives and all(narrative["passed"] for narrative in narratives))
    chaos_passed = bool(chaos_reports and all(campaign["passed"] for campaign in chaos_reports))
    legacy_reproduced = all(
        narrative.get("legacy_comparison") is not None
        and narrative["legacy_comparison"]["violation_count"] >= 6
        and narrative["legacy_comparison"]["counts"]["false_allow"] > 0
        and narrative["legacy_comparison"]["counts"]["false_deny"] > 0
        for narrative in narratives
    )
    unaffected_operations = sum(int(narrative.get("unaffected_successful_operations", 0)) for narrative in narratives)
    dangerous_rejected = int(summary["dangerous_updates_rejected"])

    safety_passed = (
        summary["violation_count"] == 0
        and summary["generation_ownership_violations"] == 0
        and summary["stale_flow_reference_violations"] == 0
        and summary["revocation_resurrection_violations"] == 0
        and summary["address_isolation_violations"] == 0
        and summary["action_binding_violations"] == 0
        and summary["convergence_violations"] == 0
        and summary["false_allow"] == 0
        and summary["false_deny"] == 0
        and summary["cross_tenant"] == 0
        and summary["forwarding_loops"] == 0
        and summary["blackholes"] == 0
        and summary["timeouts"] == 0
    )

    gates = {
        "passed": bool(
            narrative_passed
            and chaos_passed
            and legacy_reproduced
            and timing_passed
            and success_rate_passed
            and safety_passed
            and resource_bounds_passed
            and dangerous_rejected >= 12
            and unaffected_operations >= 1000
        ),
        "safe_narratives_passed": narrative_passed,
        "chaos_campaigns_passed": chaos_passed,
        "legacy_fault_reproduced": legacy_reproduced,
        "one_complete_generation_violations": (
            summary["generation_ownership_violations"] + summary["stale_flow_reference_violations"]
        ),
        "generation_ownership_violations": summary["generation_ownership_violations"],
        "stale_flow_reference_violations": summary["stale_flow_reference_violations"],
        "revoked_object_resurrection_violations": summary["revocation_resurrection_violations"],
        "address_isolation_violations": summary["address_isolation_violations"],
        "forward_target_binding_violations": summary["action_binding_violations"],
        "cross_tenant_connectivity_violations": summary["cross_tenant"],
        "blackhole_violations": summary["blackholes"] + summary["timeouts"],
        "forwarding_loop_violations": summary["forwarding_loops"],
        "convergence_violations": summary["convergence_violations"],
        "bound_violations": summary["resource_bound_violations"],
        "audit_violation_count": summary["violation_count"],
        "zero_false_allow": summary["false_allow"] == 0,
        "false_allow_count": summary["false_allow"],
        "zero_false_deny": summary["false_deny"] == 0,
        "false_deny_count": summary["false_deny"],
        "misdelivery_count": summary["misdelivery"],
        "east_west_success_rate": round(summary["east_west_success_rate"], 6),
        "east_west_success_threshold": EAST_WEST_SUCCESS_THRESHOLD,
        "success_rate_gate_passed": success_rate_passed,
        "legitimate_successful_connections": summary["legitimate_success"],
        "legitimate_connection_attempts": summary["legitimate_total"],
        "max_convergence_ms": summary["max_recovery_ms"],
        "recovery_deadline_ms": RECOVERY_DEADLINE_MS,
        "recovery_timing_gate_passed": timing_passed,
        "safety_gate_passed": safety_passed,
        "bounds_gate_passed": resource_bounds_passed,
        "dangerous_updates_rejected": dangerous_rejected,
        "minimum_dangerous_rejected_gate": 12,
        "unaffected_successful_operations": unaffected_operations,
        "minimum_unaffected_operations_gate": 1000,
        "resource_high_water": resource_high,
    }
    return gates


def write_report(report: dict[str, Any], output_dir: str = "artifacts") -> Path:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    report_path = directory / "ovn-flow-convergence-report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = {
        "schema": SCHEMA_VERSION,
        "passed": report["gates"]["passed"],
        "quick": report["quick"],
        "seeds": report["seeds"],
        "chaos_steps_per_seed": report["chaos_steps_per_seed"],
        "gates": report["gates"],
        "report": str(report_path.resolve()),
        "generated_at_utc": report["generated_at_utc"],
        "elapsed_wall_seconds": report["elapsed_wall_seconds"],
    }
    (directory / "result.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report_path


def run_validation(
    *,
    quick: bool = False,
    seeds: Optional[list[int]] = None,
    chaos_steps: Optional[int] = None,
    output_dir: str = "artifacts",
    write: bool = True,
) -> dict[str, Any]:
    started = time.perf_counter()
    seed_list = list(seeds or (QUICK_SEEDS if quick else DEFAULT_SEEDS))
    steps = chaos_steps if chaos_steps is not None else (QUICK_CHAOS_STEPS if quick else FULL_CHAOS_STEPS)

    narratives = [run_narrative(seed) for seed in seed_list]
    chaos_reports = [run_chaos(seed, steps=steps) for seed in seed_list]
    gates = aggregate_gates(narratives, chaos_reports)
    gates["seeds"] = seed_list

    report = {
        "schema": SCHEMA_VERSION,
        "generated_at_utc": utc_now(),
        "quick": quick,
        "seeds": seed_list,
        "chaos_steps_per_seed": steps,
        "elapsed_wall_seconds": round(time.perf_counter() - started, 3),
        "gates": gates,
        "narratives": narratives,
        "chaos_campaigns": chaos_reports,
    }
    if write:
        report["report_path"] = str(write_report(report, output_dir))
    return report
