"""Command-line interface for deterministic OVN flow convergence validation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from .acceptance import run_validation
from .campaign import run_chaos
from .legacy import run_legacy_narrative
from .scenario import SCRIPTED_SEED, run_narrative


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ovn-flow-convergence-validator",
        description="Deterministic OVN logical-flow generation convergence validator.",
    )
    parser.add_argument("command", nargs="?", default="acceptance", choices=["acceptance", "narrative", "chaos", "legacy"])
    parser.add_argument("--quick", action="store_true", help="run one seed and a short chaos campaign")
    parser.add_argument("--full", action="store_true", help="run four seeds and a full chaos campaign")
    parser.add_argument("--seeds", default="", help="comma-separated deterministic seeds")
    parser.add_argument("--steps", type=int, default=None, help="chaos steps per seed")
    parser.add_argument("--seed", type=int, default=SCRIPTED_SEED, help="seed for narrative/chaos/legacy")
    parser.add_argument("--output", default=None, help="JSON output path for a single-scenario command")
    parser.add_argument("--output-dir", default="artifacts", help="directory for acceptance reports")
    parser.add_argument("--fail-on-failure", action="store_true", help="exit non-zero when a gate fails")
    return parser


def _write_json(path: str, payload: object) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _print_gates(report: dict) -> None:
    gates = report["gates"]
    print(f"OVN flow convergence acceptance: {'PASS' if gates['passed'] else 'FAIL'}")
    print(f"seeds={report['seeds']} chaos_steps={report['chaos_steps_per_seed']} elapsed={report['elapsed_wall_seconds']}s")
    print(
        "safety: "
        f"false_allow={gates['false_allow_count']} false_deny={gates['false_deny_count']} "
        f"cross_tenant={gates['cross_tenant_connectivity_violations']} loops={gates['forwarding_loop_violations']} "
        f"blackholes={gates['blackhole_violations']}"
    )
    print(
        "convergence: "
        f"max_ms={gates['max_convergence_ms']} deadline_ms={gates['recovery_deadline_ms']} "
        f"generation_violations={gates['one_complete_generation_violations']} "
        f"revival_violations={gates['revoked_object_resurrection_violations']}"
    )
    print(
        "traffic: "
        f"success_rate={gates['east_west_success_rate']:.6f} threshold={gates['east_west_success_threshold']} "
        f"successful={gates['legitimate_successful_connections']}/{gates['legitimate_connection_attempts']} "
        f"unaffected={gates['unaffected_successful_operations']}"
    )
    print(
        "guards: "
        f"dangerous_rejected={gates['dangerous_updates_rejected']} "
        f"bound_violations={gates['bound_violations']} audit_violations={gates['audit_violation_count']}"
    )
    print(f"report: {report.get('report_path', 'artifacts/ovn-flow-convergence-report.json')}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    seed_list = [int(item) for item in args.seeds.split(",") if item.strip()] if args.seeds else None

    if args.command == "narrative":
        report = run_narrative(args.seed)
        if args.output:
            _write_json(args.output, report)
            print(args.output)
        else:
            print(
                json.dumps(
                    {
                        "seed": report["seed"],
                        "passed": report["passed"],
                        "converged": report["converged"],
                        "audit_ok": report["audit"]["ok"],
                        "counts": report["audit"]["counts"],
                        "success_rate": report["metrics"]["success_rate"],
                        "legacy": report["legacy_comparison"]["counts"],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        return 0 if report["passed"] or not args.fail_on_failure else 1

    if args.command == "chaos":
        report = run_chaos(args.seed, steps=args.steps or 40)
        if args.output:
            _write_json(args.output, report)
            print(args.output)
        else:
            print(
                json.dumps(
                    {
                        "seed": report["seed"],
                        "steps": report["steps"],
                        "passed": report["passed"],
                        "action_counts": report["action_counts"],
                        "counts": report["audit"]["counts"],
                        "success_rate": report["metrics"]["success_rate"],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        return 0 if report["passed"] or not args.fail_on_failure else 1

    if args.command == "legacy":
        report = run_legacy_narrative(args.seed)
        if args.output:
            _write_json(args.output, report)
            print(args.output)
        else:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    quick = args.quick or not args.full
    report = run_validation(
        quick=quick,
        seeds=seed_list,
        chaos_steps=args.steps,
        output_dir=args.output_dir,
        write=True,
    )
    _print_gates(report)
    if args.fail_on_failure and not report["gates"]["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
