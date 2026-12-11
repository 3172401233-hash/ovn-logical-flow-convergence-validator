"""Independent invariant audit and aggregate gate calculations."""

from __future__ import annotations

from typing import Any, Iterable

from .cluster import OvnCluster
from .model import RECOVERY_DEADLINE_MS


def iter_resource_reports(node: Any, path: str = "") -> Iterable[tuple[str, dict[str, Any]]]:
    if isinstance(node, dict):
        if "high_water_count" in node and "limit_count" in node and "resource" in node:
            yield path or str(node.get("resource", "resource")), node
        for key, value in node.items():
            if key in ("recent_samples", "by_tenant", "convergence_samples"):
                continue
            if isinstance(value, (dict, list)):
                yield from iter_resource_reports(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            if isinstance(value, (dict, list)):
                yield from iter_resource_reports(value, f"{path}[{index}]")


def audit_cluster(cluster: OvnCluster) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    authority = cluster.authority
    current_bundle = authority.current_bundle

    generation_ownership_violations = 0
    stale_flow_reference_violations = 0
    revocation_resurrection_violations = 0
    address_isolation_violations = 0
    action_binding_violations = 0
    resource_bound_violations = 0
    convergence_violations = 0

    if current_bundle is None:
        findings.append({"code": "NO_CURRENT_BUNDLE", "message": "authority has no complete flow generation"})
        generation_ownership_violations += 1
    else:
        for chassis_id, state in cluster.chassis_states.items():
            agent = cluster.agents[chassis_id]
            if state.installed_epoch != current_bundle.epoch:
                generation_ownership_violations += 1
                findings.append(
                    {
                        "code": "CHASSIS_GENERATION_MISMATCH",
                        "message": f"{chassis_id} installed {state.installed_epoch}, expected {current_bundle.epoch}",
                    }
                )
            if state.installed_digest != current_bundle.digest:
                generation_ownership_violations += 1
                findings.append(
                    {
                        "code": "CHASSIS_DIGEST_MISMATCH",
                        "message": f"{chassis_id} digest does not match complete bundle",
                    }
                )
            for flow_uid, flow in agent.flow_table.items():
                if flow.bundle_epoch != state.installed_epoch or flow.uid() != flow_uid:
                    stale_flow_reference_violations += 1
                    findings.append(
                        {
                            "code": "MULTIPLE_GENERATIONS_IN_CHASSIS",
                            "message": f"{chassis_id} contains mixed generation flow {flow_uid}",
                        }
                    )

        current_uids = {flow.uid() for flow in current_bundle.flows}
        store_uids = set(cluster.flow_store.keys())
        if store_uids != current_uids:
            generation_ownership_violations += 1
            findings.append(
                {
                    "code": "SB_FLOW_SET_MISMATCH",
                    "message": "logical flow store is not exactly the current complete bundle",
                    "missing": sorted(current_uids - store_uids),
                    "extra": sorted(store_uids - current_uids),
                }
            )
        for flow in cluster.flow_store.values():
            if flow.bundle_epoch != current_bundle.epoch:
                stale_flow_reference_violations += 1

        revoked_ports = {
            tombstone.object_id
            for tombstone in authority.tombstones.values()
            if tombstone.kind == "logical_port"
        }
        revoked_acls = {
            tombstone.object_id
            for tombstone in authority.tombstones.values()
            if tombstone.kind == "acl"
        }
        for flow in current_bundle.flows:
            if flow.port_id in revoked_ports:
                revocation_resurrection_violations += 1
                findings.append({"code": "REVOKED_PORT_FLOW_RESURRECTED", "flow": flow.flow_id, "port": flow.port_id})
            if flow.acl_id in revoked_acls:
                revocation_resurrection_violations += 1
                findings.append({"code": "REVOKED_ACL_FLOW_RESURRECTED", "flow": flow.flow_id, "acl": flow.acl_id})
            if flow.action == "forward" and flow.target is not None:
                target = flow.target
                binding = authority.ports.get(str(target.get("port_id")))
                if binding is None:
                    action_binding_violations += 1
                    findings.append({"code": "FORWARD_TO_MISSING_PORT", "flow": flow.flow_id})
                    continue
                if (
                    binding.tenant_id != target.get("tenant_id")
                    or binding.datapath_id != target.get("datapath_id")
                    or binding.address != target.get("address")
                    or binding.chassis_id != target.get("chassis_id")
                    or binding.binding_epoch != target.get("binding_epoch")
                    or binding.incarnation != target.get("incarnation")
                ):
                    action_binding_violations += 1
                    findings.append(
                        {
                            "code": "STALE_FORWARD_TARGET",
                            "flow": flow.flow_id,
                            "target": target,
                            "current": binding.to_dict(),
                        }
                    )
                if flow.tenant_id != "*" and flow.tenant_id != binding.tenant_id:
                    address_isolation_violations += 1
                    findings.append({"code": "FLOW_TENANT_ISOLATION_BREAK", "flow": flow.flow_id})

        address_keys: set[tuple[str, str, str, str]] = set()
        for binding in authority.ports.values():
            key = (binding.datapath_id, binding.tenant_id, binding.address, binding.mac)
            if key in address_keys:
                address_isolation_violations += 1
                findings.append({"code": "DUPLICATE_ACTIVE_ADDRESS_BINDING", "key": list(key)})
            address_keys.add(key)

    resource_report = cluster.resource_report()
    resource_breaches: list[dict[str, Any]] = []
    for path, report in iter_resource_reports(resource_report):
        high_items = int(report.get("high_water_count", 0))
        item_limit = int(report.get("limit_count", 0))
        if item_limit and high_items > item_limit:
            resource_bound_violations += 1
            resource_breaches.append({"resource": path, "kind": "items", "high": high_items, "limit": item_limit})
        high_bytes = int(report.get("high_water_bytes", 0))
        byte_limit = report.get("byte_limit")
        if byte_limit is not None and high_bytes > int(byte_limit):
            resource_bound_violations += 1
            resource_breaches.append(
                {"resource": path, "kind": "bytes", "high": high_bytes, "limit": int(byte_limit)}
            )
    findings.extend({"code": "RESOURCE_LIMIT_BREACH", **breach} for breach in resource_breaches)

    if cluster.max_convergence_ms > RECOVERY_DEADLINE_MS:
        convergence_violations += 1
        findings.append(
            {
                "code": "CONVERGENCE_DEADLINE_EXCEEDED",
                "max_ms": cluster.max_convergence_ms,
                "deadline_ms": RECOVERY_DEADLINE_MS,
            }
        )
    if cluster.convergence_epoch is not None:
        convergence_violations += 1
        findings.append({"code": "UNCONVERGED_GENERATION", "epoch": cluster.convergence_epoch})
    if len(cluster.pending_updates) != 0:
        convergence_violations += 1
        findings.append({"code": "PENDING_UPDATES_REMAIN", "count": len(cluster.pending_updates)})
    if len(cluster.waiting_packets) != 0:
        convergence_violations += 1
        findings.append({"code": "WAITING_PACKETS_REMAIN", "count": len(cluster.waiting_packets)})

    traffic = cluster.meter.summary()
    if traffic["false_allow"] != 0:
        findings.append({"code": "FALSE_ALLOW", "count": traffic["false_allow"]})
    if traffic["false_deny"] != 0:
        findings.append({"code": "FALSE_DENY", "count": traffic["false_deny"]})
    if traffic["cross_tenant"] != 0:
        findings.append({"code": "CROSS_TENANT_DELIVERY", "count": traffic["cross_tenant"]})
    if traffic["forwarding_loops"] != 0:
        findings.append({"code": "FORWARDING_LOOP", "count": traffic["forwarding_loops"]})
    if traffic["blackholes"] != 0 or traffic["timeouts"] != 0:
        findings.append(
            {
                "code": "BLACKHOLE_OR_TIMEOUT",
                "blackholes": traffic["blackholes"],
                "timeouts": traffic["timeouts"],
            }
        )
    if not traffic["success_rate_passed"]:
        findings.append(
            {
                "code": "EAST_WEST_SLO_FAILED",
                "success_rate": traffic["success_rate"],
                "threshold": traffic["success_threshold"],
            }
        )

    recorded_violations = [violation.to_dict() for violation in cluster.violations]
    for violation in recorded_violations:
        findings.append({"code": violation["code"], "message": violation["message"], "source": "cluster_ring"})

    counts = {
        "violation_count": len(findings),
        "generation_ownership_violations": generation_ownership_violations,
        "stale_flow_reference_violations": stale_flow_reference_violations,
        "revocation_resurrection_violations": revocation_resurrection_violations,
        "address_isolation_violations": address_isolation_violations,
        "action_binding_violations": action_binding_violations,
        "resource_bound_violations": resource_bound_violations,
        "convergence_violations": convergence_violations,
        "recorded_cluster_violations": len(recorded_violations),
        "false_allow": traffic["false_allow"],
        "false_deny": traffic["false_deny"],
        "misdelivery": traffic["misdelivery"],
        "cross_tenant": traffic["cross_tenant"],
        "forwarding_loops": traffic["forwarding_loops"],
        "blackholes": traffic["blackholes"],
        "timeouts": traffic["timeouts"],
        "east_west_success_rate": traffic["success_rate"],
        "legitimate_success": traffic["legitimate_success"],
        "legitimate_total": traffic["legitimate_total"],
        "max_convergence_ms": cluster.max_convergence_ms,
        "dangerous_updates_rejected": cluster.updates_rejected_stale + cluster.partial_flows_rejected,
        "updates_applied": cluster.updates_applied,
        "updates_duplicate": cluster.updates_duplicate,
        "packets_queued": cluster.packets_queued,
        "waiting_drained": cluster.waiting_drained,
    }
    return {
        "ok": len(findings) == 0,
        "findings": findings,
        "counts": counts,
        "traffic": traffic,
        "resource_report": resource_report,
        "recorded_violations": recorded_violations,
    }


def gate_summary(audits: Iterable[dict[str, Any]]) -> dict[str, Any]:
    audits = list(audits)
    keys = [
        "violation_count",
        "generation_ownership_violations",
        "stale_flow_reference_violations",
        "revocation_resurrection_violations",
        "address_isolation_violations",
        "action_binding_violations",
        "resource_bound_violations",
        "convergence_violations",
        "recorded_cluster_violations",
        "false_allow",
        "false_deny",
        "misdelivery",
        "cross_tenant",
        "forwarding_loops",
        "blackholes",
        "timeouts",
        "dangerous_updates_rejected",
        "updates_applied",
        "updates_duplicate",
        "packets_queued",
        "waiting_drained",
    ]
    summary: dict[str, Any] = {key: 0 for key in keys}
    max_recovery = 0
    success_weighted = 0
    legitimate_total = 0
    for audit in audits:
        counts = audit.get("counts", {})
        for key in keys:
            summary[key] += int(counts.get(key, 0))
        max_recovery = max(max_recovery, int(counts.get("max_convergence_ms", 0)))
        traffic = audit.get("traffic", {})
        success_weighted += int(traffic.get("legitimate_success", 0))
        legitimate_total += int(traffic.get("legitimate_total", 0))
    summary["max_recovery_ms"] = max_recovery
    summary["legitimate_success"] = success_weighted
    summary["legitimate_total"] = legitimate_total
    summary["east_west_success_rate"] = (
        success_weighted / legitimate_total if legitimate_total else 1.0
    )
    return summary
