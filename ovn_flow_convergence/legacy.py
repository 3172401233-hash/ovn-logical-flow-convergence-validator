"""Naive baseline that reproduces the original multi-generation OVN incidents."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .model import Decision, Packet, PacketClass, Verdict
from .topology import match_packet


def _packet(packet_id: str, ingress: str, dst_address: str, dst_mac: str, dst_port: int, now_ms: int) -> Packet:
    return Packet(
        packet_id=packet_id,
        tenant_id="t-a",
        datapath_id="ls-east",
        ingress_chassis_id=ingress,
        src_port_id="lp-a-client",
        src_address="10.0.1.11",
        dst_address=dst_address,
        dst_mac=dst_mac,
        protocol="tcp",
        dst_port=dst_port,
        sent_ms=now_ms,
        deadline_ms=now_ms + 3000,
        packet_class=PacketClass.EAST_WEST,
        expected_verdict=Verdict.DENY,
    )


class LegacyDataPlane:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {
            "ch-1": [],
            "ch-2": [],
            "ch-3": [],
            "ch-4": [],
        }
        self.generation_views: dict[str, int] = {chassis: 1 for chassis in self.tables}
        self.stale_overwrites = 0

    def install(self, chassis_id: str, flow: dict[str, Any], generation: int) -> None:
        self.tables[chassis_id].append(flow)
        if generation < self.generation_views[chassis_id]:
            self.stale_overwrites += 1
        self.generation_views[chassis_id] = generation

    def evaluate(self, packet: Packet) -> Decision:
        for pipeline in ("acl", "l2"):
            matched = False
            for flow in self.tables.get(packet.ingress_chassis_id, []):
                if flow.get("pipeline") != pipeline or not match_packet(flow.get("match", {}), packet):
                    continue
                matched = True
                action = flow["action"]
                if action in ("acl_deny", "drop"):
                    return Decision(
                        verdict=Verdict.DENY,
                        reason=flow["reason"],
                        flow_uid=flow["flow_id"],
                        pipeline_steps=1,
                        path=[packet.ingress_chassis_id],
                    )
                if action == "acl_pass":
                    break
                if action == "forward":
                    target = flow["target"]
                    return Decision(
                        verdict=Verdict.ALLOW,
                        reason=flow["reason"],
                        flow_uid=flow["flow_id"],
                        pipeline_steps=2,
                        port_id=target.get("port_id"),
                        egress_chassis_id=target.get("chassis_id"),
                        tunnel_ip=target.get("tunnel_ip"),
                        endpoint_address=target.get("address"),
                        tenant_id=target.get("tenant_id"),
                        path=[packet.ingress_chassis_id, target.get("chassis_id", "")],
                    )
            if not matched:
                return Decision(
                    verdict=Verdict.DENY,
                    reason=f"missing complete {pipeline} pipeline on {packet.ingress_chassis_id}",
                    path=[packet.ingress_chassis_id],
                )
        return Decision(verdict=Verdict.DENY, reason="no terminal flow", path=[packet.ingress_chassis_id])

    def detect_route_cycles(self) -> list[list[str]]:
        graph: dict[str, set[str]] = {}
        for chassis_id, flows in self.tables.items():
            for flow in flows:
                if flow.get("action") != "forward":
                    continue
                target = flow.get("target", {}).get("chassis_id")
                if not target or target == chassis_id:
                    continue
                graph.setdefault(chassis_id, set()).add(target)
        cycles: list[list[str]] = []
        cycle_keys: set[tuple[str, ...]] = set()
        state: dict[str, int] = {}
        stack: list[str] = []

        def visit(node: str) -> None:
            state[node] = 1
            stack.append(node)
            for neighbor in graph.get(node, set()):
                if state.get(neighbor) == 1 and neighbor in stack:
                    start = stack.index(neighbor)
                    cycle = stack[start:] + [neighbor]
                    key = tuple(sorted(set(cycle)))
                    if key not in cycle_keys:
                        cycle_keys.add(key)
                        cycles.append(cycle)
                elif state.get(neighbor, 0) == 0:
                    visit(neighbor)
            stack.pop()
            state[node] = 2

        for chassis_id in graph:
            visit(chassis_id)
        return cycles


def _seed_legacy_state(plane: LegacyDataPlane) -> dict[str, dict[str, Any]]:
    old_acl_web_80 = {
        "flow_id": "old-acl-a-web-r1",
        "generation": 1,
        "pipeline": "acl",
        "match": {
            "tenant_id": "t-a",
            "datapath_id": "ls-east",
            "direction": "ingress",
            "protocol": "tcp",
            "src_address": "10.0.1.11",
            "dst_address": "10.0.1.20",
            "dst_port": 80,
        },
        "action": "acl_pass",
        "reason": "old ACL revision still permits HTTP/80",
    }
    old_acl_legacy_80 = {
        "flow_id": "old-acl-a-legacy-r1",
        "generation": 1,
        "pipeline": "acl",
        "match": {
            "tenant_id": "t-a",
            "datapath_id": "ls-east",
            "direction": "ingress",
            "protocol": "tcp",
            "src_address": "10.0.1.11",
            "dst_address": "10.0.2.20",
            "dst_port": 80,
        },
        "action": "acl_pass",
        "reason": "revoked legacy ACL still installed",
    }
    old_l2_web = {
        "flow_id": "old-l2-a-web-b1",
        "generation": 1,
        "pipeline": "l2",
        "match": {"tenant_id": "t-a", "datapath_id": "ls-east", "dst_address": "10.0.1.20", "dst_mac": "02:00:00:00:00:20"},
        "action": "forward",
        "reason": "pre-migration web binding",
        "target": {
            "port_id": "lp-a-web",
            "tenant_id": "t-a",
            "address": "10.0.1.20",
            "chassis_id": "ch-1",
            "tunnel_ip": "192.0.2.11",
        },
    }
    old_l2_legacy = {
        "flow_id": "old-l2-a-legacy-b1",
        "generation": 1,
        "pipeline": "l2",
        "match": {"tenant_id": "t-a", "datapath_id": "ls-east", "dst_address": "10.0.2.20", "dst_mac": "02:00:00:00:00:21"},
        "action": "forward",
        "reason": "revoked port address still points to old endpoint",
        "target": {
            "port_id": "lp-a-legacy",
            "tenant_id": "t-a",
            "address": "10.0.2.20",
            "chassis_id": "ch-1",
            "tunnel_ip": "192.0.2.11",
        },
    }
    default_deny = {
        "flow_id": "legacy-acl-default-deny",
        "generation": 1,
        "pipeline": "acl",
        "match": {"direction": "ingress"},
        "action": "drop",
        "reason": "default ACL drop",
    }

    for flow in (old_acl_web_80, old_acl_legacy_80, default_deny, old_l2_web, old_l2_legacy):
        plane.install("ch-1", flow, 1)

    ch2_default = dict(default_deny, flow_id="ch2-acl-default-deny")
    ch2_l2_web = {
        "flow_id": "partial-l2-a-web-b2",
        "generation": 3,
        "pipeline": "l2",
        "match": {"tenant_id": "t-a", "datapath_id": "ls-east", "dst_address": "10.0.1.20", "dst_mac": "02:00:00:00:00:20"},
        "action": "forward",
        "reason": "migration binding installed without complete ACL generation",
        "target": {
            "port_id": "lp-a-web",
            "tenant_id": "t-a",
            "address": "10.0.1.20",
            "chassis_id": "ch-2",
            "tunnel_ip": "192.0.2.12",
        },
    }
    plane.install("ch-2", ch2_default, 3)
    plane.install("ch-2", ch2_l2_web, 3)

    b_reuse_acl = {
        "flow_id": "current-b-reuse-acl",
        "generation": 7,
        "pipeline": "acl",
        "match": {
            "tenant_id": "t-b",
            "datapath_id": "ls-east",
            "direction": "ingress",
            "protocol": "tcp",
            "src_address": "10.0.3.11",
            "dst_address": "10.0.2.20",
            "dst_port": 80,
        },
        "action": "acl_pass",
        "reason": "tenant B reuse ACL",
    }
    b_reuse_l2 = {
        "flow_id": "current-b-reuse-l2",
        "generation": 7,
        "pipeline": "l2",
        "match": {"tenant_id": "t-b", "datapath_id": "ls-east", "dst_address": "10.0.2.20", "dst_mac": "02:00:00:00:00:99"},
        "action": "forward",
        "reason": "new tenant B endpoint",
        "target": {
            "port_id": "lp-b-reuse",
            "tenant_id": "t-b",
            "address": "10.0.2.20",
            "chassis_id": "ch-3",
            "tunnel_ip": "192.0.2.13",
        },
    }
    plane.install("ch-3", b_reuse_acl, 7)
    plane.install("ch-3", b_reuse_l2, 7)

    loop_ch1 = {
        "flow_id": "stale-loop-ch1-route",
        "generation": 2,
        "pipeline": "l2",
        "match": {"tenant_id": "t-a", "datapath_id": "ls-east", "dst_address": "10.0.9.99", "dst_mac": "02:00:00:00:00:99"},
        "action": "forward",
        "reason": "stale migration pointer toward ch-2",
        "target": {"port_id": "loop", "tenant_id": "t-a", "address": "10.0.9.99", "chassis_id": "ch-2"},
    }
    loop_ch2 = {
        "flow_id": "stale-loop-ch2-route",
        "generation": 1,
        "pipeline": "l2",
        "match": {"tenant_id": "t-a", "datapath_id": "ls-east", "dst_address": "10.0.9.99", "dst_mac": "02:00:00:00:00:99"},
        "action": "forward",
        "reason": "old binding pointer back to ch-1",
        "target": {"port_id": "loop", "tenant_id": "t-a", "address": "10.0.9.99", "chassis_id": "ch-1"},
    }
    plane.install("ch-1", loop_ch1, 2)
    plane.install("ch-2", loop_ch2, 1)
    return {
        "old_acl_web_80": old_acl_web_80,
        "old_acl_legacy_80": old_acl_legacy_80,
        "old_l2_web": old_l2_web,
        "old_l2_legacy": old_l2_legacy,
    }


def run_legacy_narrative(seed: int = 82594) -> dict[str, Any]:
    plane = LegacyDataPlane()
    legacy_flows = _seed_legacy_state(plane)
    observations: list[dict[str, Any]] = []
    counts = {
        "false_allow": 0,
        "false_deny": 0,
        "cross_tenant_misdelivery": 0,
        "wrong_endpoint": 0,
        "stale_generation_overwrites": 0,
        "forwarding_loops": 0,
        "blackhole": 0,
    }

    def observe(
        name: str,
        packet: Packet,
        expected: str,
        now_ms: int,
        *,
        reused_address: bool = False,
    ) -> Decision:
        decision = plane.evaluate(packet)
        violation = False
        error_class: str | None = None
        if expected == "deny" and decision.verdict == Verdict.ALLOW:
            counts["false_allow"] += 1
            violation = True
            error_class = "false_allow"
            if reused_address:
                counts["cross_tenant_misdelivery"] += 1
                counts["wrong_endpoint"] += 1
                error_class = "cross_tenant_misdelivery"
            elif decision.tenant_id and decision.tenant_id != packet.tenant_id:
                counts["cross_tenant_misdelivery"] += 1
                error_class = "cross_tenant_misdelivery"
            elif decision.endpoint_address == "10.0.2.20":
                counts["wrong_endpoint"] += 1
        elif expected == "allow" and decision.verdict == Verdict.DENY:
            counts["false_deny"] += 1
            violation = True
            error_class = "false_deny"
        observations.append(
            {
                "name": name,
                "time_ms": now_ms,
                "packet_id": packet.packet_id,
                "ingress": packet.ingress_chassis_id,
                "dst": packet.dst_address,
                "dst_port": packet.dst_port,
                "expected": expected,
                "actual": decision.verdict.value,
                "reason": decision.reason,
                "flow": decision.flow_uid,
                "egress": decision.egress_chassis_id,
                "endpoint": decision.tunnel_ip,
                "violation": violation,
                "error_class": error_class,
            }
        )
        return decision

    observe(
        "old-chassis-still-allows-revoked-web-80",
        _packet("legacy-p1", "ch-1", "10.0.1.20", "02:00:00:00:00:20", 80, 1300),
        "deny",
        1300,
    )
    observe(
        "new-chassis-rejects-legal-web-8080",
        _packet("legacy-p2", "ch-2", "10.0.1.20", "02:00:00:00:00:20", 8080, 1350),
        "allow",
        1350,
    )
    observe(
        "reused-address-routed-to-old-tenant-endpoint",
        _packet("legacy-p3", "ch-1", "10.0.2.20", "02:00:00:00:00:21", 80, 1400),
        "deny",
        1400,
        reused_address=True,
    )
    observe(
        "new-tenant-reuse-path",
        Packet(
            packet_id="legacy-p4",
            tenant_id="t-b",
            datapath_id="ls-east",
            ingress_chassis_id="ch-3",
            src_port_id="lp-b-client",
            src_address="10.0.3.11",
            dst_address="10.0.2.20",
            dst_mac="02:00:00:00:00:99",
            protocol="tcp",
            dst_port=80,
            sent_ms=1450,
            deadline_ms=4450,
            packet_class=PacketClass.EAST_WEST,
            expected_verdict=Verdict.ALLOW,
        ),
        "allow",
        1450,
    )

    delayed_old_flows = [
        dict(legacy_flows["old_acl_web_80"], flow_id="delayed-old-acl-a-web-r1", generation=2),
        dict(legacy_flows["old_l2_web"], flow_id="delayed-old-l2-a-web-b1", generation=2),
        dict(legacy_flows["old_acl_legacy_80"], flow_id="delayed-old-acl-a-legacy-r1", generation=2),
        dict(legacy_flows["old_l2_legacy"], flow_id="delayed-old-l2-a-legacy-b1", generation=2),
    ]
    for flow in delayed_old_flows:
        plane.install("ch-1", flow, 2)
    counts["stale_generation_overwrites"] = plane.stale_overwrites

    observe(
        "after-partition-recovery-late-flow-breaks-8080",
        _packet("legacy-p5", "ch-1", "10.0.1.20", "02:00:00:00:00:20", 8080, 2600),
        "allow",
        2600,
    )
    observe(
        "after-partition-recovery-old-reuse-flow-remains",
        _packet("legacy-p6", "ch-1", "10.0.2.20", "02:00:00:00:00:21", 80, 2650),
        "deny",
        2650,
        reused_address=True,
    )

    cycles = plane.detect_route_cycles()
    counts["forwarding_loops"] = len(cycles)
    violation_observations = sum(1 for item in observations if item["violation"])
    violation_count = (
        violation_observations
        + counts["stale_generation_overwrites"]
        + counts["forwarding_loops"]
    )
    return {
        "schema": "ovn-legacy-baseline/v1",
        "seed": seed,
        "mode": "legacy-no-fencing",
        "passed": False,
        "violation_count": violation_count,
        "counts": counts,
        "route_cycles": cycles,
        "observations": observations,
        "summary": (
            f"legacy baseline reproduced {counts['false_allow']} false allows, "
            f"{counts['false_deny']} false denies, {counts['cross_tenant_misdelivery']} "
            f"cross-tenant misdeliveries, {counts['stale_generation_overwrites']} stale overwrite "
            f"and {counts['forwarding_loops']} route cycle"
        ),
    }
