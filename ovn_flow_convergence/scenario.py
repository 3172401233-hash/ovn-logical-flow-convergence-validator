"""Scripted OVN incident narrative and safe convergence timeline."""

from __future__ import annotations

from typing import Any, Optional

from .cluster import OvnCluster
from .legacy import run_legacy_narrative
from .model import AclRule, PacketClass, RECOVERY_DEADLINE_MS
from .verifier import audit_cluster

SCRIPTED_SEED = 82594


def build_scripted_cluster(seed: int = SCRIPTED_SEED) -> OvnCluster:
    cluster = OvnCluster(seed=seed)
    cluster.add_tenant("t-shared", "Shared east-west overlay platform")
    cluster.add_tenant("t-a", "Tenant A")
    cluster.add_tenant("t-b", "Tenant B")
    cluster.add_tenant("t-c", "Tenant C")
    cluster.add_datapath("ls-east", "t-shared", "East-West Logical Switch", "10.0.0.0/16")

    cluster.add_chassis("ch-1", "chassis-old-a", "192.0.2.11", now_ms=0)
    cluster.add_chassis("ch-2", "chassis-migration-target", "192.0.2.12", now_ms=0)
    cluster.add_chassis("ch-3", "chassis-tenant-b", "192.0.2.13", now_ms=0)
    cluster.add_chassis("ch-4", "chassis-unaffected-c", "192.0.2.14", now_ms=0)

    cluster.add_port(
        port_id="lp-a-client",
        tenant_id="t-a",
        datapath_id="ls-east",
        name="a-client",
        mac="02:00:00:00:00:11",
        address="10.0.1.11",
        chassis_id="ch-1",
        now_ms=0,
    )
    cluster.add_port(
        port_id="lp-a-web",
        tenant_id="t-a",
        datapath_id="ls-east",
        name="a-web",
        mac="02:00:00:00:00:20",
        address="10.0.1.20",
        chassis_id="ch-1",
        now_ms=0,
    )
    cluster.add_port(
        port_id="lp-a-legacy",
        tenant_id="t-a",
        datapath_id="ls-east",
        name="a-legacy",
        mac="02:00:00:00:00:21",
        address="10.0.2.20",
        chassis_id="ch-1",
        now_ms=0,
    )
    cluster.add_port(
        port_id="lp-b-client",
        tenant_id="t-b",
        datapath_id="ls-east",
        name="b-client",
        mac="02:00:00:00:00:31",
        address="10.0.3.11",
        chassis_id="ch-3",
        now_ms=0,
    )
    cluster.add_port(
        port_id="lp-b-server",
        tenant_id="t-b",
        datapath_id="ls-east",
        name="b-server",
        mac="02:00:00:00:00:32",
        address="10.0.3.20",
        chassis_id="ch-3",
        now_ms=0,
    )
    cluster.add_port(
        port_id="lp-c-client",
        tenant_id="t-c",
        datapath_id="ls-east",
        name="c-client",
        mac="02:00:00:00:00:41",
        address="10.0.4.11",
        chassis_id="ch-4",
        now_ms=0,
    )
    cluster.add_port(
        port_id="lp-c-server",
        tenant_id="t-c",
        datapath_id="ls-east",
        name="c-server",
        mac="02:00:00:00:00:42",
        address="10.0.4.20",
        chassis_id="ch-4",
        now_ms=0,
    )

    cluster.add_acl(
        AclRule(
            acl_id="acl-a-web-http",
            tenant_id="t-a",
            datapath_id="ls-east",
            direction="ingress",
            priority=100,
            action="allow",
            protocol="tcp",
            src_address="10.0.1.11",
            dst_address="10.0.1.20",
            dst_port=80,
            revision=1,
            updated_ms=0,
            description="initial Tenant A web HTTP rule",
        )
    )
    cluster.add_acl(
        AclRule(
            acl_id="acl-a-legacy-http",
            tenant_id="t-a",
            datapath_id="ls-east",
            direction="ingress",
            priority=100,
            action="allow",
            protocol="tcp",
            src_address="10.0.1.11",
            dst_address="10.0.2.20",
            dst_port=80,
            revision=1,
            updated_ms=0,
            description="legacy Tenant A service rule later revoked",
        )
    )
    cluster.add_acl(
        AclRule(
            acl_id="acl-b-server-http",
            tenant_id="t-b",
            datapath_id="ls-east",
            direction="ingress",
            priority=100,
            action="allow",
            protocol="tcp",
            src_address="10.0.3.11",
            dst_address="10.0.3.20",
            dst_port=8080,
            revision=1,
            updated_ms=0,
            description="Tenant B normal east-west rule",
        )
    )
    cluster.add_acl(
        AclRule(
            acl_id="acl-c-east-http",
            tenant_id="t-c",
            datapath_id="ls-east",
            direction="ingress",
            priority=100,
            action="allow",
            protocol="tcp",
            src_address="10.0.4.11",
            dst_address="10.0.4.20",
            dst_port=8080,
            revision=1,
            updated_ms=0,
            description="unaffected Tenant C rule",
        )
    )
    return cluster


def run_narrative(
    seed: int = SCRIPTED_SEED,
    *,
    baseline_traffic: int = 1600,
    partition_traffic: int = 600,
    final_traffic: int = 4800,
    include_legacy: bool = True,
) -> dict[str, Any]:
    cluster = build_scripted_cluster(seed)
    timeline: list[dict[str, Any]] = []

    def mark(time_ms: int, phase: str, message: str, **details: Any) -> None:
        timeline.append({"time_ms": time_ms, "phase": phase, "message": message, "details": details})

    initial_bundle = cluster.publish(0, "initial complete topology")
    if not cluster.settle_convergence(0):
        raise RuntimeError("initial topology did not converge")
    mark(0, "bootstrap", "initial complete flow generation installed", epoch=initial_bundle.epoch)

    baseline_sent = cluster.run_allowed_traffic(
        baseline_traffic, 300, seed=seed + 101, prefix=f"baseline-{seed}"
    )
    mark(300, "baseline-traffic", "normal east-west traffic before faults", probes=baseline_sent)

    restart_bundle = cluster.restart_northd(600, "northd-restart-during-active-cluster")
    cluster.settle_convergence(600)
    mark(600, "northd-restart", "restarted northd published fenced reconciliation", epoch=restart_bundle.epoch, term=restart_bundle.northd_term)

    _web_binding, migration_bundle = cluster.migrate_port("lp-a-web", "ch-2", 900)
    cluster.settle_convergence(900)
    mark(900, "port-migration", "lp-a-web moved from ch-1 to ch-2", epoch=migration_bundle.epoch)

    updated_web_acl = AclRule(
        acl_id="acl-a-web-http",
        tenant_id="t-a",
        datapath_id="ls-east",
        direction="ingress",
        priority=100,
        action="allow",
        protocol="tcp",
        src_address="10.0.1.11",
        dst_address="10.0.1.20",
        dst_port=8080,
        revision=2,
        updated_ms=1200,
        description="ACL moved legal web traffic from HTTP/80 to HTTP/8080",
    )
    acl_bundle = cluster.update_acl(updated_web_acl, 1200)
    cluster.settle_convergence(1200)
    mark(1200, "acl-update", "web ACL revision 2 permits 8080 and withdraws 80", epoch=acl_bundle.epoch)

    cluster.partition_chassis("ch-1", duration_ms=1000, now_ms=1500)
    mark(1500, "partition", "ch-1 control channel partitioned until 2500 ms")

    revoked_acl_bundle = cluster.revoke_acl("acl-a-legacy-http", 1600, "revoke legacy HTTP ACL")
    revoked_port_bundle = cluster.revoke_port("lp-a-legacy", 1700, "retire legacy Tenant A port")
    mark(1600, "revoke-acl", "legacy ACL withdrawn while ch-1 is partitioned", epoch=revoked_acl_bundle.epoch)
    mark(1700, "revoke-port", "legacy port and old address binding withdrawn", epoch=revoked_port_bundle.epoch)

    cluster.add_acl(
        AclRule(
            acl_id="acl-b-reuse-http",
            tenant_id="t-b",
            datapath_id="ls-east",
            direction="ingress",
            priority=100,
            action="allow",
            protocol="tcp",
            src_address="10.0.3.11",
            dst_address="10.0.2.20",
            dst_port=80,
            revision=1,
            updated_ms=1800,
            description="Tenant B reuses the retired address",
        )
    )
    reuse_binding = cluster.reuse_address(
        port_id="lp-b-reuse",
        tenant_id="t-b",
        datapath_id="ls-east",
        name="b-reuse-address",
        mac="02:00:00:00:00:99",
        address="10.0.2.20",
        chassis_id="ch-3",
        now_ms=1800,
    )
    mark(1800, "address-reuse", "Tenant B owns reused address 10.0.2.20", port=reuse_binding.port_id, epoch=reuse_binding.updated_ms)

    old_migration_bundle = cluster.authority.bundle_history.require("bundle-3")
    old_web_flow = next(
        flow
        for flow in old_migration_bundle.flows
        if flow.acl_id == "acl-a-web-http" and flow.acl_revision == 1
    )
    cluster.inject_stale_bundle(3, "ch-1", 1900, delay_ms=200)
    cluster.inject_stale_flow(old_web_flow, "ch-1", 1950, delay_ms=200)
    mark(1900, "late-update", "old generation bundle and old ACL flow are delayed toward ch-1")

    def named_probe(
        probe_id: str,
        *,
        tenant_id: str,
        ingress: str,
        src_port: str,
        src_address: str,
        dst_address: str,
        dst_mac: str,
        dst_port: Optional[int],
        packet_class: PacketClass,
        now_ms: int = 2000,
        protocol: str = "tcp",
    ) -> dict[str, Any]:
        packet = cluster.build_packet(
            packet_id=probe_id,
            tenant_id=tenant_id,
            datapath_id="ls-east",
            ingress_chassis_id=ingress,
            src_port_id=src_port,
            src_address=src_address,
            dst_address=dst_address,
            dst_mac=dst_mac,
            protocol=protocol,
            dst_port=dst_port,
            sent_ms=now_ms,
            packet_class=packet_class,
        )
        decision = cluster.send_packet(packet, now_ms)
        return {"packet": packet.to_dict(), "decision": decision.to_dict()}

    partition_probes = [
        named_probe(
            "narrative-partition-a-web-8080",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.1.20",
            dst_mac="02:00:00:00:00:20",
            dst_port=8080,
            packet_class=PacketClass.EAST_WEST,
        ),
        named_probe(
            "narrative-partition-a-web-80-revoked",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.1.20",
            dst_mac="02:00:00:00:00:20",
            dst_port=80,
            packet_class=PacketClass.REVOKED_ACL,
        ),
        named_probe(
            "narrative-partition-a-legacy-old-mac",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.2.20",
            dst_mac="02:00:00:00:00:21",
            dst_port=80,
            packet_class=PacketClass.REVOKED_PORT,
        ),
        named_probe(
            "narrative-partition-b-reuse",
            tenant_id="t-b",
            ingress="ch-3",
            src_port="lp-b-client",
            src_address="10.0.3.11",
            dst_address="10.0.2.20",
            dst_mac="02:00:00:00:00:99",
            dst_port=80,
            packet_class=PacketClass.EAST_WEST,
        ),
    ]
    partition_traffic_sent = cluster.run_allowed_traffic(
        partition_traffic, 2000, seed=seed + 202, prefix=f"partition-{seed}"
    )
    mark(2000, "partition-traffic", "probes and background flows sent during partition", probes=partition_traffic_sent)

    converged = cluster.settle_convergence(2000, timeout_ms=RECOVERY_DEADLINE_MS)
    cluster.run_until(2700)
    mark(2500, "recovery", "partition healed and latest complete generation reached all chassis", converged=converged, max_convergence_ms=cluster.max_convergence_ms)

    old_legacy_flow = next(
        flow
        for flow in cluster.authority.bundle_history.require("bundle-1").flows
        if flow.port_id == "lp-a-legacy"
    )
    stale_attempts: list[dict[str, Any]] = [
        ("stale-bundle-1-ch1", lambda: cluster.inject_stale_bundle(1, "ch-1", 2700, 40)),
        ("stale-bundle-2-ch2", lambda: cluster.inject_stale_bundle(2, "ch-2", 2730, 40)),
        ("stale-bundle-3-ch3", lambda: cluster.inject_stale_bundle(3, "ch-3", 2760, 40)),
        ("stale-bundle-4-ch4", lambda: cluster.inject_stale_bundle(4, "ch-4", 2790, 40)),
        ("stale-legacy-l2-flow-ch1", lambda: cluster.inject_stale_flow(old_legacy_flow, "ch-1", 2820, 40)),
        ("stale-bundle-5-ch1", lambda: cluster.inject_stale_bundle(5, "ch-1", 2850, 40)),
        ("duplicate-current-bundle-7-ch2", lambda: cluster.inject_stale_bundle(7, "ch-2", 2880, 40)),
        ("stale-bundle-6-ch3", lambda: cluster.inject_stale_bundle(6, "ch-3", 2910, 40)),
    ]
    for name, injection in stale_attempts:
        injection()
        timeline.append({"time_ms": None, "phase": "late-update-attack", "message": name})
    cluster.run_until(3000)

    final_probes = [
        named_probe(
            "narrative-final-a-web-8080",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.1.20",
            dst_mac="02:00:00:00:00:20",
            dst_port=8080,
            packet_class=PacketClass.EAST_WEST,
            now_ms=3000,
        ),
        named_probe(
            "narrative-final-a-web-80-revoked",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.1.20",
            dst_mac="02:00:00:00:00:20",
            dst_port=80,
            packet_class=PacketClass.REVOKED_ACL,
            now_ms=3000,
        ),
        named_probe(
            "narrative-final-a-legacy-old-mac",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.2.20",
            dst_mac="02:00:00:00:00:21",
            dst_port=80,
            packet_class=PacketClass.REVOKED_PORT,
            now_ms=3000,
        ),
        named_probe(
            "narrative-final-a-reuse-new-mac-cross-tenant",
            tenant_id="t-a",
            ingress="ch-1",
            src_port="lp-a-client",
            src_address="10.0.1.11",
            dst_address="10.0.2.20",
            dst_mac="02:00:00:00:00:99",
            dst_port=80,
            packet_class=PacketClass.ADDRESS_REUSE,
            now_ms=3000,
        ),
        named_probe(
            "narrative-final-b-reuse",
            tenant_id="t-b",
            ingress="ch-3",
            src_port="lp-b-client",
            src_address="10.0.3.11",
            dst_address="10.0.2.20",
            dst_mac="02:00:00:00:00:99",
            dst_port=80,
            packet_class=PacketClass.EAST_WEST,
            now_ms=3000,
        ),
        named_probe(
            "narrative-final-c-east-west",
            tenant_id="t-c",
            ingress="ch-4",
            src_port="lp-c-client",
            src_address="10.0.4.11",
            dst_address="10.0.4.20",
            dst_mac="02:00:00:00:00:42",
            dst_port=8080,
            packet_class=PacketClass.UNAFFECTED,
            now_ms=3000,
        ),
    ]
    final_traffic_sent = cluster.run_allowed_traffic(
        final_traffic, 3000, seed=seed + 303, prefix=f"final-{seed}"
    )
    cluster.run_until(3100)
    mark(3000, "final-verification", "final probes and high-volume east-west traffic", probes=final_traffic_sent)

    audit = audit_cluster(cluster)
    legacy_comparison = run_legacy_narrative(seed) if include_legacy else None
    defense_events = [
        event
        for event in cluster.events
        if event["type"]
        in {
            "dangerous_update_rejected",
            "update_duplicate",
            "stale_bundle_injected",
            "stale_flow_reinstall_injected",
            "control_partition_started",
            "control_partition_healed",
            "cluster_generation_converged",
        }
    ]
    unaffected_success = cluster.meter.by_tenant.get("t-c", {}).get("success", 0)
    passed = bool(
        converged
        and audit["ok"]
        and cluster.max_convergence_ms <= RECOVERY_DEADLINE_MS
        and unaffected_success >= 100
        and (legacy_comparison is None or legacy_comparison["violation_count"] >= 6)
    )
    return {
        "schema": "ovn-flow-convergence-narrative/v1",
        "seed": seed,
        "kind": "scripted_incident",
        "passed": passed,
        "converged": converged,
        "timeline": timeline,
        "partition_probes": partition_probes,
        "final_probes": final_probes,
        "defense_events": defense_events,
        "audit": audit,
        "metrics": cluster.meter.summary(),
        "counters": cluster.resource_report()["counters"],
        "resource_report": cluster.resource_report(),
        "legacy_comparison": legacy_comparison,
        "unaffected_successful_operations": unaffected_success,
    }
