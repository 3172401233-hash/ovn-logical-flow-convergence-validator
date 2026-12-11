"""Northbound authority, complete flow compilation and policy matching."""

from __future__ import annotations

from typing import Any, Optional

from .bounded import BoundedTable
from .model import (
    AclRule,
    ChassisState,
    FlowBundle,
    FlowRecord,
    Packet,
    PortBinding,
    ResourceLimits,
    Tombstone,
    Tenant,
    LogicalDatapath,
    Verdict,
    stable_digest,
)


def match_field(expected: Any, actual: Any) -> bool:
    if expected is None:
        return True
    if isinstance(expected, (set, tuple, list)):
        return actual in expected
    return expected == actual


def match_packet(match: dict[str, Any], packet: Packet) -> bool:
    return all(match_field(value, getattr(packet, key, None)) for key, value in match.items())


def acl_matches(rule: AclRule, packet: Packet) -> bool:
    if not rule.enabled:
        return False
    if rule.tenant_id != packet.tenant_id or rule.datapath_id != packet.datapath_id:
        return False
    if rule.direction != "ingress":
        return False
    return (
        match_field(rule.protocol, packet.protocol)
        and match_field(rule.src_address, packet.src_address)
        and match_field(rule.dst_address, packet.dst_address)
        and match_field(rule.src_port, packet.src_port)
        and match_field(rule.dst_port, packet.dst_port)
    )


def evaluate_policy(
    packet: Packet,
    ports: dict[str, PortBinding],
    acls: dict[str, AclRule],
) -> tuple[Verdict, str, Optional[AclRule], Optional[PortBinding]]:
    ordered_acls = sorted(acls.values(), key=lambda rule: (-rule.priority, rule.acl_id, rule.revision))
    allowed_by_acl = False
    for rule in ordered_acls:
        if not acl_matches(rule, packet):
            continue
        if rule.action == "deny":
            return Verdict.DENY, f"ACL {rule.acl_id} revision {rule.revision} denies", rule, None
        if rule.action == "allow":
            allowed_by_acl = True
            break
    if not allowed_by_acl:
        return Verdict.DENY, "default deny: no current allow ACL matches", None, None

    candidates = [
        binding
        for binding in ports.values()
        if binding.datapath_id == packet.datapath_id
        and binding.tenant_id == packet.tenant_id
        and binding.address == packet.dst_address
        and binding.mac == packet.dst_mac
        and binding.status == "active"
    ]
    if not candidates:
        return Verdict.DENY, "no active port binding for destination address", None, None
    binding = sorted(candidates, key=lambda item: (-item.binding_epoch, item.port_id))[0]
    return Verdict.ALLOW, "current ACL and port binding match", None, binding


class FlowCompiler:
    """Compiles one immutable, complete logical-flow generation."""

    @staticmethod
    def compile(
        *,
        epoch: int,
        northd_term: int,
        created_ms: int,
        reason: str,
        ports: dict[str, PortBinding],
        acls: dict[str, AclRule],
        chassis: dict[str, ChassisState],
    ) -> FlowBundle:
        flows: list[FlowRecord] = []

        ordered_acls = sorted(acls.values(), key=lambda rule: (-rule.priority, rule.acl_id, rule.revision))
        for rule in ordered_acls:
            match: dict[str, Any] = {
                "tenant_id": rule.tenant_id,
                "datapath_id": rule.datapath_id,
                "direction": rule.direction,
                "protocol": rule.protocol,
            }
            if rule.src_address is not None:
                match["src_address"] = rule.src_address
            if rule.dst_address is not None:
                match["dst_address"] = rule.dst_address
            if rule.src_port is not None:
                match["src_port"] = rule.src_port
            if rule.dst_port is not None:
                match["dst_port"] = rule.dst_port
            flows.append(
                FlowRecord(
                    flow_id=f"acl-{rule.acl_id}-r{rule.revision}",
                    bundle_epoch=epoch,
                    northd_term=northd_term,
                    pipeline="acl",
                    table_id=10,
                    priority=rule.priority,
                    match=match,
                    action="acl_deny" if rule.action == "deny" else "acl_pass",
                    tenant_id=rule.tenant_id,
                    datapath_id=rule.datapath_id,
                    acl_id=rule.acl_id,
                    acl_revision=rule.revision,
                    object_generation=rule.revision,
                )
            )

        flows.append(
            FlowRecord(
                flow_id="acl-default-deny",
                bundle_epoch=epoch,
                northd_term=northd_term,
                pipeline="acl",
                table_id=10,
                priority=0,
                match={"direction": "ingress"},
                action="drop",
                tenant_id="*",
                datapath_id="*",
            )
        )

        for binding in sorted(ports.values(), key=lambda item: item.port_id):
            target = {
                "port_id": binding.port_id,
                "tenant_id": binding.tenant_id,
                "datapath_id": binding.datapath_id,
                "name": binding.name,
                "address": binding.address,
                "mac": binding.mac,
                "incarnation": binding.incarnation,
                "binding_epoch": binding.binding_epoch,
                "chassis_id": binding.chassis_id,
                "tunnel_ip": binding.tunnel_ip,
                "endpoint": binding.address,
            }
            flows.append(
                FlowRecord(
                    flow_id=f"l2-{binding.port_id}-b{binding.binding_epoch}-i{binding.incarnation}",
                    bundle_epoch=epoch,
                    northd_term=northd_term,
                    pipeline="l2",
                    table_id=20,
                    priority=1000,
                    match={
                        "tenant_id": binding.tenant_id,
                        "datapath_id": binding.datapath_id,
                        "dst_address": binding.address,
                        "dst_mac": binding.mac,
                    },
                    action="forward",
                    tenant_id=binding.tenant_id,
                    datapath_id=binding.datapath_id,
                    port_id=binding.port_id,
                    object_generation=binding.binding_epoch,
                    target=target,
                )
            )

        flows.append(
            FlowRecord(
                flow_id="l2-default-drop",
                bundle_epoch=epoch,
                northd_term=northd_term,
                pipeline="l2",
                table_id=20,
                priority=0,
                match={},
                action="drop",
                tenant_id="*",
                datapath_id="*",
            )
        )

        digest = stable_digest(
            {
                "epoch": epoch,
                "northd_term": northd_term,
                "flows": [flow.to_dict() for flow in flows],
                "ports": sorted((port.to_dict() for port in ports.values()), key=lambda item: item["port_id"]),
                "acls": sorted((acl.to_dict() for acl in acls.values()), key=lambda item: item["acl_id"]),
                "chassis": sorted((chassis.to_dict() for chassis in chassis.values()), key=lambda item: item["chassis_id"]),
            }
        )
        return FlowBundle(
            epoch=epoch,
            northd_term=northd_term,
            created_ms=created_ms,
            reason=reason,
            flows=flows,
            port_count=len(ports),
            acl_count=len(acls),
            chassis_count=len(chassis),
            digest=digest,
        )


class NorthboundAuthority:
    """Durable-in-the-model Northbound state and monotonic flow generations."""

    def __init__(self, limits: ResourceLimits) -> None:
        self.limits = limits
        self.tenants = BoundedTable[str, Tenant](
            "tenants", limits.max_tenants, limits.max_tenant_store_bytes
        )
        self.datapaths = BoundedTable[str, LogicalDatapath](
            "datapaths", limits.max_datapaths, limits.max_datapath_store_bytes
        )
        self.ports = BoundedTable[str, PortBinding](
            "port_bindings", limits.max_port_bindings, limits.max_port_store_bytes
        )
        self.acls = BoundedTable[str, AclRule](
            "acl_rules", limits.max_acl_rules, limits.max_acl_store_bytes
        )
        self.tombstones = BoundedTable[str, Tombstone](
            "revoked_objects", limits.max_tombstones, limits.max_tombstone_store_bytes
        )
        self.bundle_history = BoundedTable[str, FlowBundle](
            "bundle_history",
            limits.max_bundle_history,
            limits.max_bundle_history_bytes,
            evict=True,
        )
        self.epoch = 0
        self.northd_term = 1
        self.current_bundle: Optional[FlowBundle] = None

    def add_tenant(self, tenant: Tenant) -> None:
        self.tenants.put(tenant.tenant_id, tenant)

    def add_datapath(self, datapath: LogicalDatapath) -> None:
        self.datapaths.put(datapath.datapath_id, datapath)

    def register_port(self, binding: PortBinding) -> None:
        for existing in self.ports.values():
            if (
                existing.datapath_id == binding.datapath_id
                and existing.address == binding.address
                and existing.mac == binding.mac
            ):
                raise ValueError(
                    f"address {binding.address}/{binding.mac} is already bound to {existing.port_id}"
                )
        self.ports.put(binding.port_id, binding)

    def migrate_port(self, port_id: str, chassis: ChassisState, now_ms: int) -> PortBinding:
        binding = self.ports.require(port_id)
        binding.chassis_id = chassis.chassis_id
        binding.tunnel_ip = chassis.tunnel_ip
        binding.binding_epoch += 1
        binding.updated_ms = now_ms
        return binding

    def upsert_acl(self, rule: AclRule) -> None:
        existing = self.acls.get(rule.acl_id)
        if existing is not None and rule.revision <= existing.revision:
            raise ValueError(f"ACL {rule.acl_id} revision must increase")
        self.acls.put(rule.acl_id, rule)

    def revoke_port(self, port_id: str, now_ms: int, reason: str) -> Tombstone:
        binding = self.ports.pop(port_id)
        if binding is None:
            raise KeyError(f"unknown port {port_id}")
        tombstone = Tombstone(
            kind="logical_port",
            object_id=binding.port_id,
            generation=binding.incarnation,
            tenant_id=binding.tenant_id,
            datapath_id=binding.datapath_id,
            address=binding.address,
            chassis_id=binding.chassis_id,
            revoked_ms=now_ms,
            reason=reason,
        )
        self.tombstones.put(tombstone.key(), tombstone)
        return tombstone

    def revoke_acl(self, acl_id: str, now_ms: int, reason: str) -> Tombstone:
        rule = self.acls.pop(acl_id)
        if rule is None:
            raise KeyError(f"unknown ACL {acl_id}")
        tombstone = Tombstone(
            kind="acl",
            object_id=rule.acl_id,
            generation=rule.revision,
            tenant_id=rule.tenant_id,
            datapath_id=rule.datapath_id,
            address=rule.dst_address,
            chassis_id=None,
            revoked_ms=now_ms,
            reason=reason,
        )
        self.tombstones.put(tombstone.key(), tombstone)
        return tombstone

    def restart_northd(self, now_ms: int) -> int:
        self.northd_term += 1
        return self.northd_term

    def publish(self, now_ms: int, reason: str, chassis: BoundedTable[str, ChassisState]) -> FlowBundle:
        self.epoch += 1
        bundle = FlowCompiler.compile(
            epoch=self.epoch,
            northd_term=self.northd_term,
            created_ms=now_ms,
            reason=reason,
            ports=dict(self.ports.items()),
            acls=dict(self.acls.items()),
            chassis=dict(chassis.items()),
        )
        self.bundle_history.put(f"bundle-{bundle.epoch}", bundle)
        self.current_bundle = bundle
        return bundle

    def expected_decision(self, packet: Packet) -> tuple[Verdict, str, Optional[AclRule], Optional[PortBinding]]:
        return evaluate_policy(packet, dict(self.ports.items()), dict(self.acls.items()))

    def resource_report(self) -> dict[str, Any]:
        return {
            "tenants": self.tenants.report(),
            "datapaths": self.datapaths.report(),
            "port_bindings": self.ports.report(),
            "acl_rules": self.acls.report(),
            "revoked_objects": self.tombstones.report(),
            "bundle_history": self.bundle_history.report(),
        }
