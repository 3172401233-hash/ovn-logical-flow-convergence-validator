"""Deterministic OVN-like cluster engine with generation fencing and bounded state."""

from __future__ import annotations

import heapq
import random
from typing import Any, Optional

from .bounded import BoundedRing, BoundedTable
from .chassis import ChassisAgent
from .metrics import TrafficMeter
from .model import (
    RECOVERY_DEADLINE_MS,
    AclRule,
    ChassisState,
    ChassisStatus,
    Decision,
    FlowBundle,
    FlowRecord,
    Packet,
    PacketClass,
    PortBinding,
    ResourceLimits,
    UpdateKind,
    UpdateRecord,
    UpdateState,
    Violation,
    Verdict,
)
from .topology import NorthboundAuthority


class OvnCluster:
    def __init__(self, limits: Optional[ResourceLimits] = None, seed: int = 82594) -> None:
        self.limits = limits or ResourceLimits()
        self.seed = seed
        self.authority = NorthboundAuthority(self.limits)
        self.chassis_states = BoundedTable[str, ChassisState](
            "chassis_states", self.limits.max_chassis, self.limits.max_chassis_store_bytes
        )
        self.agents: dict[str, ChassisAgent] = {}
        self.flow_store = BoundedTable[str, FlowRecord](
            "logical_flows", self.limits.max_logical_flows, self.limits.max_flow_store_bytes
        )
        self.pending_updates = BoundedTable[str, UpdateRecord](
            "pending_update_records",
            self.limits.max_pending_updates,
            self.limits.max_update_store_bytes,
        )
        self.waiting_packets = BoundedTable[str, Packet](
            "waiting_packets",
            self.limits.max_waiting_packets,
            self.limits.max_waiting_packet_bytes,
        )
        self.events = BoundedRing[dict[str, Any]]("events", self.limits.max_events)
        self.violations = BoundedRing[Violation]("invariant_violations", self.limits.max_violations)
        self.meter = TrafficMeter(self.limits)

        self.scheduler: list[tuple[int, int, str, dict[str, Any]]] = []
        self._event_seq = 0
        self._packet_seq = 0
        self._update_seq = 0
        self.current_ms = 0
        self.partition_until: dict[str, int] = {}

        self.convergence_epoch: Optional[int] = None
        self.convergence_started_ms = 0
        self.convergence_samples: list[int] = []
        self.max_convergence_ms = 0

        self.updates_published = 0
        self.updates_applied = 0
        self.updates_duplicate = 0
        self.updates_rejected_stale = 0
        self.partial_flows_rejected = 0
        self.packets_queued = 0
        self.packets_immediate = 0
        self.waiting_drained = 0

    def log(
        self,
        event_type: str,
        message: str,
        now_ms: Optional[int] = None,
        details: Optional[dict[str, Any]] = None,
        **extra: Any,
    ) -> None:
        merged_details = dict(details or {})
        merged_details.update(extra)
        event = {
            "seq": len(self.events),
            "time_ms": self.current_ms if now_ms is None else now_ms,
            "type": event_type,
            "message": message,
            "details": merged_details,
        }
        self.events.append(event)

    def add_tenant(self, tenant_id: str, name: str) -> None:
        from .model import Tenant

        self.authority.add_tenant(Tenant(tenant_id=tenant_id, name=name))

    def add_datapath(self, datapath_id: str, tenant_id: str, name: str, cidr: str = "10.0.0.0/16") -> None:
        from .model import LogicalDatapath

        self.authority.add_datapath(
            LogicalDatapath(datapath_id=datapath_id, tenant_id=tenant_id, name=name, cidr=cidr)
        )

    def add_chassis(self, chassis_id: str, name: str, tunnel_ip: str, now_ms: int = 0) -> ChassisState:
        state = ChassisState(
            chassis_id=chassis_id,
            name=name,
            tunnel_ip=tunnel_ip,
            status=ChassisStatus.UP,
            created_ms=now_ms,
        )
        self.chassis_states.put(chassis_id, state)
        self.agents[chassis_id] = ChassisAgent(state, self.limits)
        self.log("chassis_added", f"{chassis_id} ({tunnel_ip}) joined", now_ms)
        return state

    def add_port(
        self,
        *,
        port_id: str,
        tenant_id: str,
        datapath_id: str,
        name: str,
        mac: str,
        address: str,
        chassis_id: str,
        now_ms: int = 0,
        incarnation: int = 1,
    ) -> PortBinding:
        chassis = self.chassis_states.require(chassis_id)
        binding = PortBinding(
            port_id=port_id,
            tenant_id=tenant_id,
            datapath_id=datapath_id,
            name=name,
            mac=mac,
            address=address,
            chassis_id=chassis_id,
            tunnel_ip=chassis.tunnel_ip,
            incarnation=incarnation,
            binding_epoch=1,
            updated_ms=now_ms,
        )
        self.authority.register_port(binding)
        self.log("port_added", f"{port_id} bound to {chassis_id} at {address}", now_ms)
        return binding

    def add_acl(self, rule: AclRule) -> AclRule:
        self.authority.upsert_acl(rule)
        self.log("acl_configured", f"{rule.acl_id} revision {rule.revision} {rule.action}", rule.updated_ms)
        return rule

    def schedule(self, at_ms: int, kind: str, payload: Optional[dict[str, Any]] = None) -> None:
        self._event_seq += 1
        heapq.heappush(self.scheduler, (max(0, int(at_ms)), self._event_seq, kind, payload or {}))

    def network_delay(self, target_chassis: str, sequence: int) -> int:
        rng = random.Random(f"{self.seed}:{target_chassis}:{sequence}")
        return 35 + rng.randint(0, 165)

    def advance_to(self, target_ms: int) -> None:
        while self.scheduler and self.scheduler[0][0] <= target_ms:
            at_ms, _seq, kind, payload = heapq.heappop(self.scheduler)
            self.current_ms = max(self.current_ms, at_ms)
            self._handle_event(kind, payload, at_ms)
            self._drain_waiting(None, at_ms)
            self._expire_waiting(at_ms)
        self.current_ms = max(self.current_ms, int(target_ms))

    def settle_convergence(self, now_ms: Optional[int] = None, timeout_ms: int = RECOVERY_DEADLINE_MS) -> bool:
        start = self.current_ms if now_ms is None else now_ms
        deadline = start + timeout_ms
        while self.convergence_epoch is not None:
            if not self.scheduler:
                break
            next_at = self.scheduler[0][0]
            if next_at > deadline:
                break
            self.advance_to(next_at)
        if self.convergence_epoch is not None:
            self.record_violation(
                "CONVERGENCE_DEADLINE_EXCEEDED",
                f"generation {self.convergence_epoch} did not converge within {timeout_ms} ms",
                self.current_ms,
                {"epoch": self.convergence_epoch, "started_ms": self.convergence_started_ms},
            )
            return False
        return True

    def run_until(self, target_ms: int) -> None:
        self.advance_to(target_ms)
        self._drain_waiting(None, target_ms)
        self._expire_waiting(target_ms)

    def is_partitioned(self, chassis_id: str, now_ms: int) -> bool:
        return self.partition_until.get(chassis_id, 0) > now_ms

    def partition_chassis(self, chassis_id: str, duration_ms: int, now_ms: int) -> None:
        self.partition_until[chassis_id] = now_ms + duration_ms
        state = self.chassis_states.require(chassis_id)
        state.status = ChassisStatus.CONTROL_PARTITIONED
        self.log(
            "control_partition_started",
            f"{chassis_id} control plane partitioned for {duration_ms} ms",
            now_ms,
            {"until_ms": now_ms + duration_ms},
        )
        self.schedule(now_ms + duration_ms, "heal_partition", {"chassis_id": chassis_id})

    def heal_partition(self, chassis_id: str, now_ms: int) -> None:
        self.partition_until[chassis_id] = 0
        state = self.chassis_states.get(chassis_id)
        if state is not None and state.status == ChassisStatus.CONTROL_PARTITIONED:
            state.status = ChassisStatus.UP
        self.log("control_partition_healed", f"{chassis_id} control channel recovered", now_ms)
        self._drain_waiting(chassis_id, now_ms)
        self._check_convergence(now_ms)

    def publish(self, now_ms: int, reason: str) -> FlowBundle:
        bundle = self.authority.publish(now_ms, reason, self.chassis_states)
        self.flow_store.replace_all({flow.uid(): flow for flow in bundle.flows})
        self.updates_published += 1
        self.convergence_epoch = bundle.epoch
        self.convergence_started_ms = now_ms
        self.log(
            "complete_generation_published",
            f"epoch {bundle.epoch} term {bundle.northd_term}: {reason}",
            now_ms,
            {"epoch": bundle.epoch, "digest": bundle.digest, "flows": len(bundle.flows)},
        )
        for chassis_id in self.chassis_states.keys():
            self._enqueue_bundle_update(chassis_id, bundle, now_ms)
        return bundle

    def restart_northd(self, now_ms: int, reason: str = "northd-restart") -> FlowBundle:
        term = self.authority.restart_northd(now_ms)
        self.log("northd_restart", f"northd term advanced to {term}", now_ms)
        return self.publish(now_ms, f"{reason}:term-{term}")

    def migrate_port(self, port_id: str, new_chassis_id: str, now_ms: int) -> tuple[PortBinding, FlowBundle]:
        chassis = self.chassis_states.require(new_chassis_id)
        binding = self.authority.migrate_port(port_id, chassis, now_ms)
        bundle = self.publish(now_ms, f"migrate-port:{port_id}->{new_chassis_id}")
        self.log(
            "port_migration_committed",
            f"{port_id} binding epoch {binding.binding_epoch} -> {new_chassis_id}",
            now_ms,
            {"port_id": port_id, "binding_epoch": binding.binding_epoch},
        )
        return binding, bundle

    def update_acl(self, rule: AclRule, now_ms: int) -> FlowBundle:
        rule.updated_ms = now_ms
        self.authority.upsert_acl(rule)
        return self.publish(now_ms, f"update-acl:{rule.acl_id}:r{rule.revision}")

    def revoke_acl(self, acl_id: str, now_ms: int, reason: str = "acl-revoked") -> FlowBundle:
        tombstone = self.authority.revoke_acl(acl_id, now_ms, reason)
        bundle = self.publish(now_ms, f"revoke-acl:{acl_id}")
        self.log("acl_revoked", f"{acl_id} revision {tombstone.generation} retired", now_ms)
        return bundle

    def revoke_port(self, port_id: str, now_ms: int, reason: str = "port-revoked") -> FlowBundle:
        tombstone = self.authority.revoke_port(port_id, now_ms, reason)
        bundle = self.publish(now_ms, f"revoke-port:{port_id}")
        self.log(
            "port_revoked",
            f"{port_id} incarnation {tombstone.generation} address {tombstone.address} retired",
            now_ms,
            {"address": tombstone.address, "tenant_id": tombstone.tenant_id},
        )
        return bundle

    def reuse_address(
        self,
        *,
        port_id: str,
        tenant_id: str,
        datapath_id: str,
        name: str,
        mac: str,
        address: str,
        chassis_id: str,
        now_ms: int,
    ) -> PortBinding:
        binding = self.add_port(
            port_id=port_id,
            tenant_id=tenant_id,
            datapath_id=datapath_id,
            name=name,
            mac=mac,
            address=address,
            chassis_id=chassis_id,
            now_ms=now_ms,
            incarnation=2,
        )
        self.publish(now_ms, f"address-reused:{address}->{port_id}")
        self.log(
            "address_reuse_committed",
            f"{address} assigned to new tenant {tenant_id} port {port_id}",
            now_ms,
            {"address": address, "new_tenant": tenant_id, "port_id": port_id},
        )
        return binding

    def _enqueue_bundle_update(self, chassis_id: str, bundle: FlowBundle, now_ms: int) -> UpdateRecord:
        self._update_seq += 1
        delay = self.network_delay(chassis_id, self._update_seq)
        record = UpdateRecord(
            update_id=f"upd-{self._update_seq:06d}",
            target_chassis=chassis_id,
            bundle_epoch=bundle.epoch,
            northd_term=bundle.northd_term,
            sequence=self._update_seq,
            created_ms=now_ms,
            deliver_at_ms=now_ms + delay,
            kind=UpdateKind.BUNDLE,
            bundle_digest=bundle.digest,
        )
        self.pending_updates.put(record.update_id, record)
        self.schedule(record.deliver_at_ms, "deliver_update", {"update_id": record.update_id})
        return record

    def inject_stale_bundle(
        self, epoch: int, target_chassis: str, now_ms: int, delay_ms: int = 250
    ) -> UpdateRecord:
        bundle = self.authority.bundle_history.require(f"bundle-{epoch}")
        self._update_seq += 1
        record = UpdateRecord(
            update_id=f"stale-bundle-{self._update_seq:06d}",
            target_chassis=target_chassis,
            bundle_epoch=bundle.epoch,
            northd_term=bundle.northd_term,
            sequence=self._update_seq,
            created_ms=now_ms,
            deliver_at_ms=now_ms + delay_ms,
            kind=UpdateKind.BUNDLE,
            bundle_digest=bundle.digest,
        )
        self.pending_updates.put(record.update_id, record)
        self.schedule(record.deliver_at_ms, "deliver_update", {"update_id": record.update_id})
        self.log(
            "stale_bundle_injected",
            f"old epoch {epoch} delayed toward {target_chassis}",
            now_ms,
            {"deliver_at_ms": record.deliver_at_ms},
        )
        return record

    def inject_stale_flow(self, flow: FlowRecord, target_chassis: str, now_ms: int, delay_ms: int = 200) -> UpdateRecord:
        self._update_seq += 1
        record = UpdateRecord(
            update_id=f"stale-flow-{self._update_seq:06d}",
            target_chassis=target_chassis,
            bundle_epoch=flow.bundle_epoch,
            northd_term=flow.northd_term,
            sequence=self._update_seq,
            created_ms=now_ms,
            deliver_at_ms=now_ms + delay_ms,
            kind=UpdateKind.STALE_FLOW,
            flow=flow,
        )
        self.pending_updates.put(record.update_id, record)
        self.schedule(record.deliver_at_ms, "deliver_update", {"update_id": record.update_id})
        self.log(
            "stale_flow_reinstall_injected",
            f"flow {flow.uid()} delayed toward {target_chassis}",
            now_ms,
            {"deliver_at_ms": record.deliver_at_ms},
        )
        return record

    def _handle_event(self, kind: str, payload: dict[str, Any], at_ms: int) -> None:
        if kind == "deliver_update":
            self._deliver_update(str(payload["update_id"]), at_ms)
        elif kind == "heal_partition":
            self.heal_partition(str(payload["chassis_id"]), at_ms)
        elif kind == "scheduled_drain":
            chassis_id = payload.get("chassis_id")
            self._drain_waiting(str(chassis_id) if chassis_id else None, at_ms)
        else:
            self.log("unknown_scheduler_event", f"ignored event {kind}", at_ms, payload=payload)

    def _deliver_update(self, update_id: str, now_ms: int) -> None:
        record = self.pending_updates.get(update_id)
        if record is None:
            return
        agent = self.agents[record.target_chassis]

        if self.is_partitioned(record.target_chassis, now_ms):
            record.attempts += 1
            heal_at = self.partition_until[record.target_chassis]
            retry_at = heal_at + 25 + (record.sequence % 45)
            record.deliver_at_ms = retry_at
            self.schedule(retry_at, "deliver_update", {"update_id": update_id})
            self.log(
                "update_deferred_until_partition_heals",
                f"{update_id} to {record.target_chassis} retries at {retry_at}",
                now_ms,
                {"update_id": update_id, "retry_at_ms": retry_at},
            )
            return

        if record.kind == UpdateKind.BUNDLE:
            bundle = self.authority.bundle_history.get(f"bundle-{record.bundle_epoch}")
            if bundle is None:
                self.record_violation(
                    "MISSING_BUNDLE_HISTORY",
                    f"update {update_id} references missing epoch {record.bundle_epoch}",
                    now_ms,
                )
                self.pending_updates.pop(update_id)
                return
            result = agent.apply_bundle(bundle, now_ms)
        else:
            assert record.flow is not None
            result = agent.apply_individual_flow(record.flow)

        if result.outcome == "applied":
            record.status = UpdateState.APPLIED
            self.updates_applied += 1
            self.pending_updates.pop(update_id)
            self.log(
                "update_applied",
                f"{update_id} installed epoch {result.bundle_epoch} on {record.target_chassis}",
                now_ms,
                {"outcome": result.outcome},
            )
        elif result.outcome == "duplicate":
            record.status = UpdateState.DUPLICATE
            self.updates_duplicate += 1
            self.pending_updates.pop(update_id)
            self.log("update_duplicate", f"{update_id} was already installed", now_ms)
        else:
            record.status = UpdateState.REJECTED_STALE
            record.last_error = result.reason
            self.updates_rejected_stale += 1
            if result.outcome == "rejected_partial_flow":
                self.partial_flows_rejected += 1
            self.pending_updates.pop(update_id)
            self.log(
                "dangerous_update_rejected",
                f"{update_id}: {result.reason}",
                now_ms,
                {
                    "update_id": update_id,
                    "target": record.target_chassis,
                    "offered_epoch": result.bundle_epoch,
                    "installed_epoch": agent.state.installed_epoch,
                    "outcome": result.outcome,
                },
            )

        self._drain_waiting(record.target_chassis, now_ms)
        self._check_convergence(now_ms)

    def _check_convergence(self, now_ms: int) -> None:
        if self.convergence_epoch is None or self.authority.current_bundle is None:
            return
        epoch = self.convergence_epoch
        bundle = self.authority.current_bundle
        if epoch != bundle.epoch:
            return
        for state in self.chassis_states.values():
            if state.installed_epoch < epoch or state.installed_digest != bundle.digest:
                return
        duration = max(0, now_ms - self.convergence_started_ms)
        self.convergence_samples.append(duration)
        self.max_convergence_ms = max(self.max_convergence_ms, duration)
        self.log(
            "cluster_generation_converged",
            f"all {len(self.chassis_states)} chassis installed epoch {epoch}",
            now_ms,
            {"epoch": epoch, "convergence_ms": duration},
        )
        self.convergence_epoch = None

    def next_packet_id(self, prefix: str = "pkt") -> str:
        self._packet_seq += 1
        return f"{prefix}-{self._packet_seq:08d}"

    def build_packet(
        self,
        *,
        packet_id: Optional[str] = None,
        tenant_id: str,
        datapath_id: str,
        ingress_chassis_id: str,
        src_port_id: str,
        src_address: str,
        dst_address: str,
        dst_mac: str,
        protocol: str = "tcp",
        dst_port: Optional[int] = None,
        sent_ms: int,
        packet_class: PacketClass = PacketClass.EAST_WEST,
        deadline_ms: Optional[int] = None,
    ) -> Packet:
        packet = Packet(
            packet_id=packet_id or self.next_packet_id(),
            tenant_id=tenant_id,
            datapath_id=datapath_id,
            ingress_chassis_id=ingress_chassis_id,
            src_port_id=src_port_id,
            src_address=src_address,
            dst_address=dst_address,
            dst_mac=dst_mac,
            protocol=protocol,
            dst_port=dst_port,
            sent_ms=sent_ms,
            deadline_ms=deadline_ms or sent_ms + RECOVERY_DEADLINE_MS,
            packet_class=packet_class,
            expected_verdict=Verdict.ALLOW,
        )
        verdict, _reason, acl, binding = self.authority.expected_decision(packet)
        packet.expected_verdict = verdict
        if acl is not None:
            packet.expected_acl_id = acl.acl_id
        if binding is not None:
            packet.expected_port_id = binding.port_id
            packet.expected_chassis_id = binding.chassis_id
        return packet

    def send_packet(self, packet: Packet, now_ms: Optional[int] = None):
        now = packet.sent_ms if now_ms is None else now_ms
        self.meter.begin(packet)
        agent = self.agents[packet.ingress_chassis_id]
        if agent.state.installed_epoch < self.authority.epoch:
            self.waiting_packets.put(packet.packet_id, packet)
            self.packets_queued += 1
            self.meter.note_pending(len(self.waiting_packets))

            return Decision(
                verdict=Verdict.PENDING,
                reason="packet held behind atomic generation convergence",
                path=[packet.ingress_chassis_id],
            )
        decision = agent.evaluate(packet)
        self.packets_immediate += 1
        self.meter.record(packet, decision, now, agent.state.installed_epoch)
        return decision

    def _drain_waiting(self, chassis_id: Optional[str], now_ms: int) -> None:
        if len(self.waiting_packets) == 0:
            return
        for packet_id in list(self.waiting_packets.keys()):
            packet = self.waiting_packets.get(packet_id)
            if packet is None:
                continue
            if chassis_id is not None and packet.ingress_chassis_id != chassis_id:
                continue
            agent = self.agents[packet.ingress_chassis_id]
            if agent.state.installed_epoch < self.authority.epoch:
                continue
            self.waiting_packets.pop(packet_id)
            decision = agent.evaluate(packet)
            self.waiting_drained += 1
            self.meter.record(packet, decision, now_ms, agent.state.installed_epoch)
        self.meter.note_pending(len(self.waiting_packets))

    def _expire_waiting(self, now_ms: int) -> None:
        for packet_id, packet in list(self.waiting_packets.items()):
            if now_ms <= packet.deadline_ms:
                continue
            agent = self.agents[packet.ingress_chassis_id]
            self.waiting_packets.pop(packet_id)
            self.meter.record_timeout(packet, now_ms, agent.state.installed_epoch)
            self.record_violation(
                "PACKET_CONVERGENCE_TIMEOUT",
                f"packet {packet.packet_id} exceeded deadline",
                now_ms,
                {"packet_id": packet.packet_id},
            )

    def record_violation(self, code: str, message: str, now_ms: int, details: Optional[dict[str, Any]] = None) -> None:
        self.violations.append(Violation(code=code, message=message, now_ms=now_ms, details=details or {}))
        self.log("invariant_violation", message, now_ms, code=code, details=details or {})

    def allowed_probe_specs(self) -> list[tuple[AclRule, PortBinding, PortBinding]]:
        specs: list[tuple[AclRule, PortBinding, PortBinding]] = []
        ports = dict(self.authority.ports.items())
        for rule in sorted(self.authority.acls.values(), key=lambda item: (-item.priority, item.acl_id)):
            if rule.action != "allow" or not rule.enabled or not rule.src_address or not rule.dst_address:
                continue
            sources = [
                binding
                for binding in ports.values()
                if binding.tenant_id == rule.tenant_id
                and binding.datapath_id == rule.datapath_id
                and binding.address == rule.src_address
            ]
            destinations = [
                binding
                for binding in ports.values()
                if binding.tenant_id == rule.tenant_id
                and binding.datapath_id == rule.datapath_id
                and binding.address == rule.dst_address
            ]
            if sources and destinations:
                specs.append((rule, sorted(sources, key=lambda item: item.port_id)[0], sorted(destinations, key=lambda item: item.port_id)[0]))
        return specs

    def run_allowed_traffic(self, count: int, now_ms: int, seed: Optional[int] = None, prefix: str = "ew") -> int:
        specs = self.allowed_probe_specs()
        if not specs:
            raise RuntimeError("no allowed ACL/port probe pairs are available")
        rng = random.Random(self.seed if seed is None else seed)
        sent = 0
        for index in range(count):
            rule, source, destination = specs[index % len(specs)]
            tenant_class = PacketClass.UNAFFECTED if rule.tenant_id == "t-c" else PacketClass.EAST_WEST
            packet = self.build_packet(
                packet_id=f"{prefix}-{now_ms}-{index:07d}-{rng.randrange(1_000_000):06d}",
                tenant_id=rule.tenant_id,
                datapath_id=rule.datapath_id,
                ingress_chassis_id=source.chassis_id,
                src_port_id=source.port_id,
                src_address=source.address,
                dst_address=destination.address,
                dst_mac=destination.mac,
                protocol=rule.protocol,
                dst_port=rule.dst_port,
                sent_ms=now_ms,
                packet_class=tenant_class,
            )
            self.send_packet(packet, now_ms)
            sent += 1
        return sent

    def resource_report(self) -> dict[str, Any]:
        return {
            "authority": self.authority.resource_report(),
            "chassis_states": self.chassis_states.report(),
            "logical_flows": self.flow_store.report(),
            "pending_update_records": self.pending_updates.report(),
            "waiting_packets": self.waiting_packets.report(),
            "events_ring": self.events.report(),
            "violations_ring": self.violations.report(),
            "chassis_flow_tables": {
                chassis_id: agent.flow_table.report() for chassis_id, agent in sorted(self.agents.items())
            },
            "counters": {
                "updates_published": self.updates_published,
                "updates_applied": self.updates_applied,
                "updates_duplicate": self.updates_duplicate,
                "updates_rejected_stale": self.updates_rejected_stale,
                "partial_flows_rejected": self.partial_flows_rejected,
                "packets_queued": self.packets_queued,
                "packets_immediate": self.packets_immediate,
                "waiting_drained": self.waiting_drained,
                "max_convergence_ms": self.max_convergence_ms,
                "convergence_samples": list(self.convergence_samples),
            },
        }
