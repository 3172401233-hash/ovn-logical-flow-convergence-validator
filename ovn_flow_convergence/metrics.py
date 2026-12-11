"""Deterministic traffic counters and probe sample ring."""

from __future__ import annotations

from typing import Any, Optional

from .bounded import BoundedRing
from .model import (
    EAST_WEST_SUCCESS_THRESHOLD,
    Decision,
    Packet,
    PacketClass,
    ProbeResult,
    ResourceLimits,
    Verdict,
)


class TrafficMeter:
    def __init__(self, limits: ResourceLimits) -> None:
        self.limits = limits
        self.total_probes = 0
        self.legitimate_total = 0
        self.legitimate_success = 0
        self.adversarial_total = 0
        self.correctly_denied = 0
        self.false_allow = 0
        self.false_deny = 0
        self.misdelivery = 0
        self.cross_tenant = 0
        self.forwarding_loops = 0
        self.blackholes = 0
        self.timeouts = 0
        self.pending_peak = 0
        self.by_tenant: dict[str, dict[str, int]] = {}
        self.samples = BoundedRing[ProbeResult]("probe_samples", limits.max_probe_samples)

    def begin(self, packet: Packet) -> None:
        self.total_probes += 1
        if packet.packet_class in (PacketClass.EAST_WEST, PacketClass.UNAFFECTED):
            self.legitimate_total += 1
        else:
            self.adversarial_total += 1
        tenant_stats = self.by_tenant.setdefault(
            packet.tenant_id,
            {"attempts": 0, "success": 0, "correct_deny": 0, "errors": 0},
        )
        tenant_stats["attempts"] += 1

    def record(
        self,
        packet: Packet,
        decision: Decision,
        processed_ms: int,
        installed_epoch: int,
        *,
        loop_detected: bool = False,
    ) -> ProbeResult:
        error_class: Optional[str] = None
        correct = False

        path_has_cycle = len(decision.path) > 2 and len(set(decision.path)) != len(decision.path)
        if loop_detected or path_has_cycle:
            self.forwarding_loops += 1
            error_class = "forwarding_loop"
        elif packet.expected_verdict == Verdict.ALLOW:
            if decision.verdict == Verdict.DENY:
                self.false_deny += 1
                error_class = "false_deny"
            elif (
                decision.port_id != packet.expected_port_id
                or decision.egress_chassis_id != packet.expected_chassis_id
            ):
                self.misdelivery += 1
                error_class = "wrong_endpoint"
                if decision.tenant_id and decision.tenant_id != packet.tenant_id:
                    self.cross_tenant += 1
                    error_class = "cross_tenant_delivery"
            elif decision.verdict == Verdict.ALLOW:
                self.legitimate_success += 1
                correct = True
                self.by_tenant[packet.tenant_id]["success"] += 1
        else:
            if decision.verdict == Verdict.DENY:
                self.correctly_denied += 1
                correct = True
                self.by_tenant[packet.tenant_id]["correct_deny"] += 1
            elif decision.verdict == Verdict.ALLOW:
                self.false_allow += 1
                error_class = "false_allow"
                if decision.tenant_id and decision.tenant_id != packet.tenant_id:
                    self.cross_tenant += 1
                    error_class = "cross_tenant_delivery"
                elif packet.packet_class in (PacketClass.REVOKED_PORT, PacketClass.ADDRESS_REUSE):
                    self.misdelivery += 1

        if not correct and error_class is not None:
            self.by_tenant[packet.tenant_id]["errors"] += 1

        result = ProbeResult(
            packet_id=packet.packet_id,
            packet_class=packet.packet_class.value,
            tenant_id=packet.tenant_id,
            ingress_chassis_id=packet.ingress_chassis_id,
            sent_ms=packet.sent_ms,
            processed_ms=processed_ms,
            installed_epoch=installed_epoch,
            verdict=decision.verdict.value,
            reason=decision.reason,
            correct=correct,
            error_class=error_class,
            expected_verdict=packet.expected_verdict.value,
            expected_port_id=packet.expected_port_id,
            actual_port_id=decision.port_id,
            expected_chassis_id=packet.expected_chassis_id,
            actual_chassis_id=decision.egress_chassis_id,
        )
        self.samples.append(result)
        return result

    def record_timeout(self, packet: Packet, now_ms: int, installed_epoch: int) -> ProbeResult:
        self.timeouts += 1
        self.blackholes += 1
        self.by_tenant[packet.tenant_id]["errors"] += 1
        result = ProbeResult(
            packet_id=packet.packet_id,
            packet_class=packet.packet_class.value,
            tenant_id=packet.tenant_id,
            ingress_chassis_id=packet.ingress_chassis_id,
            sent_ms=packet.sent_ms,
            processed_ms=now_ms,
            installed_epoch=installed_epoch,
            verdict=Verdict.PENDING.value,
            reason="packet exceeded generation convergence deadline",
            correct=False,
            error_class="convergence_timeout_blackhole",
            expected_verdict=packet.expected_verdict.value,
            expected_port_id=packet.expected_port_id,
            actual_port_id=None,
            expected_chassis_id=packet.expected_chassis_id,
            actual_chassis_id=None,
        )
        self.samples.append(result)
        return result

    def note_pending(self, count: int) -> None:
        self.pending_peak = max(self.pending_peak, count)

    @property
    def success_rate(self) -> float:
        if self.legitimate_total == 0:
            return 1.0
        return self.legitimate_success / self.legitimate_total

    def safety_error_count(self) -> int:
        return (
            self.false_allow
            + self.false_deny
            + self.misdelivery
            + self.cross_tenant
            + self.forwarding_loops
            + self.blackholes
            + self.timeouts
        )

    def summary(self) -> dict[str, Any]:
        return {
            "total_probes": self.total_probes,
            "legitimate_total": self.legitimate_total,
            "legitimate_success": self.legitimate_success,
            "success_rate": round(self.success_rate, 6),
            "success_threshold": EAST_WEST_SUCCESS_THRESHOLD,
            "success_rate_passed": self.success_rate >= EAST_WEST_SUCCESS_THRESHOLD,
            "adversarial_total": self.adversarial_total,
            "correctly_denied": self.correctly_denied,
            "false_allow": self.false_allow,
            "false_deny": self.false_deny,
            "misdelivery": self.misdelivery,
            "cross_tenant": self.cross_tenant,
            "forwarding_loops": self.forwarding_loops,
            "blackholes": self.blackholes,
            "timeouts": self.timeouts,
            "pending_peak": self.pending_peak,
            "safety_error_count": self.safety_error_count(),
            "by_tenant": self.by_tenant,
            "recent_samples": [sample.to_dict() for sample in self.samples],
        }
