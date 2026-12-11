"""Chassis-local atomic generation installation and flow evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .bounded import BoundedTable
from .model import ChassisState, Decision, FlowBundle, FlowRecord, Packet, ResourceLimits, Verdict
from .topology import match_packet


@dataclass(frozen=True)
class ApplyResult:
    accepted: bool
    outcome: str
    reason: str
    bundle_epoch: int


class ChassisAgent:
    """One chassis with exactly one installed complete flow generation."""

    def __init__(self, state: ChassisState, limits: ResourceLimits) -> None:
        self.state = state
        self.limits = limits
        self.flow_table = BoundedTable[str, FlowRecord](
            f"chassis_flows:{state.chassis_id}",
            limits.max_flow_rows_per_chassis,
            limits.max_chassis_flow_bytes,
        )
        self.installed_bundle: Optional[FlowBundle] = None

    def apply_bundle(self, bundle: FlowBundle, now_ms: int) -> ApplyResult:
        current_epoch = self.state.installed_epoch
        if bundle.epoch < current_epoch:
            return ApplyResult(
                accepted=False,
                outcome="rejected_stale",
                reason=f"bundle epoch {bundle.epoch} is older than installed {current_epoch}",
                bundle_epoch=bundle.epoch,
            )
        if bundle.epoch == current_epoch:
            if self.state.installed_digest != bundle.digest:
                raise RuntimeError(
                    f"epoch {bundle.epoch} digest conflict on chassis {self.state.chassis_id}"
                )
            return ApplyResult(
                accepted=True,
                outcome="duplicate",
                reason="same complete generation already installed",
                bundle_epoch=bundle.epoch,
            )

        flow_values = {flow.uid(): flow for flow in bundle.flows}
        self.flow_table.replace_all(flow_values)
        self.installed_bundle = bundle
        self.state.installed_epoch = bundle.epoch
        self.state.installed_digest = bundle.digest
        self.state.installed_at_ms = now_ms
        self.state.installed_northd_term = bundle.northd_term
        self.state.flow_count = len(bundle.flows)
        return ApplyResult(
            accepted=True,
            outcome="applied",
            reason=f"atomic complete generation {bundle.epoch}",
            bundle_epoch=bundle.epoch,
        )

    def apply_individual_flow(self, flow: FlowRecord) -> ApplyResult:
        if flow.bundle_epoch <= self.state.installed_epoch:
            return ApplyResult(
                accepted=False,
                outcome="rejected_stale_flow",
                reason=(
                    f"old flow generation {flow.bundle_epoch} cannot overwrite "
                    f"installed {self.state.installed_epoch}"
                ),
                bundle_epoch=flow.bundle_epoch,
            )
        return ApplyResult(
            accepted=False,
            outcome="rejected_partial_flow",
            reason="individual logical-flow installs are not an atomic complete generation",
            bundle_epoch=flow.bundle_epoch,
        )

    def evaluate(self, packet: Packet) -> Decision:
        bundle = self.installed_bundle
        if bundle is None:
            return Decision(
                verdict=Verdict.DENY,
                reason="chassis has no installed complete flow generation",
                pipeline_steps=0,
                path=[packet.ingress_chassis_id],
            )

        steps = 0
        for pipeline in ("acl", "l2"):
            for flow in bundle.flows:
                if flow.pipeline != pipeline:
                    continue
                if not match_packet(flow.match, packet):
                    continue
                steps += 1
                if flow.action == "acl_deny":
                    return Decision(
                        verdict=Verdict.DENY,
                        reason=f"ACL flow {flow.flow_id} denies",
                        flow_uid=flow.uid(),
                        pipeline_steps=steps,
                        acl_id=flow.acl_id,
                        acl_revision=flow.acl_revision,
                        path=[packet.ingress_chassis_id],
                    )
                if flow.action == "acl_pass":
                    break
                if flow.action == "forward":
                    target = flow.target or {}
                    egress = str(target.get("chassis_id", ""))
                    return Decision(
                        verdict=Verdict.ALLOW,
                        reason=f"logical forwarding flow {flow.flow_id}",
                        flow_uid=flow.uid(),
                        pipeline_steps=steps,
                        acl_id=flow.acl_id,
                        acl_revision=flow.acl_revision,
                        port_id=flow.port_id,
                        binding_epoch=flow.object_generation,
                        egress_chassis_id=egress,
                        tunnel_ip=target.get("tunnel_ip"),
                        endpoint_address=target.get("address"),
                        tenant_id=flow.tenant_id,
                        datapath_id=flow.datapath_id,
                        path=[packet.ingress_chassis_id, egress],
                    )
                if flow.action == "drop":
                    return Decision(
                        verdict=Verdict.DENY,
                        reason=f"terminal drop flow {flow.flow_id}",
                        flow_uid=flow.uid(),
                        pipeline_steps=steps,
                        path=[packet.ingress_chassis_id],
                    )
        return Decision(
            verdict=Verdict.DENY,
            reason="no terminal logical flow matched",
            pipeline_steps=steps,
            path=[packet.ingress_chassis_id],
        )

    def resource_report(self) -> dict[str, object]:
        return {
            "chassis": self.state.to_dict(),
            "flow_table": self.flow_table.report(),
        }
