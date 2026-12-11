"""Domain model and explicit resource limits for the OVN convergence validator."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

SCHEMA_VERSION = "ovn-logical-flow-convergence-validator/v1"
RECOVERY_DEADLINE_MS = 3000
EAST_WEST_SUCCESS_THRESHOLD = 0.999


class OvnValidatorError(Exception):
    """Base class for validator failures."""


class MemoryLimitError(OvnValidatorError):
    """Raised when a bounded container reaches its item or byte limit."""

    def __init__(self, resource: str, limit: int, current: int, details: Optional[dict[str, Any]] = None):
        super().__init__(f"{resource} limit exceeded: {current} > {limit}")
        self.resource = resource
        self.limit = limit
        self.current = current
        self.details = details or {}


class GenerationFenceError(OvnValidatorError):
    """Raised when an update would overwrite a newer complete generation."""


class InvariantViolation(OvnValidatorError):
    """Raised when the safe cluster violates a core convergence invariant."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def stable_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()[:24]


def record_size(value: Any) -> int:
    """Deterministic model-side byte estimate used by bounded containers."""
    if isinstance(value, str):
        return len(value.encode("utf-8")) + 48
    if isinstance(value, (bytes, bytearray)):
        return len(value) + 48
    if dataclasses.is_dataclass(value):
        return record_size(dataclasses.asdict(value))
    if isinstance(value, dict):
        return 64 + sum(record_size(key) + record_size(item) for key, item in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return 64 + sum(record_size(item) for item in value)
    return 64


class ChassisStatus(str, Enum):
    UP = "up"
    CONTROL_PARTITIONED = "control_partitioned"
    DOWN = "down"


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    PENDING = "pending"


class PacketClass(str, Enum):
    EAST_WEST = "east_west"
    UNAFFECTED = "unaffected_tenant"
    REVOKED_ACL = "revoked_acl"
    REVOKED_PORT = "revoked_port"
    ADDRESS_REUSE = "address_reuse"


class UpdateKind(str, Enum):
    BUNDLE = "bundle"
    STALE_FLOW = "stale_flow"


class UpdateState(str, Enum):
    QUEUED = "queued"
    APPLIED = "applied"
    DUPLICATE = "duplicate"
    REJECTED_STALE = "rejected_stale"
    EXPIRED = "expired"


@dataclass(frozen=True)
class ResourceLimits:
    max_tenants: int = 16
    max_datapaths: int = 32
    max_logical_flows: int = 2048
    max_flow_rows_per_chassis: int = 512
    max_port_bindings: int = 256
    max_acl_rules: int = 256
    max_chassis: int = 32
    max_pending_updates: int = 128
    max_waiting_packets: int = 1024
    max_tombstones: int = 256
    max_bundle_history: int = 32
    max_events: int = 20000
    max_violations: int = 1024
    max_probe_samples: int = 256
    max_flow_store_bytes: int = 512_000
    max_chassis_flow_bytes: int = 256_000
    max_port_store_bytes: int = 96_000
    max_acl_store_bytes: int = 128_000
    max_chassis_store_bytes: int = 32_000
    max_update_store_bytes: int = 512_000
    max_waiting_packet_bytes: int = 4_194_304
    max_tombstone_store_bytes: int = 96_000
    max_bundle_history_bytes: int = 2_000_000
    max_tenant_store_bytes: int = 16_000
    max_datapath_store_bytes: int = 32_000


@dataclass
class Tenant:
    tenant_id: str
    name: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class LogicalDatapath:
    datapath_id: str
    tenant_id: str
    name: str
    cidr: str = "10.0.0.0/16"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class PortBinding:
    port_id: str
    tenant_id: str
    datapath_id: str
    name: str
    mac: str
    address: str
    chassis_id: str
    tunnel_ip: str
    incarnation: int = 1
    binding_epoch: int = 1
    status: str = "active"
    updated_ms: int = 0

    def address_key(self) -> tuple[str, str, str]:
        return self.datapath_id, self.tenant_id, self.address

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class AclRule:
    acl_id: str
    tenant_id: str
    datapath_id: str
    direction: str
    priority: int
    action: str
    protocol: str = "tcp"
    src_address: Optional[str] = None
    dst_address: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    revision: int = 1
    enabled: bool = True
    updated_ms: int = 0
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class ChassisState:
    chassis_id: str
    name: str
    tunnel_ip: str
    status: ChassisStatus = ChassisStatus.UP
    created_ms: int = 0
    installed_epoch: int = 0
    installed_digest: Optional[str] = None
    installed_at_ms: Optional[int] = None
    installed_northd_term: int = 0
    flow_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        result = dataclasses.asdict(self)
        result["status"] = self.status.value
        return result


@dataclass(frozen=True)
class FlowRecord:
    flow_id: str
    bundle_epoch: int
    northd_term: int
    pipeline: str
    table_id: int
    priority: int
    match: dict[str, Any]
    action: str
    tenant_id: str
    datapath_id: str
    acl_id: Optional[str] = None
    acl_revision: Optional[int] = None
    port_id: Optional[str] = None
    object_generation: Optional[int] = None
    target: Optional[dict[str, Any]] = None

    def uid(self) -> str:
        return f"{self.bundle_epoch}:{self.flow_id}"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class FlowBundle:
    epoch: int
    northd_term: int
    created_ms: int
    reason: str
    flows: list[FlowRecord]
    port_count: int
    acl_count: int
    chassis_count: int
    digest: str

    def to_summary(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "northd_term": self.northd_term,
            "created_ms": self.created_ms,
            "reason": self.reason,
            "flow_count": len(self.flows),
            "port_count": self.port_count,
            "acl_count": self.acl_count,
            "chassis_count": self.chassis_count,
            "digest": self.digest,
        }


@dataclass
class UpdateRecord:
    update_id: str
    target_chassis: str
    bundle_epoch: int
    northd_term: int
    sequence: int
    created_ms: int
    deliver_at_ms: int
    kind: UpdateKind = UpdateKind.BUNDLE
    bundle_digest: Optional[str] = None
    flow: Optional[FlowRecord] = None
    status: UpdateState = UpdateState.QUEUED
    attempts: int = 0
    last_error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "update_id": self.update_id,
            "target_chassis": self.target_chassis,
            "bundle_epoch": self.bundle_epoch,
            "northd_term": self.northd_term,
            "sequence": self.sequence,
            "created_ms": self.created_ms,
            "deliver_at_ms": self.deliver_at_ms,
            "kind": self.kind.value,
            "bundle_digest": self.bundle_digest,
            "status": self.status.value,
            "attempts": self.attempts,
            "last_error": self.last_error,
            "flow_id": self.flow.uid() if self.flow is not None else None,
        }


@dataclass
class Packet:
    packet_id: str
    tenant_id: str
    datapath_id: str
    ingress_chassis_id: str
    src_port_id: str
    src_address: str
    dst_address: str
    dst_mac: str
    protocol: str
    dst_port: Optional[int]
    sent_ms: int
    deadline_ms: int
    packet_class: PacketClass
    expected_verdict: Verdict
    expected_port_id: Optional[str] = None
    expected_chassis_id: Optional[str] = None
    expected_acl_id: Optional[str] = None
    direction: str = "ingress"
    src_port: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        result = dataclasses.asdict(self)
        result["packet_class"] = self.packet_class.value
        result["expected_verdict"] = self.expected_verdict.value
        return result


@dataclass
class Decision:
    verdict: Verdict
    reason: str
    flow_uid: Optional[str] = None
    pipeline_steps: int = 0
    acl_id: Optional[str] = None
    acl_revision: Optional[int] = None
    port_id: Optional[str] = None
    binding_epoch: Optional[int] = None
    egress_chassis_id: Optional[str] = None
    tunnel_ip: Optional[str] = None
    endpoint_address: Optional[str] = None
    tenant_id: Optional[str] = None
    datapath_id: Optional[str] = None
    path: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        result = dataclasses.asdict(self)
        result["verdict"] = self.verdict.value
        return result


@dataclass
class ProbeResult:
    packet_id: str
    packet_class: str
    tenant_id: str
    ingress_chassis_id: str
    sent_ms: int
    processed_ms: int
    installed_epoch: int
    verdict: str
    reason: str
    correct: bool
    error_class: Optional[str]
    expected_verdict: str
    expected_port_id: Optional[str]
    actual_port_id: Optional[str]
    expected_chassis_id: Optional[str]
    actual_chassis_id: Optional[str]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Tombstone:
    kind: str
    object_id: str
    generation: int
    tenant_id: str
    datapath_id: str
    address: Optional[str]
    chassis_id: Optional[str]
    revoked_ms: int
    reason: str

    def key(self) -> str:
        return f"{self.kind}:{self.object_id}:{self.generation}"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Violation:
    code: str
    message: str
    now_ms: int
    severity: str = "error"
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)
