"""Deterministic OVN logical-flow generation convergence validator."""

from __future__ import annotations

from .acceptance import run_validation
from .campaign import run_chaos
from .cluster import OvnCluster
from .model import (
    EAST_WEST_SUCCESS_THRESHOLD,
    RECOVERY_DEADLINE_MS,
    ResourceLimits,
    SCHEMA_VERSION,
)
from .scenario import run_narrative
from .verifier import audit_cluster

__version__ = "1.0.0"
__all__ = [
    "OvnCluster",
    "ResourceLimits",
    "RECOVERY_DEADLINE_MS",
    "EAST_WEST_SUCCESS_THRESHOLD",
    "SCHEMA_VERSION",
    "run_narrative",
    "run_chaos",
    "run_validation",
    "audit_cluster",
]
