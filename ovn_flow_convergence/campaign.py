"""Seeded chaos campaigns that interleave faults and traffic."""

from __future__ import annotations

import random
from typing import Any
from dataclasses import replace

from .scenario import build_scripted_cluster
from .model import AclRule, RECOVERY_DEADLINE_MS
from .verifier import audit_cluster


def run_chaos(seed: int = 82594, steps: int = 40) -> dict[str, Any]:
    rng = random.Random(seed * 7919 + 104729)
    cluster = build_scripted_cluster(seed)
    cluster.publish(0, "chaos-initial-topology")
    cluster.settle_convergence(0)

    action_counts: dict[str, int] = {}
    history: list[dict[str, Any]] = []
    chaos_acl_ids: list[str] = []
    reuse_done = False
    now_ms = 500

    def record(step: int, action: str, time_ms: int, **details: Any) -> None:
        action_counts[action] = action_counts.get(action, 0) + 1
        history.append({"step": step, "action": action, "time_ms": time_ms, "details": details})

    for step in range(steps):
        now_ms = max(now_ms + rng.randint(90, 260), cluster.current_ms + rng.randint(20, 80))
        choices = [
            "restart",
            "migrate",
            "acl_update",
            "acl_add",
            "acl_revoke",
            "partitioned_mutation",
            "stale_attack",
            "traffic_burst",
            "address_reuse",
        ]
        action = rng.choice(choices)
        converged = True

        if action == "restart":
            cluster.restart_northd(now_ms, f"chaos-restart-{step}")
            converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
            record(step, action, now_ms, converged=converged, epoch=cluster.authority.epoch)

        elif action == "migrate":
            port_ids = sorted(cluster.authority.ports.keys())
            port_id = rng.choice(port_ids)
            target = rng.choice([chassis_id for chassis_id in cluster.chassis_states.keys()])
            binding, bundle = cluster.migrate_port(port_id, target, now_ms)
            converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
            record(
                step,
                action,
                now_ms,
                port_id=port_id,
                target=target,
                binding_epoch=binding.binding_epoch,
                converged=converged,
            )

        elif action == "acl_update":
            acl_id = rng.choice(sorted(cluster.authority.acls.keys()))
            old_rule = cluster.authority.acls.require(acl_id)
            next_port = old_rule.dst_port
            if old_rule.protocol == "tcp" and old_rule.dst_port is not None:
                next_port = 8080 if old_rule.dst_port != 8080 else 9090
            rule = replace(
                old_rule,
                revision=old_rule.revision + 1,
                updated_ms=now_ms,
                dst_port=next_port,
            )
            bundle = cluster.update_acl(rule, now_ms)
            converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
            record(step, action, now_ms, acl_id=acl_id, revision=rule.revision, dst_port=rule.dst_port, converged=converged)

        elif action == "acl_add":
            specs = cluster.allowed_probe_specs()
            if not specs:
                action = "traffic_burst"
            else:
                _rule, source, destination = rng.choice(specs)
                acl_id = f"acl-chaos-{seed}-{step:03d}"
                rule = AclRule(
                    acl_id=acl_id,
                    tenant_id=destination.tenant_id,
                    datapath_id=destination.datapath_id,
                    direction="ingress",
                    priority=150 + step % 50,
                    action="allow",
                    protocol=_rule.protocol,
                    src_address=source.address,
                    dst_address=destination.address,
                    dst_port=_rule.dst_port,
                    revision=1,
                    updated_ms=now_ms,
                    description="deterministic chaos ACL",
                )
                cluster.add_acl(rule)
                cluster.publish(now_ms, f"chaos-add-acl:{acl_id}")
                chaos_acl_ids.append(acl_id)
                converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
                record(step, action, now_ms, acl_id=acl_id, converged=converged)

        elif action == "acl_revoke":
            if not chaos_acl_ids:
                action = "traffic_burst"
            else:
                acl_id = chaos_acl_ids.pop(rng.randrange(len(chaos_acl_ids)))
                cluster.revoke_acl(acl_id, now_ms, f"chaos-revoke-{step}")
                converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
                record(step, action, now_ms, acl_id=acl_id, converged=converged)

        elif action == "partitioned_mutation":
            chassis_id = f"ch-{rng.randint(1, 4)}"
            duration = rng.randint(500, 1400)
            cluster.partition_chassis(chassis_id, duration, now_ms)
            mutation = rng.choice(["restart", "migrate", "acl_update"])
            if mutation == "restart":
                cluster.restart_northd(now_ms, f"chaos-partition-restart-{step}")
            elif mutation == "migrate":
                port_id = rng.choice(sorted(cluster.authority.ports.keys()))
                target = rng.choice(sorted(cluster.chassis_states.keys()))
                cluster.migrate_port(port_id, target, now_ms)
            else:
                acl_id = rng.choice(sorted(cluster.authority.acls.keys()))
                old_rule = cluster.authority.acls.require(acl_id)
                rule = replace(old_rule, revision=old_rule.revision + 1, updated_ms=now_ms)
                cluster.update_acl(rule, now_ms)
            cluster.run_allowed_traffic(rng.randint(20, 80), now_ms, seed=seed + step, prefix=f"chaos-part-{step}")
            converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
            record(
                step,
                action,
                now_ms,
                chassis=chassis_id,
                duration_ms=duration,
                mutation=mutation,
                converged=converged,
                max_convergence_ms=cluster.max_convergence_ms,
            )

        elif action == "stale_attack":
            history_keys = sorted(cluster.authority.bundle_history.keys())
            if history_keys:
                key = rng.choice(history_keys)
                epoch = int(key.removeprefix("bundle-"))
                target = f"ch-{rng.randint(1, 4)}"
                if rng.random() < 0.65:
                    cluster.inject_stale_bundle(epoch, target, now_ms, delay_ms=rng.randint(20, 180))
                else:
                    bundle = cluster.authority.bundle_history.require(key)
                    flow = rng.choice(bundle.flows)
                    cluster.inject_stale_flow(flow, target, now_ms, delay_ms=rng.randint(20, 180))
            cluster.run_until(now_ms + 500)
            record(step, action, now_ms, epoch=cluster.authority.epoch)

        elif action == "address_reuse":
            if reuse_done or "lp-a-legacy" not in cluster.authority.ports:
                action = "traffic_burst"
            else:
                cluster.revoke_port("lp-a-legacy", now_ms, f"chaos-reuse-revoke-{step}")
                reuse_acl_id = f"acl-chaos-reuse-{seed}-{step}"
                cluster.add_acl(
                    AclRule(
                        acl_id=reuse_acl_id,
                        tenant_id="t-b",
                        datapath_id="ls-east",
                        direction="ingress",
                        priority=180,
                        action="allow",
                        protocol="tcp",
                        src_address="10.0.3.11",
                        dst_address="10.0.2.20",
                        dst_port=80,
                        revision=1,
                        updated_ms=now_ms,
                    )
                )
                cluster.reuse_address(
                    port_id=f"lp-b-chaos-reuse-{step}",
                    tenant_id="t-b",
                    datapath_id="ls-east",
                    name="chaos-reuse",
                    mac=f"02:00:00:{step:02x}:{rng.randint(0, 255):02x}:99",
                    address="10.0.2.20",
                    chassis_id="ch-3",
                    now_ms=now_ms,
                )
                reuse_done = True
                converged = cluster.settle_convergence(now_ms, RECOVERY_DEADLINE_MS)
                record(step, action, now_ms, port="lp-a-legacy", new_port=f"lp-b-chaos-reuse-{step}", converged=converged)

        if action == "traffic_burst":
            count = rng.randint(120, 420)
            sent = cluster.run_allowed_traffic(count, now_ms, seed=seed + step * 17, prefix=f"chaos-traffic-{step}")
            record(step, "traffic_burst", now_ms, sent=sent)

    final_ms = max(now_ms, cluster.current_ms) + 300
    cluster.run_allowed_traffic(rng.randint(500, 1000), final_ms, seed=seed + 999, prefix="chaos-final")
    cluster.run_until(final_ms + 1000)
    audit = audit_cluster(cluster)
    return {
        "schema": "ovn-flow-convergence-chaos/v1",
        "seed": seed,
        "steps": steps,
        "passed": audit["ok"],
        "action_counts": action_counts,
        "history": history,
        "audit": audit,
        "metrics": cluster.meter.summary(),
        "counters": cluster.resource_report()["counters"],
        "resource_report": cluster.resource_report(),
    }
