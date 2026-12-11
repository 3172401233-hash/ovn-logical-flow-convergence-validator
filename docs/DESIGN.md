# OVN Logical-Flow Generation Convergence Design

## 1. Problem shape

A restarted `northd`, a logical-port migration, an ACL revision and a control-plane partition can overlap. During the overlap, different chassis may still contain different complete-looking flow sets:

- an old chassis can keep an already revoked allow rule;
- a new chassis can receive a port binding before the matching ACL/flow set;
- a revoked IP/MAC address can be assigned to another tenant;
- a delayed old bundle or old logical flow can be reinstalled after partition recovery;
- stale forwarding state can cause a black hole, a route cycle or cross-tenant delivery.

The validator does not model OVN packets on a real kernel. It models the safety-critical state transitions and evaluates deterministic probes against the installed generation on each chassis. The objective is to make the unsafe interleavings impossible in the reference state machine and to reproduce them in a separate naive baseline.

## 2. Generation identity

There are three monotonic identifiers:

1. `northd_term`: increments whenever the modeled `northd` process restarts.
2. `bundle_epoch`: increments for every published complete desired flow set.
3. Object generations:
   - `AclRule.revision`;
   - `PortBinding.binding_epoch` for a migration of the same stable port;
   - `PortBinding.incarnation` when an address/port identity is retired and a new port incarnation is created.

A `FlowBundle` is immutable and contains all compiled ACL and L2 flows plus counts and a SHA-256-derived digest over the canonical JSON representation. The digest binds the flow records, ports, ACLs and chassis states.

A chassis has exactly one `installed_bundle`. Its local flow table is replaced atomically as one container operation:

```text
if offered.epoch < installed.epoch: reject stale
if offered.epoch == installed.epoch:
    require same digest; treat as duplicate/idempotent
if offered.epoch > installed.epoch:
    replace local flow table
    install immutable bundle
    update chassis epoch/digest/timestamp
```

Individual `FlowRecord` reinstallation is never accepted as a new complete generation. An old single flow is rejected by the epoch fence; a newer isolated flow is also rejected because only a complete bundle may change the chassis generation.

This gives the required one-generation invariant for each chassis and makes every flow in a chassis belong to the same `bundle_epoch`.

## 3. Authority and compilation

`NorthboundAuthority` is the single source of desired state in the model:

- tenants and logical datapaths;
- active `PortBinding` records;
- current `AclRule` records;
- tombstones for revoked ports and ACLs;
- bounded LRU history of immutable bundles.

`FlowCompiler` produces an ordered pipeline:

1. `acl` pipeline, table 10:
   - ACL rules in descending priority and deterministic ID order;
   - matches include tenant, datapath, direction, protocol and optional addresses/ports;
   - deny rules terminate;
   - allow rules pass to L2;
   - a default deny flow is present.
2. `l2` pipeline, table 20:
   - one forward flow per active port binding;
   - match includes tenant, datapath, destination address and MAC;
   - action target contains `port_id`, incarnation, binding epoch, chassis and tunnel endpoint;
   - a default drop flow is present.

The same policy function used to construct expected probe verdicts is used by the compiler's mental model. The chassis evaluates compiled flows independently; the verifier compares actual decisions with the authoritative policy and binding.

## 4. Migration, revocation and address reuse

### Port migration

`migrate_port()` updates the chassis/tunnel target and increments `binding_epoch`. The next bundle contains a forward flow whose target generation is the new binding epoch. Every chassis that reaches the new epoch replaces the old L2 flow set.

### ACL update/revocation

An ACL update requires a strictly greater revision and is compiled into a new bundle. Revocation removes the active rule and writes a bounded tombstone. The new ACL pipeline has no matching allow rule for the withdrawn five-tuple, so the default deny flow produces the correct verdict.

### Address reuse

A revoked port is removed from the active binding table and retained as a tombstone. A new tenant port can reuse the same address with a new `port_id`, MAC and `incarnation=2`. Forward flows are namespaced by tenant/datapath and carry the exact binding generation.

The audit checks every forward action against the current authoritative binding. A stale action that points to a missing port, old chassis, old binding epoch or old incarnation is a finding. It also checks that no current flow references a revoked port or ACL.

## 5. Partition and delayed updates

Each bundle publication creates one `UpdateRecord` per chassis with a global sequence, epoch, term, digest, creation time and deterministic delivery delay. The scheduler is a deterministic min-heap of `(time, sequence, kind, payload)`.

If the target chassis is partitioned at delivery time, the record remains pending and is retried at partition heal plus a bounded delay. When the partition heals, waiting packets are drained and convergence is checked.

After recovery, delayed records may arrive out of order. The chassis epoch fence makes the outcome independent of delivery order:

- older bundle: rejected and counted as a dangerous update;
- same bundle: duplicate;
- newer complete bundle: atomic apply.

Old flow injections follow the same fence. Stale records are removed from the live waiting-update table after a terminal outcome; their rejection remains in the bounded event ring and report.

## 6. Data-plane admission and zero wrong decisions

The validator distinguishes a final deny from a generation-pending state. If a packet enters a chassis whose installed epoch is behind the authority epoch, the packet is stored in a bounded `waiting_packets` table and is not evaluated against the stale flow set. When that chassis applies the latest complete bundle, the packet is reevaluated and recorded.

This models a generation-gated connection setup/retry boundary:

- a stale chassis never gets to produce an old allow verdict;
- a missing/new flow state never produces a final false deny;
- every held packet has a deadline equal to the convergence budget;
- if the deadline expires, it is counted as a blackhole/timeout and the audit fails.

In the deterministic campaigns all waiting packets drain before the `3000 ms` deadline. The observed worst convergence time is `1443 ms` in the full 4-seed chaos campaign.

For each probe the meter records:

- legitimate expected-allow success only when verdict is allow and port/chassis target matches;
- false allow when an expected-deny probe is forwarded;
- false deny when an expected-allow probe is denied;
- wrong endpoint and cross-tenant delivery when the target identity/tenant differs;
- forwarding loops, blackholes and timeouts.

The full campaign has `55,865` legitimate attempts and `55,865` successes, with all safety counters zero.

## 7. Convergence measurement

A convergence episode starts when a bundle is published and sets `convergence_epoch` and `convergence_started_ms`. It completes only when every chassis has:

- `installed_epoch == current_bundle.epoch`;
- `installed_digest == current_bundle.digest`.

The duration is recorded per episode and the maximum is gated by `RECOVERY_DEADLINE_MS = 3000`. The scripted narrative uses explicit barriers around the pre-partition operations and one partitioned multi-generation phase; chaos interleaves restarts, migrations, ACL changes, partitions and stale attacks.

The reported milliseconds are deterministic model time driven by scheduled events, not host wall time. Wall time for the complete four-seed/four-campaign validation is about 2.5 seconds in the reference environment.

## 8. Bounded memory

Every state category named in the task has a fixed container:

| State | Container | Fixed limits |
| --- | --- | --- |
| Current SB logical flows | `BoundedTable` | 2048 items, 512 KiB model bytes |
| Per-chassis compiled flows | `BoundedTable` | 512 items, 256 KiB |
| Port bindings | `BoundedTable` | 256 items, 96 KiB |
| ACL rules | `BoundedTable` | 256 items, 128 KiB |
| Chassis states | `BoundedTable` | 32 items, 32 KiB |
| Waiting update records | `BoundedTable` | 128 items, 512 KiB |
| Waiting packets | `BoundedTable` | 1024 items, 4 MiB |
| Revoked tombstones | `BoundedTable` | 256 items, 96 KiB |
| Bundle history | LRU `BoundedTable` | 32 bundles, 2 MiB |
| Events / violations / samples | `BoundedRing` | 20000 / 1024 / 256 |

`record_size()` is a deterministic model-side estimate based on string lengths and recursive dataclass/dict/list sizes. It is not RSS, but it makes byte accounting and limit enforcement testable. Insertion records the entry size at put time so later mutation cannot corrupt deletion accounting. Hard-capacity containers raise `MemoryLimitError`; the bundle history uses LRU eviction and counts evictions.

The independent resource audit traverses every container report and fails if high-water item or byte usage exceeds its limit.

## 9. Verification layers

1. Unit tests for bounded containers, generation fencing, atomic duplicate/stale behavior and removal accounting.
2. Scripted narrative tests for every incident phase and exact final probe outcomes.
3. SLO tests for the default high-volume narrative and seeded chaos determinism.
4. Multi-seed chaos campaigns with randomized but reproducible action interleavings.
5. Independent `audit_cluster()` checks of final ownership, digest equality, flow-set equality, tombstone references, forward targets, tenant isolation, traffic counters, timing and resources.
6. A legacy baseline that intentionally lacks fencing/atomicity and reproduces the original symptoms.
7. CLI/acceptance gates and JSON artifacts.

## 10. Mapping to production OVN

| Validator mechanism | Production mapping |
| --- | --- |
| Durable NB state and monotonic revisions | OVN Northbound DB transactions, logical switch/port/ACL rows and revision/UUID history |
| `northd_term` restart fence | `northd` process epoch/leadership term and OVSDB connection/session identity; stale in-flight SB writes are fenced by transaction/version checks |
| Complete immutable bundle + digest | `northd` full logical-flow translation into `Logical_Flow` and `Logical_DP_Group`; deterministic reconciliation and generation/checksum comparison |
| Atomic chassis swap | `ovn-controller` computes a complete desired OpenFlow set and uses flow installation/barrier or bundle semantics; avoid applying partial pipeline updates as the active generation |
| Epoch rejection of old updates | Monotonic SB flow generation/cookie or controller sequence; OVSDB update version and stale message rejection |
| Port binding generation/incarnation | `Port_Binding` chassis binding and logical port UUID/incarnation; address allocation records and stale ARP/ND/flow invalidation |
| ACL revision and tombstone | NB `ACL` rows, priorities/directions and deletion semantics; ensure withdrawn allow rules are removed and default policy is explicit |
| Address/tenant isolation | Logical datapath/tunnel metadata, tenant-aware ACLs, unique address allocation and MAC/IP binding validation |
| Partition retry/backpressure | OVSDB reconnect, SB/NB change updates, controller status/ACK and bounded reconciliation queues |
| Waiting packet/retry boundary | TCP/TLS or application connection retry, ARP/ND resolution, OVS flow miss handling and bounded datapath queues; the validator's pending table is a protocol-level abstraction |
| Bounded containers and high-water reports | Real OVSDB/`ovn-controller` memory limits, flow table limits, queue limits, telemetry and backpressure |

## 11. Correctness argument

Assume the safe cluster starts with all chassis at bundle epoch zero and every mutation is committed to the authority before publication.

- **Unique generation:** every chassis changes its active bundle only through `apply_bundle`; a lower epoch is rejected and an equal epoch is idempotent. Therefore a chassis never has two active generations.
- **Authoritative convergence:** each publication broadcasts the same digest to every chassis. The convergence predicate checks every chassis epoch and digest. The event scheduler delivers each record and retries partitioned targets; the bounded deadline and deterministic delays make the campaign converge below 3 seconds.
- **No revoked rule/port resurrection:** current flows are compiled only from active ACL/port tables. Revoked objects are tombstones and the auditor rejects any current flow referencing them. Old bundles cannot become active because their epoch is lower than the latest generation after recovery.
- **No wrong endpoint/cross-tenant:** every forward flow target is checked against the current binding's tenant, datapath, address, chassis and generations. Probe success requires the decision target to equal the authoritative expected target.
- **No false allow/deny in the model:** stale ingress state does not evaluate packets; packets wait until the chassis has the current bundle. Once evaluated, the chassis flow order mirrors the authoritative policy. The meter compares every terminal decision with the expected verdict.
- **No loop/blackhole:** the modeled forwarding decision is one validated hop to an active chassis; the meter rejects repeated-path cycles and all held packets must drain before deadline.
- **Bounded memory:** every live state store has a fixed item/byte cap; campaign high-water marks are below limits and the auditor enforces this.

This is a model-level proof of the validator's state machine, not a proof of a production OVN deployment. The production mapping identifies where the same invariants must be enforced in OVSDB, `northd`, `ovn-controller` and the datapath.
