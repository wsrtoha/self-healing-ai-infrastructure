# Architecture

Diagrams: [components](../architecture/components.mmd), [incident states](../architecture/incident-states.mmd), [action states](../architecture/action-states.mmd), [notification states](../architecture/notification-states.mmd).

## Components

| Component | File | Role | Authority |
|---|---|---|---|
| Simulated environment | `selfheal/sim.py` | In-memory services with injectable faults, a telemetry generator, a database replica and a writer set | none: it is the thing being managed |
| Parser | `selfheal/model.py` | Strict parsing of untrusted telemetry | none |
| Dependency graph | `selfheal/dag.py` | Validated DAG, deterministic order, upstream sets | none |
| Policy | `selfheal/policy.py` | Allowlist, scope, kill switch, policy version; approval signing and checking | defines what may happen |
| Ledger | `selfheal/ledger.py` | Observations, incidents, actions, breakers, nonces, revocations, notifications, append-only event chain, lease | durable record |
| Controller | `selfheal/controller.py` | Assess, diagnose, decide, act, verify, escalate | the only component that invokes modeled effects, and only while it holds the lease |
| Independent probe | `selfheal/sim.py` `Prober` | Reads simulated service state directly, not through telemetry and not through the action result | none: evidence only |
| Watchdog | `selfheal/watchdog.py` | Checks the controller heartbeat, writes its own heartbeat and alerts | none: SQL authorizer refuses every other write |
| Lab | `selfheal/lab.py` | Wires the above in a temporary directory and advances the fake clock | test harness |

## One tick

```
lease -> reconcile -> system hold? -> assess -> diagnose -> verify due actions -> per target: hysteresis, incident, decide -> act -> deliver notifications
```

1. **Lease and reconcile.** The controller takes or renews a lease row in the ledger. Another controller with a live lease makes this one passive. The tick also refuses a time earlier than the last recorded tick. Every write that follows goes through one transaction wrapper that first checks, inside the transaction, that this controller still holds the lease (same owner, same epoch, not expired); if not, nothing is written and the tick ends as `LOST`. Then the tick reconciles what an interrupted pipeline left, whoever left it: `RESERVED` actions become `ABANDONED` (a half-open breaker trial returns the breaker to `OPEN`); `STARTED` actions are looked up at the target, with the lease epoch as a token (`APPLIED` goes on to verification; an authoritative `NOT_APPLIED` closes the attempt and allows a bounded retry; `UNKNOWN` becomes `INDETERMINATE` and the incident is held). Last, an incident whose state does not match its actions is repaired (see "Interruption").
2. **System hold.** No readable policy, no fresh collector heartbeat, or no fresh watchdog heartbeat puts every target in `HOLD`. Verification of an effect that already happened still runs, because it only reads.
3. **Assess.** From the newest fresh observation of each signal. Missing liveness, readiness or functional evidence gives `UNKNOWN`. Liveness false gives `UNHEALTHY`; readiness or functional false gives `DEGRADED`; all three fresh and true give `HEALTHY`.
4. **Diagnose.** A target with any upstream that is not `HEALTHY` (including `UNKNOWN`) is suppressed. Only root targets can be remediated.
5. **Decide.** In this order: hysteresis (at least 2 bad evaluations over at least 10 s), one incident per target, kill switch, scope, root-cause check, status is a real problem, incident budget (3 started attempts), reservation budget (12 reservations per incident, counting abandoned ones), per-target budget (5 per hour), backoff (10 s doubling to 300 s), circuit breaker (opens after 3 failed verifications; one half-open trial after cooldown; cooldown doubles after a failed trial, capped). Then the action: the first `ROUTINE` action in policy, or a `HIGH` action only when a matching owner approval exists. Then independent confirmation: a fresh probe must report the target faulty and every upstream healthy; if the probe says the target is healthy, telemetry and probe disagree and the incident is held. Failover has extra preconditions (below).
6. **Act.** Reserve (incident must still be `OPEN` with the same attempt count; the lease must be this controller's, same epoch, unexpired; nonce inserted) in one transaction. Recheck against fresh reads: kill switch, policy version and content digest, allowlist and risk, system hold, dependencies, status, new probes of the target and every upstream, the approval (including revocation and the evidence digest), and for promotion the failover preconditions. Any failure abandons the reservation without an effect; an unsafe failover state also holds the incident. Mark `STARTED` in a second transaction that again checks the lease. Invoke the modeled effect, passing the lease epoch as a fencing token. The effect is conditional at the target (see "Effect-boundary guard"). Three kinds of outcome are kept apart:
   - an answer (`OK` or `ERROR`): recorded, verification scheduled after a settle delay; the answer itself is never trusted as proof of recovery;
   - a refusal (`GUARD_REFUSED:<reason>`): nothing changed; the incident is held, or reopened when the reason is simply that the target is healthy or a routine target's dependency is down;
   - no answer (an exception or an unrecognized value): this does not show that nothing happened. The outcome is looked up at the target: `APPLIED` goes to verification, an authoritative `NOT_APPLIED` closes the attempt as a known non-execution (a new attempt is allowed within the incident budget and backoff), `UNKNOWN` leaves the action `INDETERMINATE` and holds the incident until an operator explicitly accepts the risk.
7. **Verify.** The probe answer must first be well formed: the exact `ProbeResult` type, a valid target name, a real boolean for `ok` (not `"false"`, `0` or `None`) and a finite in-range timestamp; the writer count must be a non-negative integer and the failover preconditions real booleans. Anything else is `PROBE_MALFORMED` and the incident is held. Then the result must name the same target, be later than the effect, be inside the freshness window and be healthy. For failover, there must also be exactly one writer. Otherwise the attempt failed; the incident goes back to `OPEN` with backoff, or to `ESCALATED` or `HOLD`. The action result, the breaker, the incident transition, both events and any notification intent commit in one transaction.
8. **Deliver notifications.** Every unfinished and due notification gets one attempt (see "Notifications").

All numbers above are `Config` defaults and can be changed per lab.

## Failover

`promote_replica` is `HIGH` risk by a floor built into the code (`RISK_FLOOR` in `selfheal/policy.py`) and is compatible only with the `database` target (`ACTION_TARGETS`). A policy file that lists it as `ROUTINE`, or on another target, is refused as a whole and the controller holds. The controller and the simulated adapter apply the same floor again, so even a hand-built policy object cannot cause a promotion without an approval.

Promotion runs only when all of these hold, checked at decision time and again on fresh reads immediately before the effect:

- an owner approval binds this incident, target, action, policy version and the current evidence digest (which includes the policy content digest), and is unexpired, unrevoked and unused;
- storage is healthy by telemetry and by probe;
- the independent probe says the old primary is **not** alive (if it answers, a partition is suspected and the incident is held);
- the old primary is fenced, meaning it is no longer a writer;
- the replica is ready.

The effect itself is guarded at the modeled data layer: `promote_replica` is a compare-and-set that is refused (`GUARD_REFUSED`, nothing changes) if at that instant the old primary is alive or still a writer, or the replica is not ready. This closes the window between the controller's last check and the effect for the second-writer case inside this model. After promotion, verification still requires exactly one writer; anything else is `SPLIT_BRAIN_RISK` and `HOLD`. In a real system the guard has to be provided by the storage or database layer; the lab shows where it belongs, it does not provide it.

## Effect-boundary guard

The simulated adapter treats every effect as a conditional operation evaluated at the instant of the call, the way a real target or data layer would have to:

| Reason | Refused when |
|---|---|
| `STALE_FENCING_TOKEN` | the caller's lease epoch is lower than one the target has already seen |
| `UPSTREAM_NOT_READY` | a dependency of the target is not healthy (for promotion: storage) |
| `TARGET_HEALTHY` | a repair action is aimed at a target that is healthy now |
| `PRIMARY_ALIVE`, `PRIMARY_STILL_WRITER`, `REPLICA_NOT_READY` | promotion would be unsafe |

This closes, inside the model, the cases where the world changes after the controller's last check: storage failing or the primary returning before a promotion, a target recovering before a restart, and a controller acting after another one has taken over and reached the target. It does not cover policy decisions the target cannot know about: a kill switch, revocation or policy change that lands after the `STARTED` commit is still missed (demonstration L-2), and a stale controller is fenced only once the target has seen the newer token.

## Why two transactions around the effect

An effect cannot be inside a database transaction. The design makes the uncertain window explicit instead: `RESERVED` (committed) means the effect has not been invoked; `STARTED` (committed before the call) means it may have been. After a crash, the first is safe to abandon and the second is resolved by lookup, never by assumption. The window between the `STARTED` commit and the adapter call is not covered by the controller's recheck; the effect-boundary guard covers the state of the modeled world in that window, and a kill switch, revocation or policy change there remains unseen (L-2). See [known-limitations.md](known-limitations.md).

## Interruption

Two rules keep an interruption from stranding state.

**State that belongs together commits together.** The action result, the breaker, the incident transition, the audit events and the notification intent of one step are one transaction. There is no moment at which a terminal action sits next to an incident that still says `RECOVERING`, or an escalated incident exists without its notification intent.

**The states that can be left behind are few, deliberate, and picked up by the next tick.**

| Left behind | Meaning | Next tick |
|---|---|---|
| action `RESERVED` | effect not invoked | `ABANDONED`, incident back to `OPEN` |
| action `STARTED` | effect may have been invoked | outcome lookup at the target; never a guess |
| action `EFFECT_REPORTED` | waiting for verification | verified when due |
| notification `INTENT` | not yet attempted | delivered |
| notification `SENDING` | attempt claimed, result not recorded | attempted again under the same key, or `UNCONFIRMED` at the limit |
| notification `FAILED` below the limit | attempt failed | attempted again when due |

A repair step runs after reconciliation. For an incident in `RECOVERING` or `ACTING` with no action in flight it applies the decision that the last action implies (`VERIFIED_OK`: resolved; `VERIFIED_FAIL`: the same decision verification would have made; `EFFECT_REPORTED`: back to `RECOVERING`), and holds anything it cannot explain. It records `STATE_REPAIRED`, is idempotent, and never invokes an effect. With the single-transaction rule it has nothing to do on a store written by this version; it exists for a store written by v0.1.2 or changed by hand.

## Notifications

A notification is a ledger row with a stable key derived from the event (for example `escalation:<incident>:<reason>`); the same event never creates a second row. States: `INTENT` → `SENDING` → `SENT`, or `FAILED` (attempted again after 10 s, then 20 s), or `UNCONFIRMED` (the limit is reached and the last result was never recorded). The attempt is counted when it is claimed, before the send, so interrupted attempts count against the limit too. Delivery is at least once: the receiver is expected to deduplicate by key. It is not exactly once and it is not guaranteed: after the limit the row stays in the ledger and is reported as `undelivered`.
