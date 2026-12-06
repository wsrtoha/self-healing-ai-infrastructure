# Maturity matrix

| Capability | In this lab | Historical system (see case-studies.md) | Not done anywhere |
|---|---|---|---|
| Health states with freshness, telemetry loss distinct from service failure | TESTED (synthetic) | partly OBSERVED (R1, R7) | authenticated telemetry |
| Dependency-aware diagnosis and suppression | TESTED (synthetic) | OBSERVED as a manual fix (R3) | automatic graph discovery |
| Hysteresis, backoff, budgets, circuit breaker | TESTED (synthetic) | bounded recycle OBSERVED (R1) | |
| Allowlist, scope, kill switch, built-in risk floor, fresh recheck and re-probe before effect | TESTED (synthetic) | kill switches ARTIFACT | |
| Owner approval bound to incident, evidence and policy, single-use | TESTED (synthetic, fixture key) | approval gate ARTIFACT | real owner identity and key custody |
| Durable incident/action ledger, crash and lost-acknowledgement reconciliation by lookup, INDETERMINATE hold | TESTED (synthetic, SQLite) | idempotency keys ARTIFACT | exactly-once external effects (not claimed) |
| Conditional effects at the target (fencing token, dependency, target state) | TESTED (modeled adapter) | none | conditional operations on real targets |
| Independent post-action verification with a strict answer contract | TESTED (synthetic probe) | one deliberate recovery OBSERVED (R2) | probes of real services |
| Independent watchdog with no remediation authority | TESTED (same host, SQL authorizer) | cloud watchdog OBSERVED (R8) | watchdog on separate infrastructure in this lab |
| Constrained failover: preconditions, modeled data-layer guard, split-brain check | TESTED (synthetic writer set) | none | real fencing, real failover |
| Durable-first notification: intent committed with the state change, at-least-once delivery with a stable key, bounded attempts | TESTED (fake notifier) | ARTIFACT | real delivery, deduplication at a real receiver, exactly-once (not claimed) |
| No stranded state after an interruption: single-transaction transitions, per-tick reconciliation and repair | TESTED (injected crashes, synthetic) | none | power-loss and corruption testing |
| Recovery time objective | none | one observation of about 6 minutes (R2), not an RTO | |
| Production deployment | none | personal system only, not a client deployment | |

TESTED means covered by unit tests and deterministic demonstrations in this repository on simulated components. It does not mean tested against real infrastructure.
