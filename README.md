# Self-Healing AI Infrastructure (synthetic reliability lab)

[![ci](https://github.com/wsrtoha/self-healing-ai-infrastructure/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wsrtoha/self-healing-ai-infrastructure/actions/workflows/ci.yml?query=branch%3Amain)

A small, offline lab for one question: **when a service in an AI automation stack fails, when is it safe for software to fix it, and how do you know the fix worked?**

The lab models a five-part stack (storage, database, orchestration, inference, a consumer) as a dependency graph, injects faults into simulated services, and runs a remediation controller against them. Before recording an action as STARTED, the controller requires independent fault confirmation, dependency readiness, an allowed target/action pair, and applicable budget, breaker and approval checks. The simulated target also checks its own conditions at the effect boundary. One documented gap remains open: a policy change or revocation that lands between STARTED and the effect. The controller declares recovery only when a separate probe confirms it, and when it cannot establish any of this safely, it stops and escalates.

It runs on the Python 3.11+ standard library and SQLite. No network, no shell, no real services, no privileges.

> **Scope and maturity.** This is a synthetic lab. It is not a product, not a deployment and not an autonomous operator for real infrastructure. All services, faults, probes, notifications and "remediation actions" are simulated in memory; a modeled effect is a method call that changes simulated state. The design draws on reliability problems the author met while running a personal automation system. Those cases are described separately in [docs/case-studies.md](docs/case-studies.md), each with its source class. None of the lab's results are measurements of that system. It is a service-recovery lab: the inference node represents a generic downstream service. The lab does not run or route AI models; its authorization checks apply only to simulated remediation actions.

## Example in action

The demonstrations inject faults into a simulated service graph and record what the controller does. They run offline and write no real effects:

```
python3 demo/run_demos.py
```

Excerpt (rows C-1, C-2, C-5, L-1) from the committed [`demo/results/summary.md`](demo/results/summary.md):

| id | check | outcome |
|---|---|---|
| C-1 | upstream storage fault: only storage remediated | PASS |
| C-2 | downstream targets suppressed, not acted on | PASS |
| C-5 | telemetry says down, independent probe says up: HOLD, no effect | PASS |
| L-1 | telemetry is not authenticated: spoofed 'healthy' masks a real fault | LIMITATION |

Full run: 73 checks, 66 PASS, 7 documented LIMITATION, 0 FAIL.

## Architecture

```mermaid
flowchart LR
  subgraph SIM[Simulated environment - in memory]
    S[storage] --> D[database] --> O[orchestration]
    O --> I[inference]
    O --> C[consumer]
    R[(replica)]
  end
  SIM -- telemetry JSON --> P[strict parser]
  P --> L[(SQLite ledger)]
  L --> A[assess and diagnose]
  A --> X[decide: hysteresis, policy, budgets, breaker, approval]
  POL[policy.json - bounded read] --> X
  X -- reserve / recheck / STARTED --> L
  X -- modeled effect (promotion: compare-and-set guard) --> SIM
  PR[independent probe] -- confirm fault and upstreams, re-probe before effect, verify recovery --> X
  PR -. reads .-> SIM
  X -- durable first --> N[notification intent - fake]
  W[watchdog - observer] -- heartbeat, alerts only --> L
  W -. no adapter, SQL authorizer .-> L
```

Source: [`architecture/components.mmd`](architecture/components.mmd).

## What it does

| Step | Module | Behavior in this lab |
|---|---|---|
| Observe | `selfheal/model.py`, `ledger.py` | Strict, bounded parsing of telemetry (exact keys, fixed patterns, finite times, no NaN, no duplicate keys, 4 KiB cap). Duplicate observations are ignored, out-of-order ones are refused, conflicting ids mark the target UNKNOWN. |
| Assess | `controller.py` | Per target from fresh telemetry only: `UNKNOWN`, `UNHEALTHY`, `DEGRADED`, `HEALTHY`. Stale or missing telemetry is `UNKNOWN`, never healthy. A lost telemetry collector is a telemetry failure, not a service failure: everything goes to `HOLD`. |
| Diagnose | `dag.py`, `controller.py` | Validated dependency graph (no cycles, no unknown or reserved names). A target whose upstream is not healthy is suppressed; only root targets are candidates. |
| Decide | `controller.py`, `policy.py` | Hysteresis, one incident per target, kill switch, scope, allowlist of fixed (target, action) pairs, incident, reservation and per-target budgets, exponential backoff with a cap, circuit breaker with a single half-open trial, independent confirmation of the fault and of every upstream before any effect, owner approval for high-risk actions. A built-in risk floor makes promotion high-risk whatever the policy file says. |
| Act | `controller.py`, `ledger.py`, `sim.py` | Reserve in one transaction; recheck everything against fresh state, including new probes of the target and its upstreams, the policy content digest and the failover preconditions; mark `STARTED` in a second transaction; then invoke the modeled effect. Only the holder of an unexpired ledger lease can act. Every effect is also conditional at the modeled target: it is refused if a dependency is down, the target has already recovered, the caller's lease token is stale, or (for promotion) the old primary is alive or still a writer. If the adapter gives no answer, the controller looks the outcome up instead of assuming failure. |
| Verify | `controller.py`, `sim.py`, `model.py` | An independent probe, never the action's return code, must return a well-formed answer (exact record type, real boolean, valid name and time) for the same target, healthy, with a timestamp after the effect and inside the freshness window. A malformed answer is not evidence. |
| Recover state | `controller.py` | After a crash or a lost acknowledgment, the outcome is looked up at the target. `APPLIED` goes on to verification. An authoritative `NOT_APPLIED` is a known non-execution and may be retried within the budget. `UNKNOWN` stays `INDETERMINATE` and is held for an operator. Nothing is retried on a guess. |
| Escalate | `controller.py`, `watchdog.py` | The incident transition and its notification intent commit together; delivery follows, at least once, with a stable key and a bounded number of spaced attempts. A notification that runs out of attempts is reported as undelivered. A separate watchdog with no remediation authority checks the controller heartbeat. |
| Survive interruption | `controller.py`, `ledger.py` | State that belongs together commits in one transaction. Each tick first reconciles what an interrupted pipeline left (reserved or started actions, unfinished notifications) and repairs an incident whose state does not match its actions. A controller that lost its lease writes nothing more. |

Statuses reported per target: `UNKNOWN`, `DEGRADED`, `UNHEALTHY`, `RECOVERING`, `HEALTHY`, `HOLD`, `ESCALATED`.

## Run it

```
python3 -m unittest discover -s tests -v       # unit and integration tests
python3 demo/run_demos.py                      # deterministic demonstrations and limitations, writes demo/results/
python3 -m selfheal.cli scenario storage_fault # one scenario, printed as a status table and event trail
python3 -m selfheal.cli scenarios              # list scenario names
```

The demonstrations are deterministic: `demo/results/results.json` is byte-identical between runs and across Python 3.11, 3.12 and 3.13 (checked locally; see [docs/test-coverage.md](docs/test-coverage.md)).

## Validation evidence

The v0.1.3 engineering candidate passed 145 unit and integration tests and 73 demonstration checks (66 PASS, seven documented LIMITATION, zero FAIL). A second AI provider reproduced the suite in an unprivileged CPython 3.13.5 run and verified seven additional interruption scenarios. Nine previously identified defect classes have regression coverage; this is not a claim that the lab is defect-free. The later license and README update changed documentation only, so the functional evidence still refers to the v0.1.3 candidate. See [docs/test-coverage.md](docs/test-coverage.md), [docs/review-history.md](docs/review-history.md) and [docs/known-limitations.md](docs/known-limitations.md).

## Safety boundary

The lab can only call methods of a simulated adapter. The allowlist is a closed set of four action names (`restart_service`, `recycle_relay`, `remount_volume`, `promote_replica`) with no parameters, so there is no field anywhere for a command, path, URL or executable text. Each action has a fixed minimum risk and a fixed set of targets it applies to; a policy file can add restrictions but cannot remove these. A test parses the library source and fails if it imports process, network or file-deletion modules or calls `eval`, `exec` or `os.system`. Details and what is deliberately left out: [docs/safety-boundary.md](docs/safety-boundary.md).

The approval key in `selfheal/policy.py` is derived from a public seed. It is **fixture authority**: anyone with this repository can sign an approval. It demonstrates how approvals are bound and checked, not owner identity.

## Documentation

- [docs/architecture.md](docs/architecture.md) – components, data flow, state machines ([architecture/](architecture/) has Mermaid sources)
- [docs/safety-boundary.md](docs/safety-boundary.md) – what the lab can and cannot touch
- [docs/threat-model.md](docs/threat-model.md) – threats considered, mitigations, residual risk
- [docs/case-studies.md](docs/case-studies.md) – historical reliability cases behind the design, with source classes
- [docs/maturity-matrix.md](docs/maturity-matrix.md) – what is tested in the lab, what is historical, what is not done
- [docs/known-limitations.md](docs/known-limitations.md)
- [docs/test-coverage.md](docs/test-coverage.md) – scenarios, tests, how results were produced
- [docs/evidence-provenance.md](docs/evidence-provenance.md) – who did what, and how claims were checked
- [docs/review-history.md](docs/review-history.md) – defects found in review and how each was fixed

## Authorship

Architecture, requirements and acceptance scenarios: the author. Implementation: AI-assisted (Claude). Review: a second AI provider (ChatGPT) reviews the exact archive before any release.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the complete terms. This license applies to the synthetic reference implementation in this repository; it does not license separate private systems or materials that are not included here.

Copyright 2026 Anton Bortnyk
