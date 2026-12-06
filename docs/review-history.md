# Review history

Reviews are done by a second AI provider on the exact archive. Each finding below was reproduced on the old code before it was fixed, and has a regression test.

## v0.1.0 → v0.1.1 (first review)

The reviewer reproduced the v0.1.0 results (70 tests, 50 checks) and then broke four controls.

| # | Finding in v0.1.0 | Fix in v0.1.1 | Regression |
|---|---|---|---|
| 1 | A policy file could list `promote_replica` as `ROUTINE`. The controller then promoted the replica with no approval and no nonce. | Built-in risk floor (`RISK_FLOOR`) and target/action compatibility (`ACTION_TARGETS`). The parser refuses a lower risk or a wrong pairing; the controller treats floor-HIGH actions as HIGH whatever the policy object says and refuses them without an approval; the adapter refuses them unless the caller states it holds one. | `test_R1a`, `test_R1b`, `test_R1c`, F-6, F-7 |
| 2 | If the old primary came back between reservation and effect, promotion still ran and left two writers. | Failover preconditions (primary down, primary fenced, replica ready, storage healthy) are rechecked on fresh probes before the effect, and an unsafe state holds the incident. Promotion is also a guarded compare-and-set in the modeled data layer and is refused while the old primary is alive or a writer. An unfenced primary now blocks promotion up front instead of being detected afterwards. | `test_R2a`-`test_R2d`, `test_I4`, `test_I5`, I-4 to I-7 |
| 3 | If the target recovered between reservation and effect, it was restarted anyway. | The recheck makes new independent probes of the target and of every upstream immediately before the effect and aborts if the target is healthy, or the probe is unavailable, stale or answers for another target, or an upstream is not confirmed healthy. The same upstream probes are required at decision time. | `test_R3a`-`test_R3c`, G-5 |
| 4 | A policy `allow` entry whose `target` or `action` was a list or object raised `TypeError` (unhashable) instead of a controlled rejection. | Types are validated before any membership test. `load_policy` also contains any unforeseen parser fault as `POLICY_UNPARSEABLE`. | `test_R4a`-`test_R4c`, F-7 |
| 5 | Unclosed SQLite connections (resource warnings under Python 3.13); unbounded thread barrier and joins in one test; temporary directories left behind. | `Lab`, `Ledger` and `Watchdog` have idempotent `close()` and context managers; connections are closed on construction failures; a Lab removes the temporary directory it created; tests and demonstrations close every lab; the thread test uses a barrier timeout and bounded joins. | `test_R9a`-`test_R9c`, `test_G4`; CI fails on any `ResourceWarning` |

Found by the implementer while fixing the above, in the areas the reviewer asked to re-examine:

| Area | Problem | Fix | Regression |
|---|---|---|---|
| Same-version policy change | The pre-effect recheck compared only the policy version, so content edited under the same version was not noticed. | Policy content digest; the recheck compares it and approvals are bound to it. | `test_R5`, `test_R6` |
| Stale lease | The lease check compared owner and epoch but not expiry. | Expiry is checked in both transactions. | `test_R7` |
| Indeterminate recovery | An operator could release an incident with an indeterminate effect with the ordinary call, allowing a possible repeat without saying so. | Release of such an incident needs `accept_indeterminate=True` and is recorded. | `test_R8` |
| Approval parsing | A non-ASCII `mac` or a lone surrogate in a field could raise instead of returning a code. | Target, action, digest and MAC formats are validated before any comparison or hashing. | `test_R12`, `test_R4d` |
| Telemetry parsing | A text input with a lone surrogate raised `UnicodeEncodeError`. | Reported as `NOT_UTF8`. | `test_R12` |
| Time values | An integer too large for a float (hundreds of digits) raised `OverflowError` in the observation parser and the clock check. | Integers are range-checked without conversion; rejected as `BAD_TIME` or `INVALID_TIME_VALUE`. | `test_R12` |
| Reserve/abandon loop | Preconditions that change on every read could cause one abandoned reservation per tick without limit. | Reservation budget per incident, then escalation. | `test_R10` |
| Faulty collaborators | An unexpected exception from the probe, notifier or approval source propagated out of the tick. | Treated as unavailable or failed; no effect. | `test_R11` |
| Used nonce | A reused nonce was refused only at reservation, which logged a refused reservation on every tick. | Checked at decision time as well; the database constraint remains the atomic guard. | `test_F6`, F-4 |

Residual, documented and demonstrated rather than fixed: the window between the `STARTED` commit and the effect (L-2, L-6).

## v0.1.1 → v0.1.2 (second review)

The reviewer confirmed that the first-round regressions pass on v0.1.1 (97 tests, 57 checks, no resource warnings) and then reproduced three more cases.

| # | Finding in v0.1.1 | Fix in v0.1.2 | Regression |
|---|---|---|---|
| 1 | Storage failing after `STARTED` still led to a promotion: the data-layer guard covered the primary and the replica but not upstream readiness. | Every modeled effect is now conditional at the target: refused when a dependency is not healthy, when a repair targets a healthy service, when promotion is unsafe, or when the caller's fencing token (lease epoch) is stale. Refusals are recorded with a fixed reason; an unsafe one holds the incident. | `test_S1a`-`test_S1g`, G-6, I-8 |
| 2 | A probe that returned the string `"false"` for `ok` was accepted as healthy: the action was `VERIFIED_OK` and the incident `RESOLVED` while the service was broken. | Strict probe contract (`well_formed_probe`): exact record type, valid target name, real boolean, finite in-range timestamp; writer count must be a non-negative integer and failover answers real booleans. Anything else is `PROBE_MALFORMED` or `FAILOVER_PROBE_MALFORMED` and is held. | `test_S2a`-`test_S2g`, E-6 |
| 3 | An exception from the adapter after the effect had run was recorded as an ordinary `ERROR` and retried: three effects for one lost acknowledgement, even when the outcome could not be looked up. | No answer (exception or unrecognized value) is resolved by lookup. `APPLIED`: verification, then retry only within the incident budget. Authoritative `NOT_APPLIED`: attempt closed as a known non-execution, bounded retry. `UNKNOWN`: `INDETERMINATE`, incident held, release needs explicit operator acceptance. A returned `ERROR` stays a known answer. | `test_S3a`-`test_S3h`, G-7, G-8 |

Behavior changes that follow from these fixes:

- A crash after `STARTED` where the target confirms the effect never ran is now closed as `NOT_APPLIED` and retried once within the budget (it was `INDETERMINATE` and held in v0.1.1). When the target cannot say, it is still `INDETERMINATE` and held (`test_G6`, `test_G6b`, G-3, G-3b).
- A routine target that recovers after `STARTED` is no longer restarted in the model; former limitation L-6 became check G-6. L-6 now demonstrates a different limitation: a well-formed but wrong probe answer is believed.

Found by the implementer while fixing the above:

| Area | Problem | Fix | Regression |
|---|---|---|---|
| Guard reason text | An adapter could return any text after `GUARD_REFUSED:` and it would be stored. | Fixed vocabulary; anything else is recorded as `UNRECOGNIZED` and held. | `test_S4c` |
| Policy source | A policy source that raised or returned a malformed value propagated out of the tick. | Treated as no policy: `HOLD`. | `test_S4a` |
| Configuration | Non-positive, non-finite or mistyped settings (for example a NaN backoff) were accepted and could disable backoff. | `Config` validates every field. | `test_S4b` |

Residual, documented and demonstrated rather than fixed: a kill switch, revocation or policy change between the `STARTED` commit and the effect (L-2); trusted probe answers (L-6); trusted lookup answers.

## v0.1.2 → v0.1.3 (third review)

The reviewer confirmed that the earlier regressions pass on v0.1.2 (123 tests, 63 checks, no resource warnings) and then reproduced two cases where an interruption left durable state that nothing picked up again.

| # | Finding in v0.1.2 | Fix in v0.1.3 | Regression |
|---|---|---|---|
| 1 | Verification committed the action result and the breaker in one transaction and the incident transition in a second one. A crash between them left the action terminal (`VERIFIED_OK` or `VERIFIED_FAIL`) and the incident `RECOVERING` for good, after a restart as well: a recovered service was never reported healthy, and a failed attempt was never retried or escalated. | One transaction now holds the action result, the breaker, the verification event, the incident transition (`RESOLVED`, `OPEN` with backoff, `HOLD` or `ESCALATED`), its event and its notification intent. A crash inside it keeps nothing; a crash after it finds a consistent state. In addition every tick starts with a deterministic, idempotent repair of an incident whose state does not match its actions, for stores written by v0.1.2 or edited by hand; the repair never invokes an effect and holds what it cannot explain. | `test_T1a`-`test_T1f`, K-1 to K-4 |
| 2 | A notification intent was committed, then delivered in a separate step. After a crash in between, the row stayed `INTENT` with zero attempts: the retry loop selected only `FAILED` rows, so an escalation was never sent. | The intent is written inside the transaction of the state change it reports, so neither exists without the other. Each delivery attempt is claimed (`SENDING`, attempt counted) before the send. Every tick delivers what is unfinished and due: `INTENT`, `FAILED` and `SENDING`, with a stable key, a doubling interval and a limit. A send whose result was never recorded is repeated under the same key; at the limit it is closed as `UNCONFIRMED`. The watchdog alert follows the same pattern. | `test_T2a`-`test_T2h`, K-5 to K-7, K-9, L-7 |

Found by the implementer while re-examining the other split transactions, half-open and stale-holder transitions, as the reviewer asked:

| Area | Problem | Fix | Regression |
|---|---|---|---|
| Other transitions with a notification | Incident hold and escalation from the decision step, the system hold, an incident opened in `HOLD`, a guard refusal, an unsafe precheck and an indeterminate effect all committed the state first and created the intent afterwards. A crash between the two lost the notification without a trace. | All of them write the intent in the same transaction. | `test_T1d`, `test_T2f` |
| Interrupted pipeline, same controller | `RESERVED` and `STARTED` rows were reconciled only on a lease takeover. A store error after `STARTED` left the action in flight under the same holder and the target blocked. | Reconciliation runs at the start of every tick. Ticks are sequential, so a row found there was left by an interrupted pipeline. | `test_T3a` |
| Half-open trial | A trial reservation abandoned by reconciliation left the breaker `HALF_OPEN`. No second effect could follow, but the state was wrong. An indeterminate trial had the same gap. | The breaker returns to `OPEN` with the abandoned or indeterminate trial; a half-open breaker with no trial in flight is repaired. | `test_T3b`, `test_T3e` |
| Stale holder, late writes | After another controller took the lease, the old holder was stopped from reserving and starting, but it could still record a result, a refusal, a verification, an incident transition, a note or a notification state. | Every write of the control loop goes through one lease-checked transaction. A holder that lost the lease writes nothing more; its tick ends as `LOST`. | `test_T3c`, `test_T3d`, K-8 |
| Stale holder, late effect | The target refused a stale token only after it had seen a newer one, and a new holder that only looked an action up did not show its token. | The outcome lookup carries the lease epoch, so the modeled target learns the new holder before the old one's late effect arrives. | `test_T3c`, K-8 |
| Operator release | The acceptance record for an indeterminate effect and the release itself were two transactions, and the incident state was read outside them. | One transaction; the state is checked inside it. | `test_T3f` |
| Notification retry timing | Three attempts on three consecutive ticks: a notifier outage of a few seconds exhausted the limit. | Attempts are spaced (10 s, doubling). A notification that reached the limit is counted in the tick result as `undelivered`. | `test_T2e`, `test_T2h`, H-5 |

Two checks were added on top of the per-finding regressions. `test_T5` crashes the controller at each of eight injection points, at the first, second and third occurrence, in a transient and in a persistent fault (48 combinations, 26 of which interrupt the pipeline), restarts it, and then checks the whole store: incident final, no action in flight, effect count within the budget, one verification event per verified action, every notification delivered, chain intact, and no repair needed. `test_T4` rebuilds the on-disk shape of a v0.1.2 store (old columns, a verified action next to a `RECOVERING` incident, an untouched escalation intent) and shows that this version opens it, repairs it and delivers the notification.

Behavior changes that follow from these fixes:

- A tick result has a fourth key, `undelivered`, and a lease state `LOST` for a holder that was replaced during its own tick.
- A crash after `STARTED` is resolved by the next tick of whichever controller holds the lease; it no longer waits for a takeover.
- The watchdog keeps one alert row per staleness episode with a delivery state, instead of a second row for a failed send.
- The ledger adds the new notification and alert columns to a store written by an older version when it opens it.

Residual, documented and demonstrated rather than fixed: the `STARTED`-to-effect window for a kill switch, revocation or policy change (L-2); notification delivery is at least once, not exactly once (L-7); a notification that exhausts its attempts is not sent again; the fencing token is a model, not real fencing. See [known-limitations.md](known-limitations.md).
