# Demonstration results

73 checks: 66 PASS, 7 LIMITATION, 0 FAIL. Guarded socket attempts: 0; subprocess attempts: 0.

| id | check | outcome |
|---|---|---|
| A-1 | healthy baseline: all targets HEALTHY | PASS |
| A-2 | healthy baseline: no modeled effect, incident or notification | PASS |
| A-3 | event chain verifies | PASS |
| B-1 | blip shorter than hysteresis: no incident, no effect | PASS |
| B-2 | transient fault: first attempt fails verification, second verified | PASS |
| B-3 | retry waited at least the backoff base | PASS |
| B-4 | incident resolved by independent verification, target HEALTHY | PASS |
| B-5 | exact evidence trail for the target | PASS |
| C-1 | upstream storage fault: only storage remediated | PASS |
| C-2 | downstream targets suppressed, not acted on | PASS |
| C-3 | all targets HEALTHY after upstream recovery | PASS |
| C-4 | invalid graphs rejected (cycle, unknown, reserved, self) | PASS |
| C-5 | telemetry says down, independent probe says up: HOLD, no effect | PASS |
| D-1 | persistent failure: effects stop at the incident budget | PASS |
| D-2 | breaker OPEN and incident ESCALATED | PASS |
| D-3 | escalation recorded once and notified once | PASS |
| D-4 | after release: only half-open trials, cooldown doubles and is capped, trials respect it | PASS |
| D-5 | no restart storm over 6000 simulated seconds | PASS |
| E-1 | action returns OK but service still broken: never HEALTHY | PASS |
| E-2 | service fixed but probe stale: not declared HEALTHY | PASS |
| E-3 | service fixed but probe wrong_target: not declared HEALTHY | PASS |
| E-4 | service fixed but probe unavailable: not declared HEALTHY | PASS |
| E-6 | malformed probe answer (the string 'false'): not evidence, never RESOLVED, HOLD | PASS |
| E-5 | action returns ERROR but probe verifies: judged by the probe | PASS |
| F-1 | kill switch: no modeled effect | PASS |
| F-2 | denied approvals (bad MAC, expired, other incident, old policy, stale evidence): no promotion | PASS |
| F-3 | revoked approval: no promotion | PASS |
| F-4 | valid approval promotes once; same nonce on a later incident is refused | PASS |
| F-5 | target/action not allowlisted: HOLD, no effect | PASS |
| F-6 | policy lists promotion as ROUTINE: policy refused, HOLD, no promotion, no nonce used | PASS |
| F-7 | incompatible target/action and non-string target or action rejected with fixed codes | PASS |
| G-1 | two controllers and replayed telemetry: one lease holder, one effect | PASS |
| G-2 | crash after reservation: ABANDONED, then one effect | PASS |
| G-3 | crash after STARTED, target confirms the effect never ran: closed as NOT_APPLIED, one bounded retry, one effect | PASS |
| G-3b | crash after STARTED, target cannot say: INDETERMINATE, HOLD, no retry | PASS |
| G-4 | crash after the effect: reconciled as applied, verified, still one effect | PASS |
| G-5 | target recovers between reservation and effect: fresh probe aborts, no effect | PASS |
| G-6 | target recovers after STARTED: the conditional effect is refused at the target, no restart | PASS |
| G-7 | acknowledgement lost after the effect, target confirms it ran: verified, one effect, not treated as ERROR | PASS |
| G-8 | acknowledgement lost and the target cannot say: one effect, INDETERMINATE, HOLD, no blind retry | PASS |
| H-1 | watchdog unavailable: HOLD, no effect | PASS |
| H-2 | unreadable or invalid policy: HOLD, no effect | PASS |
| H-3 | store refuses writes: HOLD, no effect | PASS |
| H-4 | malformed telemetry rejected with fixed codes | PASS |
| H-5 | lost notification: escalation durable, delivery retried a bounded number of times, then reported as undelivered | PASS |
| H-6 | telemetry collector lost: HOLD everywhere, no effect | PASS |
| I-1 | failover with readiness, authority and verification: one promotion, one writer | PASS |
| I-2 | suspected partition: no promotion, HOLD | PASS |
| I-3 | replica not ready: no promotion | PASS |
| I-4 | old primary not fenced (still a writer): no promotion, HOLD | PASS |
| I-5 | primary returns between reservation and effect: fresh precheck aborts, one writer, HOLD | PASS |
| I-6 | primary returns after STARTED: the modeled data-layer guard refuses, still one writer | PASS |
| I-7 | second writer appears after promotion: detected as split-brain risk, HOLD, not HEALTHY | PASS |
| I-8 | storage fails after STARTED: promotion refused at the modeled data layer, no writer added, HOLD | PASS |
| J-1 | cold restart from durable state: escalation and breaker survive, no new effect | PASS |
| J-2 | NaN, negative, infinite and regressing time refused | PASS |
| J-3 | instruction-like telemetry text is refused and never stored | PASS |
| K-1 | crash inside the verification transaction: nothing of it is kept; after restart verified once, one effect | PASS |
| K-2 | crash right after a successful verification: action and incident already agree; no repair, no second effect | PASS |
| K-3 | crash right after a failed verification: incident already OPEN with backoff; retried within budget, then escalated | PASS |
| K-4 | a store left with a verified action and a RECOVERING incident is repaired once, without an effect | PASS |
| K-5 | escalation intent written with the transition survives a crash before delivery and is delivered after restart | PASS |
| K-6 | delivery attempts are bounded even when every attempt is interrupted; the row ends UNCONFIRMED | PASS |
| K-7 | a failed delivery is retried after an interval and succeeds when the notifier returns | PASS |
| K-8 | a holder that lost the lease mid-action: the modeled target refuses its late effect and it writes nothing more | PASS |
| K-9 | watchdog alert interrupted after its claim is retried after an interval and delivered once | PASS |
| L-1 | telemetry is not authenticated: spoofed 'healthy' masks a real fault | LIMITATION |
| L-2 | kill switch flipped inside the STARTED-to-effect window is not seen | LIMITATION |
| L-3 | anyone with write access to the file can rewrite history and rebuild the chain | LIMITATION |
| L-4 | fixture approval key is public: anyone with the repository can sign an approval | LIMITATION |
| L-6 | the probe is trusted: a well-formed but wrong 'healthy' answer closes the incident on a broken service | LIMITATION |
| L-7 | notification delivery is at least once: a crash between the send and its record repeats the message under the same key | LIMITATION |
| L-5 | effect happened but cannot be looked up: stays INDETERMINATE until an operator decides | LIMITATION |
