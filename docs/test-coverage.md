# Test coverage

## Counts (v0.1.3)

- **145 unit and integration tests** in `tests/test_selfheal.py`, all passing, with no `ResourceWarning`.
- **73 demonstration checks** in `demo/run_demos.py`: 66 PASS, 7 LIMITATION, 0 FAIL. Guarded socket attempts 0, subprocess attempts 0.
- **Privacy scan** (`tests/privacy_scan.py`): self-test passes for P-1 to P-7; 0 findings on the public checks.
- **Credential gate** (`tests/credential_gate.py`, detect-secrets 1.5.0, unfiltered): 3 raw findings, all matching the 3 reviewed baseline entries (two synthetic values in the approval example, one sha256 of the approved copyright line in the privacy scan); 0 new, 0 stale.

The tests assert what happened to the simulated infrastructure (effect counts, writer sets, incident and action states), not only what was logged. v0.1.0 had 70 tests and 50 checks, v0.1.1 had 97 and 57, v0.1.2 had 123 and 63; the additions are the regression tests listed in [review-history.md](review-history.md).

## Acceptance scenarios

| Scenario | Demonstrations | Main tests |
|---|---|---|
| A healthy baseline | A-1 to A-3 | `test_A_healthy_baseline` |
| B transient fault, hysteresis, bounded retry, verified | B-1 to B-5 | `test_B1_*`, `test_B2_*` |
| C upstream fault, suppression, invalid graphs, telemetry vs probe | C-1 to C-5 | `test_C_*`, `test_C2_*`, `TestDag`, `test_telemetry_*` |
| D persistent failure, budget, breaker, half-open, no storm | D-1 to D-5 | `TestPersistentFailureAndBreaker` |
| E success code but not healthy; stale, wrong-target, unavailable or malformed probe | E-1 to E-6 | `TestVerification`, `test_S2*` |
| F kill switch; denied, expired, revoked, mismatched, replayed approvals; not allowlisted; policy cannot lower risk; malformed policy types | F-1 to F-7 | `TestAuthority`, `test_approval_binding`, `test_R1*`, `test_R4*` |
| G duplicates, out of order, concurrency, crashes at four points, restart, change before or after STARTED, lost acknowledgement | G-1 to G-8 | `TestDurabilityAndConcurrency`, `test_R3*`, `test_R5`, `test_R10`, `test_S1d`-`test_S1g`, `test_S3*` |
| H watchdog, policy, store, telemetry, notification failures | H-1 to H-6 | `TestFailClosed`, `test_T2g`, `test_T2h` |
| I constrained failover, partition, replica not ready, unfenced primary, primary returning or storage failing before or after STARTED, second writer after promotion | I-1 to I-8 | `TestFailover`, `test_R2*`, `test_S1a`-`test_S1c` |
| J cold restart, invalid and regressing time, hostile strings | J-1 to J-3 | `test_J1_*`, `TestBoundaries`, `TestClockAndParsing` |
| K interruption: crash inside and after the verification transaction, repair of a stranded incident, notification intent, claim and send interrupted, bounded attempts, holder replaced mid-action, store written by the previous version | K-1 to K-9 | `TestReviewRound3` (`test_T1*`, `test_T2*`, `test_T3*`, `test_T4`, `test_T5` sweep of 48 crash combinations) |
| L documented limitations | L-1 to L-7 | (demonstrated, not fixed) |
| Resource cleanup | – | `test_R9a`-`test_R9c` |

## How the local results were produced

Run by the implementer on 2026-12-06 in a Linux container (Ubuntu 24.04.5; CPython 3.11.18, 3.12.3 and 3.13.18; SQLite 3.45.1 and 3.53.1), on the exact tree of the delivered archive:

- `python3.11`, `python3.12`, `python3.13`: `-W always::ResourceWarning -m unittest discover -s tests` passed 145/145 on each with no `ResourceWarning` in the output; `demo/run_demos.py` produced byte-identical `results.json` and `summary.md` on each, identical to the committed `demo/results/`.
- The same tree was copied, owned by an unprivileged user, and run as that user (uid 65534) inside an empty network namespace (`unshare -n`): 145/145 tests passed and the demonstration results were byte-identical. In that namespace an outbound connection fails with "network is unreachable" before any packet leaves.
- The privacy scan was also run with the author's private denylist (P-5) loaded from a file outside the repository: 0 findings. That run is the implementer's own check, not an independent review.

The ledger uses `synchronous=FULL`, so on a disk-backed temporary directory the suite is dominated by fsync time (minutes); with the temporary directory on a memory file system it takes seconds. Neither figure is a performance or durability claim.

CI (`.github/workflows/ci.yml`) runs the tests and fails on any `ResourceWarning`, runs the privacy scan self-test and scan, the credential gate and the demonstrations, then compares the demonstration results with the committed copy. CI uses the in-process guards only; it does not create a network namespace. No CI run exists for this version yet.

## Not covered

Real services, real probes, real notification delivery, multi-host deployment, long-duration soak, performance, and anything listed in [known-limitations.md](known-limitations.md).
