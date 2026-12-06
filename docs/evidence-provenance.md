# Evidence provenance

| Claim area | Source | How it was checked | Class |
|---|---|---|---|
| Lab behavior (all scenarios, counts in test-coverage.md) | This repository | Unit tests and deterministic demonstrations, run locally on three Python versions and as an unprivileged user without network | TESTED (synthetic) |
| Historical cases R1, R2, R3, R7, R8 | The author's private sanitized reliability record (2026-12-03), compiled from the author's operating notes | Not re-executed. Wording and limits copied from the record's own classes | OBSERVED / ARTIFACT, as labeled per case |
| Historical controls (kill switches, approval gate, idempotency, durable-first errors) | Same record, from workflow artifacts | Existence only; outcomes not re-verified | ARTIFACT |
| Design requirements and acceptance scenarios A-J | The author's engineering specification for this repository (2026-12-05) | Each scenario mapped to tests and demonstrations | DESIGN |

Roles: the author set the architecture, requirements and acceptance scenarios. The implementation and the tests were written with AI assistance (Claude). A second AI provider (ChatGPT) reviews the exact archive before any release decision; its reviews of v0.1.0 and v0.1.1 reproduced the results and found four and then three control defects, recorded in [review-history.md](review-history.md).

What this repository does not claim: production use, a recovery-time objective, exactly-once effects, tamper-proof audit, real failover, protection of real systems, or any result from the historical system beyond what the cases state. A parallel reconciliation of the historical record was still pending when v0.1.2 was built; no newer historical result is included.
