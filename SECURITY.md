# Security

This is an offline, synthetic lab. It holds no real keys, credentials, endpoints or production data. The approval key is derived from a public seed and protects nothing, and the notifier and every service are simulated.

Do not connect it to real infrastructure as-is: telemetry is not authenticated, the approval key is public, the operator release call has no authentication, the watchdog shares the controller's host and file, and the audit chain is tamper-evident only against naive edits. See [docs/safety-boundary.md](docs/safety-boundary.md), [docs/threat-model.md](docs/threat-model.md) and [docs/known-limitations.md](docs/known-limitations.md).

To report a defect in the lab logic, open an issue with a minimal reproduction using the synthetic fixtures. Examples of such a defect: a way to make the controller invoke a modeled effect without a confirmed fault, a valid approval or the lease; to retry an indeterminate effect; or to declare a target healthy without a valid probe. Do not include real identifiers or secrets.
