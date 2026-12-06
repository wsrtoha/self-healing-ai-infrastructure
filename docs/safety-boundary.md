# Safety boundary

## What the lab touches

- Its own temporary directory: a SQLite ledger file and a policy JSON file. `Lab` creates the directory with `tempfile.mkdtemp`; the caller owns it.
- In-memory Python objects in `selfheal/sim.py`.

## What it does not touch, and how that is checked

| Not touched | Enforcement in this repository |
|---|---|
| Processes, shells, services, containers | No process module is imported. `tests/test_selfheal.py::test_S1_no_host_access_in_library` parses every library file and fails on imports of `subprocess`, `socket`, `urllib`, `http`, `ctypes`, `multiprocessing`, `shutil`, `asyncio`, `pty` and others, and on calls to `eval`, `exec`, `compile`, `__import__`, `os.system`, `os.popen`, `os.fork`, `os.kill`, `os.remove`, `os.rename` and similar. |
| Network | Same static test. The demonstration harness also replaces socket connect and subprocess entry points with counters that refuse the call; the results record 0 attempts. Locally the demonstrations were also run as an unprivileged user inside an empty network namespace (`unshare -n`), where outbound connections fail at the OS level; see [test-coverage.md](test-coverage.md). |
| Arbitrary actions | The action set is closed (`restart_service`, `recycle_relay`, `remount_volume`, `promote_replica`). Policy entries are exactly `{target, action, risk}` with string values; any other key, type, unknown action or unknown target is rejected. The simulated adapter refuses anything outside the set. |
| Weakening by configuration | Each action has a built-in minimum risk and a fixed set of compatible targets. A policy file that lowers the risk of promotion or pairs an action with the wrong target is refused whole, and the controller holds. The controller and the adapter enforce the same floor independently of the parser. |
| Real credentials | None exist. The only key is `FIXTURE_KEY`, derived from a public seed and labeled as fixture authority. |
| Real notifications | `FakeNotifier` appends to a list. |
| Destructive operations | None are modeled: no reset, no deletion, no real failover. `promote_replica` changes an in-memory writer set. |

The static test checks the library package (`selfheal/`). The test and demonstration code use `tempfile`, `os.symlink`, `os.mkdir` and `threading` to build fixtures inside temporary directories, and the credential gate invokes the `detect-secrets` tool.

## What a real deployment would need that this lab does not have

Conditional operations and fencing tokens honored by the real targets; an outcome lookup the targets answer truthfully; probes whose answers can be trusted; authenticated telemetry; an approval authority whose key is not public; an operator interface with its own authentication; a watchdog on separate infrastructure; fencing that is enforced by the storage or database layer, not checked after the fact; idempotency keys honored by the real target; review of every adapter against the systems it touches. None of these are claimed here.
