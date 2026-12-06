"""Synthetic lab wiring: one simulated environment, its telemetry, a watchdog and a controller.

`Lab.step(dt)` advances the fake clock by `dt`, delivers the simulated telemetry to the controller,
lets the watchdog beat, runs one controller tick, then lets the watchdog check the controller heartbeat.

Resources. A Lab owns two SQLite connections (ledger and watchdog). `close()` is idempotent and closes
both; `with Lab() as lab:` does it on every path. If no directory is given the Lab creates a temporary
one and removes it on close; a directory passed by the caller is left in place for the caller to
remove (used for cold-restart scenarios). Nothing outside that directory is read or written. If
construction fails part-way, whatever was opened is closed before the exception leaves.
"""
import json
import os
import tempfile

from .clock import FakeClock
from .controller import Config, Controller
from .dag import DEFAULT_DEPS, DependencyGraph
from .ledger import Ledger
from .policy import load_policy
from .sim import FakeNotifier, Prober, SimInfra
from .watchdog import Watchdog

DEFAULT_POLICY = {
    "version": "p-1",
    "kill_switch": False,
    "scope": ["consumer", "database", "inference", "orchestration", "storage"],
    "allow": [
        {"target": "storage", "action": "remount_volume", "risk": "ROUTINE"},
        {"target": "database", "action": "restart_service", "risk": "ROUTINE"},
        {"target": "database", "action": "promote_replica", "risk": "HIGH"},
        {"target": "orchestration", "action": "recycle_relay", "risk": "ROUTINE"},
        {"target": "inference", "action": "restart_service", "risk": "ROUTINE"},
        {"target": "consumer", "action": "restart_service", "risk": "ROUTINE"},
    ],
}


class Lab:
    def __init__(self, directory=None, config=None, deps=None, policy=None, owner="ctl-a"):
        self._tmp = None
        self.ledger = None
        self.watchdog = None
        self.closed = False
        try:
            if directory is None:
                self._tmp = tempfile.TemporaryDirectory(prefix="selfheal-lab-")
                directory = self._tmp.name
            self.dir = str(directory)
            self.clock = FakeClock(0.0)
            self.graph = DependencyGraph(deps or DEFAULT_DEPS)
            self.policy_path = os.path.join(self.dir, "policy.json")
            self.write_policy(policy or DEFAULT_POLICY)
            self.ledger_path = os.path.join(self.dir, "ledger.sqlite")
            self.infra = SimInfra(self.graph, self.clock)
            self.prober = Prober(self.infra, self.clock)
            self.notifier = FakeNotifier()
            self.watchdog_notifier = FakeNotifier()
            self.approvals = {}
            self.config = config or Config()
            self.watchdog_enabled = True
            self.telemetry_enabled = True
            self.ledger = Ledger(self.ledger_path)
            self.watchdog = Watchdog(self.ledger_path, self.watchdog_notifier, self.config.watchdog_stale)
            self.controller = self.new_controller(owner)
            self.ingest_results = []
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def new_controller(self, owner):
        return Controller(self.ledger, self.graph, self.policy, self.infra, self.prober, self.notifier,
                          self.config, approval_source=self.approvals.get, owner=owner)

    def policy(self):
        return load_policy(self.policy_path, self.graph.targets)

    def write_policy(self, obj):
        data = obj if isinstance(obj, (bytes, str)) else json.dumps(obj)
        with open(self.policy_path, "w" if isinstance(data, str) else "wb") as f:
            f.write(data)

    def set_policy(self, **changes):
        p = dict(DEFAULT_POLICY, **changes)
        self.write_policy(p)

    def deliver(self):
        if not self.telemetry_enabled:
            return
        now = self.clock.now()
        for obs in self.infra.telemetry():
            self.ingest_results.append(self.controller.ingest(json.dumps(obs), now))

    def step(self, dt=5.0, controller=None):
        self.clock.advance(dt)
        now = self.clock.now()
        self.deliver()
        if self.watchdog_enabled:
            self.watchdog.beat(now)
        result = (controller or self.controller).tick(now)
        if self.watchdog_enabled:
            self.watchdog.check(now)
        return result

    def run(self, seconds, dt=5.0):
        out = None
        for _ in range(int(seconds // dt)):
            out = self.step(dt)
        return out

    def events(self, kind=None, target=None):
        return self.ledger.events(kind=kind, target=target)

    def close(self):
        """Idempotent: close the watchdog and ledger connections, then remove an owned temporary directory."""
        if self.closed:
            return
        self.closed = True
        for part in (self.watchdog, self.ledger):
            if part is not None:
                part.close()
        if self._tmp is not None:
            self._tmp.cleanup()
