"""Simulated infrastructure, telemetry, independent probe and notifier.

Nothing in this module touches the host: no processes, no files, no sockets, no real services. A
"modeled effect" is a method call that changes in-memory state and is counted in `effects`, so tests
can assert exactly how many effects happened, not what a log line says.

Faults are injected per target:
  down          liveness fails until fixed by an allowed remediation (after `fix_after` effects;
                fix_after=None means the remediation never helps: a persistent failure)
  unready       readiness fails (same fixing rules)
  nonfunctional the service is alive and ready but does not do its job (functional check fails)
  lying         remediation returns OK but changes nothing
  error_fixes   remediation returns ERROR but does fix the fault
Effect-boundary guard. Every modeled effect is a conditional operation checked at the instant of the
call, so it does not depend on what the controller believed a moment earlier. The call returns
"GUARD_REFUSED:<reason>" and changes nothing when:
  STALE_FENCING_TOKEN   the caller's fencing token (its lease epoch) is lower than one already seen
  UPSTREAM_NOT_READY    a dependency of the target is not healthy
  TARGET_HEALTHY        a repair action is aimed at a target that is healthy now
  PRIMARY_ALIVE / PRIMARY_STILL_WRITER / REPLICA_NOT_READY   promotion would be unsafe
So inside this model a promotion can never add a second writer or run on failed storage, a recovered
target is not restarted, and a controller that lost its lease to one the target has already heard from
cannot act. The adapter also refuses any action whose built-in risk floor is HIGH unless the caller
states it holds an approval. This models what a real target or data layer would have to enforce.

Telemetry faults are separate from service faults: the collector can stop (no telemetry at all), one
target can go blind (no telemetry for it), or telemetry can misreport a target (`telemetry_override`),
which models a network partition between the collector and a service that is in fact still running.
"""
from .model import COLLECTOR, ProbeResult
from .policy import ACTIONS, compatible, floor_risk

FIXING = frozenset({"restart_service", "remount_volume", "recycle_relay"})


class ProbeUnavailable(Exception):
    pass


class NotifyError(Exception):
    pass


class SimInfra:
    def __init__(self, graph, clock):
        self.graph = graph
        self.clock = clock
        self.own = {t: {"up": True, "ready": True, "functional": True} for t in graph.targets}
        self.faults = {}
        self.effects = []              # (action_key, target, action, at, result): effects that were applied
        self.refusals = []             # (action_key, target, action, at, reason): calls refused, nothing changed
        self._by_key = {}
        self.fence_epoch = 0           # highest fencing token seen at the effect boundary
        self.collector_up = True
        self.blind = set()
        self.telemetry_override = {}   # target -> {signal: bool}
        self.lookup_unknown = False
        self.primary_alive = True
        self.replica_ready = True
        self.writers = {"primary"}
        self._seq = 0

    # ----- faults -----
    def inject(self, target, mode, fix_after=1):
        assert target in self.graph.targets and mode in ("down", "unready", "nonfunctional", "lying", "error_fixes")
        self.faults[target] = {"mode": mode, "remaining": fix_after}
        if mode == "down":
            self.own[target]["up"] = False
            if target == "database":
                self.primary_alive = False
                self.writers.discard("primary")
        elif mode == "unready":
            self.own[target]["ready"] = False
        else:
            self.own[target]["functional"] = False

    def clear(self, target):
        """The fault goes away by itself (a transient fault)."""
        self.faults.pop(target, None)
        self.own[target] = {"up": True, "ready": True, "functional": True}
        if target == "database" and not self.primary_alive:
            self.primary_alive = True
            if "replica" not in self.writers:
                self.writers.add("primary")

    def effective(self, t) -> bool:
        s = self.own[t]
        return s["up"] and s["ready"] and s["functional"] and all(self.effective(u) for u in self.graph.direct(t))

    # ----- telemetry (the controller's only routine view) -----
    def telemetry(self) -> list:
        now = self.clock.now()
        out = []
        if not self.collector_up:
            return out
        self._seq += 1
        out.append({"obs_id": f"c-{self._seq}", "target": COLLECTOR, "signal": "liveness", "ok": True,
                    "observed_at": now, "seq": self._seq})
        for t in self.graph.order:
            if t in self.blind:
                continue
            s = self.own[t]
            ups = all(self.effective(u) for u in self.graph.direct(t))
            sig = {"liveness": s["up"], "readiness": s["up"] and s["ready"] and ups,
                   "functional": self.effective(t)}
            sig.update(self.telemetry_override.get(t, {}))
            for name in ("liveness", "readiness", "functional"):
                self._seq += 1
                out.append({"obs_id": f"o-{self._seq}", "target": t, "signal": name, "ok": sig[name],
                            "observed_at": now, "seq": self._seq})
        return out

    # ----- modeled effects -----
    def _guard(self, target, action, fence):
        if fence is not None:
            if fence < self.fence_epoch:
                return "STALE_FENCING_TOKEN"
            self.fence_epoch = fence
        if not all(self.effective(u) for u in self.graph.direct(target)):
            return "UPSTREAM_NOT_READY"
        if action == "promote_replica":
            return ("PRIMARY_ALIVE" if self.primary_alive else "PRIMARY_STILL_WRITER" if "primary" in self.writers
                    else "REPLICA_NOT_READY" if not self.replica_ready else None)
        if all(self.own[target].values()):
            return "TARGET_HEALTHY"
        return None

    def execute(self, target, action, action_key, approved=False, fence=None) -> str:
        if not isinstance(target, str) or not isinstance(action, str) \
                or target not in self.graph.targets or action not in ACTIONS or not compatible(target, action):
            raise ValueError("NOT_A_MODELED_ACTION")
        if floor_risk(action) == "HIGH" and approved is not True:
            raise ValueError("HIGH_ACTION_WITHOUT_APPROVAL")
        if fence is not None and (isinstance(fence, bool) or not isinstance(fence, int) or fence < 0):
            raise ValueError("BAD_FENCING_TOKEN")
        reason = self._guard(target, action, fence)
        if reason:
            self.refusals.append((action_key, target, action, self.clock.now(), reason))
            return "GUARD_REFUSED:" + reason
        result = "OK"
        if action == "promote_replica":
            self.writers.add("replica")
            self.own[target] = {"up": True, "ready": True, "functional": True}
            self.faults.pop(target, None)
        else:
            f = self.faults.get(target)
            if f and action in FIXING:
                if f["mode"] == "lying":
                    pass
                elif f["remaining"] is not None:
                    f["remaining"] -= 1
                    if f["remaining"] <= 0:
                        self.clear(target)
                if f["mode"] == "error_fixes":
                    result = "ERROR"
        self.effects.append((action_key, target, action, self.clock.now(), result))
        self._by_key[action_key] = result
        return result

    def lookup(self, action_key, fence=None) -> str:
        """Reconciliation query: did the effect with this key happen? APPLIED and NOT_APPLIED are authoritative
        answers from the target's own record; UNKNOWN means the target cannot say."""
        if type(fence) is int and fence > self.fence_epoch:
            self.fence_epoch = fence       # the target has now heard from this lease holder
        if self.lookup_unknown:
            return "UNKNOWN"
        return "APPLIED" if action_key in self._by_key else "NOT_APPLIED"

    def effect_count(self, target=None, action=None) -> int:
        return sum(1 for _, t, a, _, _ in self.effects if (target is None or t == target) and (action is None or a == action))


class Prober:
    """Independent functional probe. It reads the simulated service directly, not the telemetry pipeline
    and not the return code of an action. Faults: stale timestamps, answering for the wrong target, or
    being unavailable."""

    def __init__(self, infra, clock):
        self.infra = infra
        self.clock = clock
        self.mode = None          # None, "stale", "wrong_target", "unavailable"

    def probe(self, target) -> ProbeResult:
        if self.mode == "unavailable":
            raise ProbeUnavailable()
        now = self.clock.now()
        if self.mode == "wrong_target":
            other = sorted(self.infra.graph.targets - {target})[0]
            return ProbeResult(other, self.infra.effective(other), now)
        at = max(0.0, now - 3600.0) if self.mode == "stale" else now
        return ProbeResult(target, self.infra.effective(target), at)

    def primary_alive(self):
        if self.mode == "unavailable":
            raise ProbeUnavailable()
        return self.infra.primary_alive

    def replica_ready(self):
        if self.mode == "unavailable":
            raise ProbeUnavailable()
        return self.infra.replica_ready

    def writer_count(self):
        if self.mode == "unavailable":
            raise ProbeUnavailable()
        return len(self.infra.writers)

    def primary_fenced(self):
        if self.mode == "unavailable":
            raise ProbeUnavailable()
        return "primary" not in self.infra.writers


class FakeNotifier:
    """Records notification intents. No message ever leaves the process."""

    def __init__(self):
        self.fail = False
        self.sent = []

    def send(self, kind, key, target=None):
        if self.fail:
            raise NotifyError()
        self.sent.append((kind, key, target))
