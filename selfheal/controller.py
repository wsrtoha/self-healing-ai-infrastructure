"""Remediation controller: observe, assess, diagnose, decide, act (modeled), verify, audit.

One `tick(now)` is one deterministic evaluation step. The steps are separate and each leaves a durable
event before the next one starts:

  lease      only the holder of the ledger lease acts; taking over from another holder first reconciles
             what that holder left behind (RESERVED -> ABANDONED, STARTED -> lookup or INDETERMINATE)
  hold       no policy, no fresh collector heartbeat, or no fresh watchdog heartbeat -> HOLD, no effects
  assess     per target from fresh telemetry only: UNKNOWN / UNHEALTHY / DEGRADED / HEALTHY
  diagnose   a target whose upstream is not HEALTHY is suppressed; only root targets are candidates
  decide     hysteresis, incident, kill switch, scope, allowlist, budgets, backoff, circuit breaker,
             independent confirmation of the fault (telemetry alone never triggers an effect),
             approval (HIGH risk), failover preconditions
  act        reserve (one transaction) -> recheck everything against fresh state, including a new
             independent probe of the target and of every upstream, the policy content digest and, for
             failover, primary down, primary fenced and replica ready -> mark STARTED (one transaction)
             -> invoke the modeled effect -> record the reported result
  act        (continued) the effect itself is conditional at the target (fencing token = lease epoch,
             upstream ready, target still faulty, failover safe). No answer from the adapter (an exception
             or an unrecognized value) is not a failure: the outcome is looked up. APPLIED goes on to
             verification, an authoritative NOT_APPLIED is a known non-execution and may be retried within
             the budget, UNKNOWN is held for an operator
  verify     after a settle delay, an independent probe (never the action's return code) must return a
             well-formed result for the same target, healthy, with a timestamp after the effect and
             inside the freshness window
  escalate   durable record first: the incident transition, its audit event and the notification intent
             commit together; delivery happens afterwards, at least once, with a stable key and a bounded
             number of attempts

Interruption. Every state change that belongs together commits in one transaction (action result, breaker,
incident state, audit event, notification intent). The only states that can be left behind by a crash are
the ones that exist on purpose around the effect and around a send: RESERVED, STARTED, a notification in
INTENT or SENDING. Each tick starts by reconciling those, whoever left them, and by repairing an incident
whose state does not match its actions.

The modeled effect is a call to the simulated adapter. There is no command, shell, path or URL anywhere.
"""
import json
from contextlib import contextmanager
import sqlite3
import uuid
from dataclasses import dataclass

from . import canon
from .clock import ClockError, check_time, in_time_range
from .ledger import LedgerError
from .model import COLLECTOR, ParseError, parse_observation, well_formed_probe
from .policy import Policy, check_approval, floor_risk

PROBLEM = ("UNHEALTHY", "DEGRADED")
FAILOVER_UNSAFE = frozenset({"PRIMARY_REACHABLE_PARTITION_SUSPECTED", "PRIMARY_NOT_FENCED", "REPLICA_NOT_READY",
                             "FAILOVER_PROBE_UNAVAILABLE", "FAILOVER_PROBE_MALFORMED"})
KNOWN_RESULTS = ("OK", "ERROR")          # answers the target actually gave; anything else is "no answer"
GUARD_REASONS = frozenset({"STALE_FENCING_TOKEN", "UPSTREAM_NOT_READY", "TARGET_HEALTHY", "PRIMARY_ALIVE",
                           "PRIMARY_STILL_WRITER", "REPLICA_NOT_READY"})


class _LeaseLost(Exception):
    """This controller no longer holds the lease. It stops writing; the holder reconciles what is left."""


class SimulatedCrash(Exception):
    """Raised by fault injection to stop the controller at a named point, as a process crash would."""


@dataclass(frozen=True)
class Config:
    freshness: float = 30.0
    confirm_count: int = 2
    confirm_seconds: float = 10.0
    settle: float = 5.0
    max_attempts: int = 3
    target_budget: int = 5
    budget_window: float = 3600.0
    backoff_base: float = 10.0
    backoff_cap: float = 300.0
    max_reservations: int = 12       # reservations per incident (including abandoned ones) before escalation
    breaker_threshold: int = 3
    breaker_cooldown: float = 120.0
    breaker_cooldown_max: float = 1920.0
    watchdog_stale: float = 60.0
    require_watchdog: bool = True
    lease_ttl: float = 30.0
    notify_retries: int = 3
    notify_backoff: float = 10.0

    def __post_init__(self):
        for name in ("confirm_count", "max_attempts", "target_budget", "max_reservations", "breaker_threshold", "notify_retries"):
            v = getattr(self, name)
            if type(v) is not int or not 1 <= v <= 1000:
                raise ValueError("BAD_CONFIG:" + name)
        for name in ("freshness", "confirm_seconds", "settle", "budget_window", "backoff_base", "backoff_cap",
                     "breaker_cooldown", "breaker_cooldown_max", "watchdog_stale", "lease_ttl", "notify_backoff"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not in_time_range(v) or v <= 0:
                raise ValueError("BAD_CONFIG:" + name)
        if self.backoff_cap < self.backoff_base or self.breaker_cooldown_max < self.breaker_cooldown:
            raise ValueError("BAD_CONFIG:cap_below_base")
        if type(self.require_watchdog) is not bool:
            raise ValueError("BAD_CONFIG:require_watchdog")


def backoff(n: int, base: float, cap: float) -> float:
    """Delay before attempt n+1 after n started attempts. Exponent is clamped, so huge n cannot overflow."""
    if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
        return 0.0
    return float(min(cap, base * (2 ** min(n - 1, 62))))


def evidence_digest(incident_id, target, attempt, status, policy_digest) -> str:
    """What an approval is bound to: this incident, target and attempt, the assessed status, and the exact
    policy content (its digest), so an approval dies when the policy file changes even without a new version."""
    return canon.digest({"incident_id": incident_id, "target": target, "attempt": attempt,
                         "status": status, "policy_digest": policy_digest})


class Controller:
    def __init__(self, ledger, graph, policy_source, adapter, prober, notifier, config=None,
                 approval_source=None, owner=None):
        self.ledger = ledger
        self.graph = graph
        self.policy_source = policy_source          # () -> (Policy | None, error code | None)
        self.adapter = adapter
        self.prober = prober
        self.notifier = notifier
        self.cfg = config or Config()
        self.approval_source = approval_source or (lambda incident_id: None)
        self.owner = owner or uuid.uuid4().hex[:12]
        self.crash_at = set()                       # fault injection points
        self.epoch = None
        self._noted = set()

    # ------------------------------------------------------------------ input
    def ingest(self, raw, now) -> str:
        now = check_time(now)
        try:
            obs = parse_observation(raw, now, self.graph.targets)
        except ParseError as e:
            try:
                self.ledger.append(now, "OBSERVATION_REJECTED", detail={"code": e.code})
            except LedgerError:
                pass
            return "REJECTED:" + e.code
        try:
            return self.ledger.ingest(obs, now)
        except LedgerError as e:
            return "NOT_STORED:" + e.code

    # ------------------------------------------------------------------ assessment
    def _fresh(self, rec, now):
        return rec is not None and 0 <= now - rec["observed_at"] <= self.cfg.freshness

    def telemetry_ok(self, now) -> bool:
        c = self.ledger.latest(COLLECTOR, "liveness")
        return self._fresh(c, now) and c["ok"]

    def assess(self, now) -> dict:
        """Base status per target from fresh telemetry only. (status, reason)."""
        out = {}
        tel = self.telemetry_ok(now)
        for t in self.graph.order:
            if not tel:
                out[t] = ("UNKNOWN", "TELEMETRY_LOST")
                continue
            live = self.ledger.latest(t, "liveness")
            if not self._fresh(live, now):
                out[t] = ("UNKNOWN", "NO_FRESH_LIVENESS")
            elif not live["ok"]:
                out[t] = ("UNHEALTHY", "NOT_LIVE")
            else:
                ready, func = self.ledger.latest(t, "readiness"), self.ledger.latest(t, "functional")
                if not self._fresh(ready, now) or not self._fresh(func, now):
                    out[t] = ("UNKNOWN", "NO_FRESH_READINESS_OR_FUNCTION")
                elif not ready["ok"]:
                    out[t] = ("DEGRADED", "NOT_READY")
                elif not func["ok"]:
                    out[t] = ("DEGRADED", "NOT_FUNCTIONAL")
                else:
                    out[t] = ("HEALTHY", "FRESH_OK")
        return out

    def diagnose(self, base) -> dict:
        """For each target: None if it may be a remediation candidate, else the upstream that blocks it."""
        out = {}
        for t in self.graph.order:
            bad = sorted(u for u in self.graph.upstream(t) if base[u][0] != "HEALTHY")
            out[t] = None if not bad else [u for u in self.graph.order if u in bad][0]
        return out

    def status(self, now) -> dict:
        """Reported status: HOLD for a system hold; incident overlays; else the base status."""
        hold = self._system_hold(now)
        base = self.assess(now)
        out = {}
        for t in self.graph.order:
            inc = self.ledger.open_incident(t)
            if hold:
                out[t] = "HOLD"
            elif inc and inc["state"] in ("HOLD", "ESCALATED"):
                out[t] = inc["state"]
            elif inc and inc["state"] in ("ACTING", "RECOVERING"):
                out[t] = "RECOVERING"
            else:
                out[t] = base[t][0]
        return out

    def _policy(self):
        """(Policy, None) or (None, code). A faulty or malformed policy source is the same as no policy."""
        try:
            got = self.policy_source()
        except Exception:
            return None, "POLICY_SOURCE_ERROR"
        if isinstance(got, tuple) and len(got) == 2 and isinstance(got[0], Policy) and got[1] is None:
            return got
        if isinstance(got, tuple) and len(got) == 2 and got[0] is None and isinstance(got[1], str) and got[1].startswith("POLICY_"):
            return None, got[1][:60]
        return None, "POLICY_UNAVAILABLE"

    def _system_hold(self, now):
        policy, err = self._policy()
        if policy is None:
            return err or "POLICY_UNAVAILABLE"
        if not self.telemetry_ok(now):
            return "TELEMETRY_LOST"
        if self.cfg.require_watchdog:
            w = self.ledger.heartbeat_at("watchdog", "watchdog_beat")
            if w is None or not (0 <= now - w <= self.cfg.watchdog_stale):
                return "WATCHDOG_LOST"
        return None

    # ------------------------------------------------------------------ lease and reconciliation
    def _acquire_lease(self, now) -> bool:
        with self.ledger.tx() as c:
            last = c.execute("SELECT v FROM meta WHERE k='last_tick'").fetchone()
            if last and now < float(last[0]):
                raise ClockError("CLOCK_REGRESSION")       # rolls back; nothing is written
            c.execute("INSERT INTO meta VALUES('last_tick',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (repr(now),))
            row = c.execute("SELECT v FROM meta WHERE k='lease'").fetchone()
            cur = json.loads(row[0]) if row else None
            if cur and cur["owner"] != self.owner and cur["until"] > now:
                return False
            takeover = cur is None or cur["owner"] != self.owner or self.epoch != cur["epoch"]
            epoch = (cur["epoch"] + 1) if (cur and takeover) else (cur["epoch"] if cur else 1)
            lease = {"owner": self.owner, "epoch": epoch, "until": now + self.cfg.lease_ttl}
            c.execute("INSERT INTO meta VALUES('lease',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                      (canon.canonical(lease).decode(),))
            if takeover:
                self.ledger._append(c, now, "LEASE_ACQUIRED", detail={"epoch": epoch})
        if takeover:
            self.epoch = epoch
        return True

    def _lease_epoch_ok(self, c, now) -> bool:
        row = c.execute("SELECT v FROM meta WHERE k='lease'").fetchone()
        if not row:
            return False
        lease = json.loads(row[0])
        return lease["epoch"] == self.epoch and lease["owner"] == self.owner and lease["until"] > now

    @contextmanager
    def _tx(self, now):
        """Every write of the control loop goes through here: a transaction that first checks, inside itself,
        that this controller still holds the lease. A holder that lost it writes nothing more and its tick
        ends; the new holder reconciles whatever it left."""
        with self.ledger.tx() as c:
            if not self._lease_epoch_ok(c, now):
                raise _LeaseLost()
            yield c

    def _reconcile(self, now):
        """Runs at the start of every tick. Ticks are sequential, so any RESERVED or STARTED row found here was
        left by an interrupted pipeline (a crash, a store error, a previous lease holder)."""
        for a in self.ledger.actions(states=["RESERVED"]):
            with self._tx(now) as c:
                c.execute("UPDATE actions SET state='ABANDONED', outcome='EFFECT_NOT_INVOKED', finished_at=? "
                          "WHERE action_key=? AND state='RESERVED'", (now, a["action_key"]))
                c.execute("UPDATE incidents SET state='OPEN' WHERE incident_id=? AND state='ACTING'", (a["incident_id"],))
                if a["trial"]:
                    c.execute("UPDATE breakers SET state='OPEN' WHERE target=? AND state='HALF_OPEN'", (a["target"],))
                self.ledger._append(c, now, "RESERVATION_ABANDONED", a["incident_id"], a["target"],
                                    {"action_key": a["action_key"]})
        for a in self.ledger.actions(states=["STARTED"]):
            self._resolve_unknown(a["action_key"], a["incident_id"], a["target"], bool(a["trial"]), now,
                                  applied_label="RECONCILED_APPLIED")
        self._repair(now)

    def _repair(self, now):
        """Deterministic, idempotent repair of an incident whose state does not match its actions. With the
        single-transaction transitions this should not occur; it covers stores written by an older version
        or edited by hand, and it never invokes an effect."""
        rows = self.ledger.con.execute("SELECT incident_id, target, state FROM incidents WHERE state IN ('RECOVERING','ACTING') "
                                       "ORDER BY incident_id").fetchall()
        for iid, t, state in rows:
            acts = self.ledger.actions(incident_id=iid)
            live = [a for a in acts if a["state"] in ("RESERVED", "STARTED", "EFFECT_REPORTED")]
            if state == "RECOVERING" and any(a["state"] == "EFFECT_REPORTED" for a in live):
                continue
            if state == "ACTING" and any(a["state"] in ("RESERVED", "STARTED") for a in live):
                continue
            last = max(acts, key=lambda a: a["attempt"]) if acts else None
            with self._tx(now) as c:
                if last and last["state"] == "EFFECT_REPORTED":
                    self._transition(c, iid, "RECOVERING", "REPAIRED_AWAITING_VERIFICATION", now)
                elif last and last["state"] == "VERIFIED_OK":
                    self._after_verify(c, iid, t, "VERIFIED", now)
                elif last and last["state"] == "VERIFIED_FAIL" and isinstance(last["outcome"], str):
                    self._after_verify(c, iid, t, last["outcome"], now)
                else:
                    self._transition(c, iid, "HOLD", "INCONSISTENT_STATE", now, notify="INCIDENT_HOLD")
                self.ledger._append(c, now, "STATE_REPAIRED", iid, t, {"from": state, "last_action": last["state"] if last else None})
        for (t,) in self.ledger.con.execute(
                "SELECT target FROM breakers WHERE state='HALF_OPEN' AND target NOT IN (SELECT target FROM actions "
                "WHERE trial=1 AND state IN ('RESERVED','STARTED','EFFECT_REPORTED')) ORDER BY target").fetchall():
            with self._tx(now) as c:                    # a half-open breaker with no trial in flight
                c.execute("UPDATE breakers SET state='OPEN' WHERE target=? AND state='HALF_OPEN'", (t,))
                self.ledger._append(c, now, "STATE_REPAIRED", None, t, {"from": "HALF_OPEN", "last_action": None})

    def _lookup(self, key) -> str:
        """Ask the target. The lease epoch goes along as a fencing token, so a target that has answered the
        current holder refuses a later effect from an older one."""
        try:
            try:
                found = self.adapter.lookup(key, fence=self.epoch)
            except TypeError:
                found = self.adapter.lookup(key)
        except Exception:
            return "UNKNOWN"
        return found if isinstance(found, str) and found in ("APPLIED", "NOT_APPLIED") else "UNKNOWN"

    def _resolve_unknown(self, key, iid, t, trial, now, applied_label):
        """The effect was STARTED and no usable answer exists (crash, exception, unrecognized value).
        Ask the target. Never assume either way, never retry on a guess."""
        found = self._lookup(key)
        with self._tx(now) as c:
            if c.execute("SELECT state FROM actions WHERE action_key=?", (key,)).fetchone() != ("STARTED",):
                return
            if found == "APPLIED":
                c.execute("UPDATE actions SET state='EFFECT_REPORTED', result=?, reported_at=?, verify_after=? "
                          "WHERE action_key=? AND state='STARTED'", (applied_label, now, now + self.cfg.settle, key))
                c.execute("UPDATE incidents SET state='RECOVERING' WHERE incident_id=?", (iid,))
                kind = "OUTCOME_RECONCILED_APPLIED"
            elif found == "NOT_APPLIED":
                n = c.execute("SELECT COUNT(*) FROM actions WHERE incident_id=? AND started_at IS NOT NULL", (iid,)).fetchone()[0]
                floor = c.execute("SELECT budget_floor FROM incidents WHERE incident_id=?", (iid,)).fetchone()[0]
                c.execute("UPDATE actions SET state='NOT_APPLIED', outcome='CONFIRMED_NOT_APPLIED', finished_at=? "
                          "WHERE action_key=? AND state='STARTED'", (now, key))
                c.execute("UPDATE incidents SET state='OPEN', reason='EFFECT_CONFIRMED_NOT_APPLIED', next_attempt_at=? "
                          "WHERE incident_id=?", (now + backoff(n - floor, self.cfg.backoff_base, self.cfg.backoff_cap), iid))
                if trial:
                    c.execute("UPDATE breakers SET state='OPEN' WHERE target=?", (t,))
                kind = "OUTCOME_RECONCILED_NOT_APPLIED"
            else:
                c.execute("UPDATE actions SET state='INDETERMINATE', outcome='LOOKUP_UNKNOWN' "
                          "WHERE action_key=? AND state='STARTED'", (key,))
                c.execute("UPDATE incidents SET state='HOLD', reason='INDETERMINATE_EFFECT' WHERE incident_id=?", (iid,))
                if trial:
                    c.execute("UPDATE breakers SET state='OPEN' WHERE target=?", (t,))
                kind = "INDETERMINATE_HOLD"
                self._intent(c, "INDETERMINATE_EFFECT", f"indeterminate:{key}", t, now)
            self.ledger._append(c, now, kind, iid, t, {"action_key": key, "lookup": found})

    # ------------------------------------------------------------------ notifications (durable first)
    def _intent(self, c, kind, key, target, now):
        """Record a notification intent inside the caller's transaction, so it commits with the state change
        it reports. The key is stable: the same event never creates a second intent."""
        if c.execute("SELECT 1 FROM notifications WHERE key=?", (key,)).fetchone() is None:
            c.execute("INSERT INTO notifications(key,kind,target,state,created_at) VALUES(?,?,?,'INTENT',?)",
                      (key, kind, target, now))
            self.ledger._append(c, now, "NOTIFY_INTENT", None, target, {"kind": kind, "key": key})

    def _notify(self, kind, key, target, now):
        with self._tx(now) as c:
            self._intent(c, kind, key, target, now)

    def _deliver(self, key, kind, target, now):
        """One delivery attempt. The attempt is claimed (SENDING, attempts+1) in its own transaction before the
        send, so a crash at any point leaves a row that the next flush can see and that still counts against
        the limit. Delivery is at least once: after a crash between the send and the result the message may be
        sent again under the same key."""
        with self._tx(now) as c:
            row = c.execute("SELECT attempts FROM notifications WHERE key=? AND state IN ('INTENT','FAILED','SENDING') "
                            "AND attempts<? AND next_at<=?", (key, self.cfg.notify_retries, now)).fetchone()
            if row is None:
                return
            wait = min(self.cfg.backoff_cap, self.cfg.notify_backoff * 2 ** row[0])     # 10, 20, 40 ... seconds
            c.execute("UPDATE notifications SET state='SENDING', attempts=attempts+1, next_at=? WHERE key=?", (now + wait, key))
        self._crash("after_notification_claim")
        try:
            self.notifier.send(kind, key, target)
            ok = True
        except Exception:                 # NotifyError or any notifier fault: recorded, never fatal
            ok = False
        self._crash("after_notification_send")
        with self._tx(now) as c:
            c.execute("UPDATE notifications SET state=? WHERE key=? AND state='SENDING'", ("SENT" if ok else "FAILED", key))
            self.ledger._append(c, now, "NOTIFY_SENT" if ok else "NOTIFY_FAILED", None, target, {"key": key})

    def undelivered(self) -> int:
        """Notifications that reached the attempt limit without a recorded delivery. They stay in the ledger;
        nothing sends them again."""
        return self.ledger.con.execute("SELECT COUNT(*) FROM notifications WHERE state='UNCONFIRMED' OR "
                                       "(state='FAILED' AND attempts>=?)", (self.cfg.notify_retries,)).fetchone()[0]

    def _flush_notifications(self, now):
        """Deliver everything that is not finished and due: new intents, failed attempts, and attempts whose
        result was never recorded. Attempts are spaced (notify_backoff, doubling) and bounded by notify_retries
        per notification. A row still SENDING at the limit is closed as UNCONFIRMED: it may or may not have
        been delivered. A row FAILED at the limit stays FAILED: nothing retries it again."""
        rows = self.ledger.con.execute("SELECT key,kind,target,state,attempts FROM notifications WHERE state IN "
                                       "('INTENT','FAILED','SENDING') AND next_at<=? ORDER BY created_at, key", (now,)).fetchall()
        for key, kind, target, state, attempts in rows:
            if attempts < self.cfg.notify_retries:
                self._deliver(key, kind, target, now)
            elif state == "SENDING":
                with self._tx(now) as c:
                    c.execute("UPDATE notifications SET state='UNCONFIRMED' WHERE key=? AND state='SENDING'", (key,))
                    self.ledger._append(c, now, "NOTIFY_UNCONFIRMED", None, target, {"key": key})

    def _note(self, now, kind, incident_id, target, reason):
        """Record a decision once per (incident, kind, reason) per controller run."""
        k = (incident_id, target, kind, reason)
        if k in self._noted:
            return
        with self._tx(now) as c:
            self.ledger._append(c, now, kind, incident_id, target, {"reason": reason})
        self._noted.add(k)

    def _crash(self, point):
        if point in self.crash_at:
            raise SimulatedCrash(point)

    # ------------------------------------------------------------------ main step
    def tick(self, now) -> dict:
        now = check_time(now)          # NaN, negative, infinite or boolean time raises ClockError before any write
        try:
            if not self._acquire_lease(now):
                return {"lease": "NOT_HELD", "hold": None, "status": {}}
            with self._tx(now) as c:
                c.execute("INSERT INTO heartbeats VALUES('controller',?) ON CONFLICT(name) DO UPDATE SET at=excluded.at", (now,))
            self._reconcile(now)
            hold = self._system_hold(now)
            self._record_hold(hold, now)
            base = self.assess(now)
            blocked = self.diagnose(base)
            for a in self.ledger.actions(states=["EFFECT_REPORTED"]):
                if a["verify_after"] <= now:
                    self._verify(a, now)
            policy, _ = self._policy()
            for t in self.graph.order:
                self._step_target(t, base, blocked, policy, hold, now)
            self._flush_notifications(now)
            return {"lease": "HELD", "hold": hold, "status": self.status(now), "undelivered": self.undelivered()}
        except _LeaseLost:
            return {"lease": "LOST", "hold": None, "status": {}}
        except LedgerError as e:
            # Store unavailable: nothing was reserved, so no effect can follow. Best-effort, in-memory intent.
            try:
                self.notifier.send("STORE_UNAVAILABLE", f"store:{e.code}", None)
            except Exception:
                pass
            return {"lease": "UNKNOWN", "hold": e.code, "status": {t: "HOLD" for t in self.graph.order}}

    def _record_hold(self, hold, now):
        with self._tx(now) as c:
            row = c.execute("SELECT v FROM meta WHERE k='hold'").fetchone()
            prev = row[0] if row else ""
            if (hold or "") != prev:
                c.execute("INSERT INTO meta VALUES('hold',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (hold or "",))
                self.ledger._append(c, now, "SYSTEM_HOLD" if hold else "SYSTEM_HOLD_CLEARED", detail={"reason": hold or prev})
                if hold:
                    self._intent(c, "SYSTEM_HOLD", f"hold:{hold}:{now}", None, now)

    def _hysteresis(self, t, status, now):
        with self._tx(now) as c:
            row = c.execute("SELECT bad_since,bad_count,good_count FROM hysteresis WHERE target=?", (t,)).fetchone()
            bad_since, bad, good = row if row else (None, 0, 0)
            if status == "HEALTHY":
                bad_since, bad, good = None, 0, good + 1
            else:
                bad_since = now if bad_since is None else bad_since
                bad, good = bad + 1, 0
            c.execute("INSERT INTO hysteresis VALUES(?,?,?,?,?) ON CONFLICT(target) DO UPDATE SET "
                      "bad_since=excluded.bad_since, bad_count=excluded.bad_count, good_count=excluded.good_count, "
                      "last_status=excluded.last_status", (t, bad_since, bad, good, status))
        confirmed_bad = bad >= self.cfg.confirm_count and now - bad_since >= self.cfg.confirm_seconds
        confirmed_good = good >= self.cfg.confirm_count
        return confirmed_bad, confirmed_good

    def _open(self, t, now, state="OPEN", reason=None):
        with self._tx(now) as c:
            n = c.execute("SELECT COUNT(*) FROM incidents WHERE target=?", (t,)).fetchone()[0] + 1
            iid = f"INC-{t}-{n}"
            try:
                c.execute("INSERT INTO incidents(incident_id,target,state,reason,opened_at) VALUES(?,?,?,?,?)",
                          (iid, t, state, reason, now))
            except sqlite3.IntegrityError:
                return None
            self.ledger._append(c, now, "INCIDENT_OPENED", iid, t, {"state": state, "reason": reason})
            if state == "HOLD":
                self._intent(c, "INCIDENT_HOLD", f"hold:{iid}", t, now)
        return self.ledger.incident(iid)

    def _transition(self, c, iid, state, reason, now, notify=None, **cols):
        """Incident state change, its audit event and its notification intent, inside the caller's transaction."""
        sets = ", ".join(["state=?", "reason=?"] + [f"{k}=?" for k in cols])
        args = [state, reason, *cols.values()]
        if state in ("RESOLVED", "SELF_RESOLVED"):
            sets += ", closed_at=?"
            args.append(now)
        c.execute(f"UPDATE incidents SET {sets} WHERE incident_id=?", (*args, iid))
        target = c.execute("SELECT target FROM incidents WHERE incident_id=?", (iid,)).fetchone()[0]
        self.ledger._append(c, now, "INCIDENT_" + state, iid, target, {"reason": reason})
        if notify:
            self._intent(c, notify, f"{notify.lower()}:{iid}:{reason}", target, now)

    def _set_incident(self, iid, state, reason, now, notify=None, **cols):
        with self._tx(now) as c:
            self._transition(c, iid, state, reason, now, notify, **cols)

    def _started(self, iid) -> int:
        return self.ledger.con.execute("SELECT COUNT(*) FROM actions WHERE incident_id=? AND started_at IS NOT NULL",
                                       (iid,)).fetchone()[0]

    def _step_target(self, t, base, blocked, policy, hold, now):
        status, reason = base[t]
        confirmed_bad, confirmed_good = self._hysteresis(t, status, now)
        inc = self.ledger.open_incident(t)
        if inc is None:
            if not confirmed_bad or hold:
                return
            if blocked[t]:
                self._note(now, "SUPPRESSED_DOWNSTREAM", None, t, f"UPSTREAM_{blocked[t].upper()}")
                return
            if status == "UNKNOWN":
                self._open(t, now, "HOLD", "TARGET_TELEMETRY_MISSING")
                return
            inc = self._open(t, now)
            if inc is None:
                return
        if inc["state"] == "HOLD" and inc["reason"] == "TARGET_TELEMETRY_MISSING" and status != "UNKNOWN":
            self._set_incident(inc["incident_id"], "OPEN", "TELEMETRY_RESTORED", now)
            inc = self.ledger.incident(inc["incident_id"])
        if inc["state"] != "OPEN":
            return
        if status == "HEALTHY":
            if confirmed_good:
                if self._started(inc["incident_id"]) == 0:
                    self._set_incident(inc["incident_id"], "SELF_RESOLVED", "HEALTHY_WITHOUT_ACTION", now)
                else:
                    self._verify_only(inc, t, now)
            return
        self._decide(inc, t, status, blocked, policy, hold, now)

    # ------------------------------------------------------------------ decision
    def _decide(self, inc, t, status, blocked, policy, hold, now):
        iid = inc["incident_id"]
        if hold:
            return self._note(now, "ACTION_BLOCKED", iid, t, hold)
        if policy.kill_switch:
            return self._note(now, "ACTION_BLOCKED", iid, t, "KILL_SWITCH")
        if t not in policy.scope:
            return self._note(now, "ACTION_BLOCKED", iid, t, "OUT_OF_SCOPE")
        if blocked[t]:
            return self._note(now, "ACTION_BLOCKED", iid, t, f"UPSTREAM_{blocked[t].upper()}")
        if status not in PROBLEM:
            return self._note(now, "ACTION_BLOCKED", iid, t, f"STATUS_{status}")
        started = self._started(iid) - inc["budget_floor"]
        if started >= self.cfg.max_attempts:
            return self._set_incident(iid, "ESCALATED", "INCIDENT_BUDGET_EXHAUSTED", now, notify="ESCALATION")
        if inc["attempts"] - inc["reservation_floor"] >= self.cfg.max_reservations:
            return self._set_incident(iid, "ESCALATED", "RESERVATION_BUDGET_EXHAUSTED", now, notify="ESCALATION")
        window = self.ledger.con.execute("SELECT COUNT(*) FROM actions WHERE target=? AND started_at>=?",
                                         (t, now - self.cfg.budget_window)).fetchone()[0]
        if window >= self.cfg.target_budget:
            return self._set_incident(iid, "ESCALATED", "TARGET_BUDGET_EXHAUSTED", now, notify="ESCALATION")
        if now < inc["next_attempt_at"]:
            return
        br = self.ledger.breaker(t)
        trial = False
        if br["state"] in ("OPEN", "HALF_OPEN"):
            if now < br["opened_at"] + br["cooldown"]:
                return self._note(now, "ACTION_BLOCKED", iid, t, "BREAKER_OPEN")
            trial = True
        try:
            approval = self.approval_source(iid)
        except Exception:
            return self._note(now, "APPROVAL_REFUSED", iid, t, "APPROVAL_SOURCE_ERROR")
        if approval is not None:
            action = approval.get("action") if isinstance(approval, dict) else None
            if not isinstance(action, str):
                return self._note(now, "APPROVAL_REFUSED", iid, t, "APPROVAL_MALFORMED")
            risk = policy.risk(t, action)
            if risk != "HIGH":
                return self._note(now, "APPROVAL_REFUSED", iid, t, "APPROVAL_NOT_FOR_HIGH_ACTION")
        else:
            plan = policy.plan(t, "ROUTINE")
            if not plan:
                return self._set_incident(iid, "HOLD", "NO_ALLOWED_ACTION", now, notify="INCIDENT_HOLD")
            action, risk = plan[0], "ROUTINE"
        confirm = self._confirm_fault(t, now)
        if confirm == "TARGET_HEALTHY_BY_PROBE":
            return self._set_incident(iid, "HOLD", "TELEMETRY_DISAGREES_WITH_PROBE", now, notify="INCIDENT_HOLD")
        if confirm:
            return self._set_incident(iid, "HOLD", confirm, now, notify="INCIDENT_HOLD")
        attempt = inc["attempts"] + 1
        if risk == "HIGH" or floor_risk(action) == "HIGH":
            code = check_approval(approval, incident_id=iid, target=t, action=action,
                                  policy_version=policy.version,
                                  evidence_digest=evidence_digest(iid, t, attempt, status, policy.digest),
                                  now=now, revoked=self.ledger.revoked())
            if code is None and self.ledger.con.execute("SELECT 1 FROM nonces WHERE nonce=?",
                                                        (approval["nonce"],)).fetchone():
                code = "APPROVAL_NONCE_USED"
            if code:
                return self._note(now, "APPROVAL_REFUSED", iid, t, code)
            if action == "promote_replica":
                pre = self._failover_precheck(t)
                if pre:
                    return self._set_incident(iid, "HOLD", pre, now, notify="INCIDENT_HOLD")
        high = risk == "HIGH" or floor_risk(action) == "HIGH"
        self._act(inc, t, action, "HIGH" if high else "ROUTINE", approval if high else None, policy, status, trial, now)

    def _confirm_fault(self, t, now):
        """None when a fresh independent probe confirms the fault on `t` and confirms every upstream healthy.
        Telemetry alone never justifies an effect."""
        after = now - self.cfg.freshness
        o = self._probe_outcome(t, after, None, now)
        if o == "VERIFIED":
            return "TARGET_HEALTHY_BY_PROBE"
        if o != "PROBE_FAILED":
            return "FAULT_NOT_CONFIRMED_" + o
        ups = self.graph.upstream(t)
        for u in (x for x in self.graph.order if x in ups):
            ou = self._probe_outcome(u, after, None, now)
            if ou != "VERIFIED":
                return f"UPSTREAM_{u.upper()}_NOT_CONFIRMED_{ou}"
        return None

    def _failover_precheck(self, t):
        """Fresh, independent preconditions for promotion: old primary down and fenced, replica ready."""
        try:
            alive, fenced, ready = self.prober.primary_alive(), self.prober.primary_fenced(), self.prober.replica_ready()
        except Exception:
            return "FAILOVER_PROBE_UNAVAILABLE"
        if not all(type(v) is bool for v in (alive, fenced, ready)):
            return "FAILOVER_PROBE_MALFORMED"      # "false", 0, None are not answers
        if alive:
            return "PRIMARY_REACHABLE_PARTITION_SUSPECTED"
        if not fenced:
            return "PRIMARY_NOT_FENCED"
        if not ready:
            return "REPLICA_NOT_READY"
        return None

    # ------------------------------------------------------------------ action pipeline
    def _act(self, inc, t, action, risk, approval, policy, status, trial, now):
        iid, attempt = inc["incident_id"], inc["attempts"] + 1
        key = f"{iid}#{attempt}"
        if floor_risk(action) == "HIGH" and approval is None:      # defense in depth: never trust the caller's risk
            return self._note(now, "ACTION_BLOCKED", iid, t, "HIGH_ACTION_WITHOUT_APPROVAL")
        try:
            with self._tx(now) as c:
                cur = c.execute("SELECT state, attempts FROM incidents WHERE incident_id=?", (iid,)).fetchone()
                if cur != ("OPEN", inc["attempts"]):
                    raise sqlite3.IntegrityError("STATE_CHANGED")
                c.execute("INSERT INTO actions(action_key,incident_id,target,action,risk,attempt,state,policy_version,"
                          "approval_nonce,trial,reserved_at,lease_epoch) VALUES(?,?,?,?,?,?,'RESERVED',?,?,?,?,?)",
                          (key, iid, t, action, risk, attempt, policy.version,
                           approval["nonce"] if approval else None, int(trial), now, self.epoch))
                if approval:
                    c.execute("INSERT INTO nonces VALUES(?,?,?)", (approval["nonce"], approval["approval_id"], now))
                if trial:
                    c.execute("UPDATE breakers SET state='HALF_OPEN' WHERE target=?", (t,))
                c.execute("UPDATE incidents SET state='ACTING', attempts=? WHERE incident_id=?", (attempt, iid))
                self.ledger._append(c, now, "ACTION_RESERVED", iid, t,
                                    {"action_key": key, "action": action, "risk": risk, "trial": trial})
        except sqlite3.IntegrityError as e:
            self._note(now, "RESERVATION_REFUSED", iid, t, str(e).split(":")[0][:40])
            return
        self._crash("after_reserve")
        problem = self._recheck(t, action, risk, approval, policy, iid, attempt, status, now)
        if problem:
            with self._tx(now) as c:
                if c.execute("UPDATE actions SET state='ABANDONED', outcome=?, finished_at=? WHERE action_key=? "
                             "AND state='RESERVED'", ("PRECHECK_" + problem, now, key)).rowcount != 1:
                    return
                unsafe = problem in FAILOVER_UNSAFE
                c.execute("UPDATE incidents SET state=?, reason=? WHERE incident_id=?",
                          ("HOLD" if unsafe else "OPEN", problem if unsafe else None, iid))
                if trial:
                    c.execute("UPDATE breakers SET state='OPEN' WHERE target=?", (t,))
                self.ledger._append(c, now, "PRECHECK_ABORTED", iid, t, {"action_key": key, "reason": problem})
                if unsafe:
                    self._intent(c, "INCIDENT_HOLD", f"hold:{iid}:{problem}", t, now)
            return
        try:
            with self._tx(now) as c:
                n = c.execute("UPDATE actions SET state='STARTED', started_at=? WHERE action_key=? AND state='RESERVED'",
                              (now, key)).rowcount
                if n != 1:
                    raise sqlite3.IntegrityError("NOT_RESERVED")
                self.ledger._append(c, now, "ACTION_STARTED", iid, t, {"action_key": key})
        except sqlite3.IntegrityError as e:
            # The effect was never invoked. A new lease holder reconciles the RESERVED row as ABANDONED.
            with self._tx(now) as c:
                self.ledger._append(c, now, "START_REFUSED", iid, t, {"action_key": key, "reason": str(e)[:40]})
            return
        self._crash("after_started")
        try:
            result = self.adapter.execute(t, action, key, approved=approval is not None, fence=self.epoch)
        except Exception:
            result = None                      # no answer: this does not show that nothing happened
        self._crash("after_effect")
        refused = isinstance(result, str) and result.startswith("GUARD_REFUSED:")
        if not refused and not (isinstance(result, str) and result in KNOWN_RESULTS):
            with self._tx(now) as c:
                self.ledger._append(c, now, "NO_ACKNOWLEDGEMENT", iid, t, {"action_key": key})
            return self._resolve_unknown(key, iid, t, trial, now, applied_label="ACK_LOST_APPLIED")
        if refused:                            # the modeled target refused the effect; nothing changed
            reason = result.split(":", 1)[1]
            reason = reason if reason in GUARD_REASONS else "UNRECOGNIZED"     # fixed vocabulary in the ledger
            hold = not (reason == "TARGET_HEALTHY" or (reason == "UPSTREAM_NOT_READY" and action != "promote_replica"))
            with self._tx(now) as c:
                n = c.execute("SELECT COUNT(*) FROM actions WHERE incident_id=? AND started_at IS NOT NULL", (iid,)).fetchone()[0]
                if c.execute("UPDATE actions SET state='REFUSED', result='GUARD_REFUSED', outcome=?, reported_at=?, "
                             "finished_at=? WHERE action_key=? AND state='STARTED'", ("GUARD_" + reason, now, now, key)).rowcount != 1:
                    return
                if hold:
                    c.execute("UPDATE incidents SET state='HOLD', reason='EFFECT_REFUSED_BY_GUARD' WHERE incident_id=?", (iid,))
                else:
                    c.execute("UPDATE incidents SET state='OPEN', reason=?, next_attempt_at=? WHERE incident_id=?",
                              ("GUARD_" + reason, now + backoff(n - inc["budget_floor"], self.cfg.backoff_base,
                                                               self.cfg.backoff_cap), iid))
                if trial:
                    c.execute("UPDATE breakers SET state='OPEN' WHERE target=?", (t,))
                self.ledger._append(c, now, "EFFECT_REFUSED", iid, t, {"action_key": key, "reason": reason})
                if hold:
                    self._intent(c, "INCIDENT_HOLD", f"hold:{iid}:guard", t, now)
            return
        with self._tx(now) as c:
            if c.execute("UPDATE actions SET state='EFFECT_REPORTED', result=?, reported_at=?, verify_after=? "
                         "WHERE action_key=? AND state='STARTED'", (result, now, now + self.cfg.settle, key)).rowcount != 1:
                return
            c.execute("UPDATE incidents SET state='RECOVERING' WHERE incident_id=?", (iid,))
            self.ledger._append(c, now, "EFFECT_REPORTED", iid, t, {"action_key": key, "result": result})
        self._crash("after_report")

    def _recheck(self, t, action, risk, approval, policy, iid, attempt, status, now):
        """Fresh re-read of everything an effect depends on, immediately before the effect."""
        p2, err = self._policy()
        if p2 is None:
            return err or "POLICY_UNAVAILABLE"
        if p2.kill_switch:
            return "KILL_SWITCH"
        if p2.version != policy.version or p2.digest != policy.digest:
            return "POLICY_CHANGED"          # same version with different content is a change too
        if t not in p2.scope or p2.risk(t, action) != risk:
            return "NOT_ALLOWED"
        hold = self._system_hold(now)
        if hold:
            return hold
        base = self.assess(now)
        if self.diagnose(base)[t]:
            return "UPSTREAM_NOT_HEALTHY"
        if base[t][0] not in PROBLEM:
            return "STATUS_CHANGED"
        confirm = self._confirm_fault(t, now)      # new probes, not the ones the decision used
        if confirm == "TARGET_HEALTHY_BY_PROBE":
            return "TARGET_RECOVERED"
        if confirm:
            return confirm
        if floor_risk(action) == "HIGH" and approval is None:
            return "HIGH_ACTION_WITHOUT_APPROVAL"
        if approval is not None:
            code = check_approval(approval, incident_id=iid, target=t, action=action, policy_version=p2.version,
                                  evidence_digest=evidence_digest(iid, t, attempt, base[t][0], p2.digest),
                                  now=now, revoked=self.ledger.revoked())
            if code:
                return code
        if action == "promote_replica":
            return self._failover_precheck(t)
        return None

    # ------------------------------------------------------------------ verification
    def _probe_outcome(self, t, after, action, now) -> str:
        try:
            p = self.prober.probe(t)
        except Exception:                 # ProbeUnavailable or any probe fault: never treated as evidence
            return "PROBE_UNAVAILABLE"
        if not well_formed_probe(p):      # wrong type, "false", 1, None, bad name or time: not an answer
            return "PROBE_MALFORMED"
        if p.target != t:
            return "PROBE_WRONG_TARGET"
        if not (p.probed_at > after and 0 <= now - p.probed_at <= self.cfg.freshness):
            return "PROBE_STALE"
        if not p.ok:
            return "PROBE_FAILED"
        if action == "promote_replica":
            try:
                writers = self.prober.writer_count()
            except Exception:
                return "PROBE_UNAVAILABLE"
            if type(writers) is not int or writers < 0:
                return "PROBE_MALFORMED"
            if writers != 1:
                return "SPLIT_BRAIN_RISK"
        return "VERIFIED"

    def _verify_only(self, inc, t, now):
        """Telemetry looks healthy again after an effect whose verification failed. Telemetry alone does not
        close the incident: a valid independent probe must confirm, otherwise HOLD. No effect is invoked."""
        last = self.ledger.actions(incident_id=inc["incident_id"])[-1]
        outcome = self._probe_outcome(t, last["finished_at"] or last["reported_at"] or 0.0, last["action"], now)
        with self._tx(now) as c:
            self.ledger._append(c, now, "RECHECK_PROBE", inc["incident_id"], t, {"outcome": outcome})
            if outcome == "VERIFIED":
                self._transition(c, inc["incident_id"], "RESOLVED", "VERIFIED_ON_RECHECK", now)
            else:
                self._transition(c, inc["incident_id"], "HOLD", "VERIFICATION_INCONCLUSIVE", now, notify="INCIDENT_HOLD")

    def _after_verify(self, c, iid, t, outcome, now):
        """The incident decision that follows a verification outcome. Runs inside the same transaction as the
        action result, so the two can never be seen apart. Also used by _repair."""
        if outcome == "VERIFIED":
            return self._transition(c, iid, "RESOLVED", "INDEPENDENTLY_VERIFIED", now)
        if outcome in ("SPLIT_BRAIN_RISK", "PROBE_UNAVAILABLE", "PROBE_MALFORMED"):
            return self._transition(c, iid, "HOLD", outcome, now, notify="INCIDENT_HOLD")
        started = c.execute("SELECT COUNT(*) FROM actions WHERE incident_id=? AND started_at IS NOT NULL", (iid,)).fetchone()[0]
        started -= c.execute("SELECT budget_floor FROM incidents WHERE incident_id=?", (iid,)).fetchone()[0]
        if started >= self.cfg.max_attempts:
            return self._transition(c, iid, "ESCALATED", "INCIDENT_BUDGET_EXHAUSTED", now, notify="ESCALATION")
        self._transition(c, iid, "OPEN", outcome, now,
                         next_attempt_at=now + backoff(started, self.cfg.backoff_base, self.cfg.backoff_cap))

    def _verify(self, a, now):
        t, key, iid = a["target"], a["action_key"], a["incident_id"]
        outcome = self._probe_outcome(t, a["reported_at"], a["action"], now)
        br = self.ledger.breaker(t)
        with self._tx(now) as c:                    # one transaction: action, breaker, incident, events, intent
            if c.execute("UPDATE actions SET state=?, outcome=?, finished_at=? WHERE action_key=? AND state='EFFECT_REPORTED'",
                         ("VERIFIED_OK" if outcome == "VERIFIED" else "VERIFIED_FAIL", outcome, now, key)).rowcount != 1:
                return
            if outcome == "VERIFIED":
                c.execute("INSERT INTO breakers VALUES(?, 'CLOSED', 0, NULL, ?) ON CONFLICT(target) DO UPDATE SET "
                          "state='CLOSED', failures=0, opened_at=NULL, cooldown=excluded.cooldown",
                          (t, self.cfg.breaker_cooldown))
            else:
                failures = br["failures"] + 1
                if a["trial"]:
                    cooldown = min(self.cfg.breaker_cooldown_max, (br["cooldown"] or self.cfg.breaker_cooldown) * 2)
                    state, opened = "OPEN", now
                elif failures >= self.cfg.breaker_threshold:
                    cooldown, state, opened = self.cfg.breaker_cooldown, "OPEN", now
                else:
                    cooldown, state, opened = br["cooldown"] or self.cfg.breaker_cooldown, "CLOSED", None
                c.execute("INSERT INTO breakers VALUES(?,?,?,?,?) ON CONFLICT(target) DO UPDATE SET state=excluded.state, "
                          "failures=excluded.failures, opened_at=excluded.opened_at, cooldown=excluded.cooldown",
                          (t, state, failures, opened, cooldown))
                if state == "OPEN":
                    self.ledger._append(c, now, "BREAKER_OPEN", iid, t, {"cooldown": cooldown, "failures": failures})
            self.ledger._append(c, now, "RECOVERY_VERIFIED" if outcome == "VERIFIED" else "VERIFICATION_FAILED",
                                iid, t, {"action_key": key, "outcome": outcome})
            self._after_verify(c, iid, t, outcome, now)
            self._crash("before_verify_commit")        # inside the transaction: everything above rolls back
        self._crash("after_verify_commit")

    # ------------------------------------------------------------------ operator
    def operator_release(self, incident_id, now, accept_indeterminate=False) -> bool:
        """An operator takes responsibility for a HOLD or ESCALATED incident and allows a fresh budget.
        An incident with an INDETERMINATE effect is released only with `accept_indeterminate=True`: the
        operator then accepts that a new attempt may repeat an effect that already happened.
        One transaction: the state is checked again inside it, and the acceptance record, the new budget
        floor and the transition commit together. This is an operator action, not a controller write, so it
        does not depend on the lease."""
        now = check_time(now)
        if not isinstance(incident_id, str):
            return False
        with self.ledger.tx() as c:
            row = c.execute("SELECT target, state, attempts FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if row is None or row[1] not in ("HOLD", "ESCALATED"):
                return False
            target, _, attempts = row
            indeterminate = c.execute("SELECT COUNT(*) FROM actions WHERE incident_id=? AND state='INDETERMINATE'",
                                      (incident_id,)).fetchone()[0]
            if indeterminate and accept_indeterminate is not True:
                k = (incident_id, target, "OPERATOR_RELEASE_REFUSED", "INDETERMINATE_EFFECT")
                if k not in self._noted:
                    self._noted.add(k)
                    self.ledger._append(c, now, "OPERATOR_RELEASE_REFUSED", incident_id, target, {"reason": "INDETERMINATE_EFFECT"})
                return False
            if indeterminate:
                self.ledger._append(c, now, "INDETERMINATE_ACCEPTED_BY_OPERATOR", incident_id, target)
            started = c.execute("SELECT COUNT(*) FROM actions WHERE incident_id=? AND started_at IS NOT NULL",
                                (incident_id,)).fetchone()[0]
            self._transition(c, incident_id, "OPEN", "OPERATOR_RELEASE", now, budget_floor=started,
                             reservation_floor=attempts, next_attempt_at=now)
        return True
