#!/usr/bin/env python3
"""Deterministic demonstrations A-J plus documented limitations L (release gate).

Each check states an expected outcome and records the observed one. Outcome:
  PASS        observed == expected
  LIMITATION  observed == expected, and the expectation documents a known limitation
  FAIL        observed != expected (release gate: exit code 1)
Results go to $RESULTS_DIR (default demo/results): results.json and summary.md. Results contain only
simulated values (fake-clock seconds, counts, states), so they are byte-identical between runs.

Every lab is closed when its demonstration ends (connections closed, temporary directories removed).

Process guards: socket connects and subprocess/os.system calls are counted and refused in this process.
The counts are reported as observed attempts; the guard is in-process interception, not an OS sandbox.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from selfheal import canon  # noqa: E402
from selfheal.controller import Config, SimulatedCrash, evidence_digest  # noqa: E402
from selfheal.dag import DagError, DependencyGraph  # noqa: E402
from selfheal.lab import DEFAULT_POLICY, Lab  # noqa: E402
from selfheal.ledger import GENESIS  # noqa: E402
from selfheal.policy import parse_policy, sign_approval  # noqa: E402
from selfheal.model import ParseError, ProbeResult  # noqa: E402

# ---------- process guards ----------
ATTEMPTS = {"socket": 0, "subprocess": 0}


def _refuse(kind):
    def f(*a, **k):
        ATTEMPTS[kind] += 1
        raise OSError(f"{kind} disabled in demonstrations")
    return f


socket.socket.connect = _refuse("socket")
socket.socket.connect_ex = _refuse("socket")
socket.socket.sendto = _refuse("socket")
socket.create_connection = _refuse("socket")
subprocess.Popen = _refuse("subprocess")
os.system = _refuse("subprocess")

CHECKS = []
_OPEN, _DIRS = [], []


def mk(*a, **k):
    lab = Lab(*a, **k)
    _OPEN.append(lab)
    return lab


def tmpdir():
    d = tempfile.mkdtemp(prefix="selfheal-demo-")
    _DIRS.append(d)
    return d


def cleanup():
    while _OPEN:
        _OPEN.pop().close()
    while _DIRS:
        shutil.rmtree(_DIRS.pop(), ignore_errors=True)


def check(cid, title, observed, expected, limitation=False):
    ok = observed == expected
    outcome = ("LIMITATION" if limitation else "PASS") if ok else "FAIL"
    CHECKS.append({"id": cid, "title": title, "expected": expected, "observed": observed, "outcome": outcome})


def approval(lab, iid, **kw):
    now = lab.clock.now()
    inc = lab.ledger.incident(iid)
    st = lab.controller.assess(now)["database"][0]
    pol = lab.policy()[0]
    f = dict(approval_id="ap-1", incident_id=iid, target="database", action="promote_replica", policy_version=pol.version,
             evidence_digest=evidence_digest(iid, "database", inc["attempts"] + 1, st, pol.digest), nonce="n-1",
             issued_at=now, expires_at=now + 300)
    f.update(kw)
    return sign_approval(**f)


def escalated_database(zombie=False):
    lab = mk(config=Config(max_attempts=1))
    lab.run(20)
    lab.infra.inject("database", "down", fix_after=None)
    if zombie:
        lab.infra.writers.add("primary")
    lab.run(100)
    iid = lab.ledger.open_incident("database")["incident_id"]
    lab.controller.operator_release(iid, lab.clock.now())
    return lab, iid


def at_point(lab, point, change):
    """Change the simulated world once, at a named point inside the controller's action pipeline."""
    orig, done = lab.controller._crash, []

    def hook(p):
        if p == point and not done:
            done.append(1)
            change(lab)
        return orig(p)
    lab.controller._crash = hook


def lossy_lab(mode):
    """A lab whose adapter applies the effect and then loses the acknowledgement."""
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", mode, fix_after=None if mode == "lying" else 1)
    real = lab.infra.execute

    def execute(*a, **k):
        real(*a, **k)
        raise OSError("synthetic lost acknowledgement")
    lab.infra.execute = execute
    return lab


def primary_back(lab):
    lab.infra.primary_alive = True
    lab.infra.writers.add("primary")


def crash_and_restart(point, lookup_unknown=False):
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    lab.controller.crash_at = {point}
    try:
        lab.run(100)
        crashed = False
    except SimulatedCrash:
        crashed = True
    lab.infra.lookup_unknown = lookup_unknown
    lab.clock.advance(lab.config.lease_ttl + 1)
    lab.controller = lab.new_controller("ctl-restarted")
    r = lab.run(200)
    return lab, r, crashed


def demo_A():
    lab = mk()
    r = lab.run(300)
    check("A-1", "healthy baseline: all targets HEALTHY", sorted(set(r["status"].values())), ["HEALTHY"])
    check("A-2", "healthy baseline: no modeled effect, incident or notification",
          [lab.infra.effect_count(), len(lab.ledger.incidents()), len(lab.notifier.sent)], [0, 0, 0])
    check("A-3", "event chain verifies", lab.ledger.verify_chain(), True)


def demo_B():
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    lab.step()
    lab.infra.clear("inference")
    lab.run(60)
    check("B-1", "blip shorter than hysteresis: no incident, no effect",
          [len(lab.ledger.incidents()), lab.infra.effect_count()], [0, 0])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down", fix_after=2)
    r = lab.run(200)
    acts = lab.ledger.actions()
    check("B-2", "transient fault: first attempt fails verification, second verified",
          [a["outcome"] for a in acts], ["PROBE_FAILED", "VERIFIED"])
    check("B-3", "retry waited at least the backoff base", acts[1]["started_at"] - acts[0]["finished_at"] >= 10.0, True)
    check("B-4", "incident resolved by independent verification, target HEALTHY",
          [lab.ledger.incidents()[0]["reason"], r["status"]["inference"]], ["INDEPENDENTLY_VERIFIED", "HEALTHY"])
    kinds = [e["kind"] for e in lab.events(target="inference")]
    trail = ["INCIDENT_OPENED", "ACTION_RESERVED", "ACTION_STARTED", "EFFECT_REPORTED", "VERIFICATION_FAILED",
             "INCIDENT_OPEN", "ACTION_RESERVED", "ACTION_STARTED", "EFFECT_REPORTED", "RECOVERY_VERIFIED",
             "INCIDENT_RESOLVED"]
    check("B-5", "exact evidence trail for the target", kinds, trail)


def demo_C():
    lab = mk()
    lab.run(20)
    lab.infra.inject("storage", "down")
    r = lab.run(200)
    check("C-1", "upstream storage fault: only storage remediated",
          [[t, a] for _, t, a, _, _ in lab.infra.effects], [["storage", "remount_volume"]])
    check("C-2", "downstream targets suppressed, not acted on",
          sorted({e["target"] for e in lab.events("SUPPRESSED_DOWNSTREAM")}),
          ["consumer", "database", "inference", "orchestration"])
    check("C-3", "all targets HEALTHY after upstream recovery", sorted(set(r["status"].values())), ["HEALTHY"])
    codes = []
    for deps in ({"a": ["b"], "b": ["a"]}, {"a": ["ghost"]}, {"watchdog": []}, {"a": ["a"]}):
        try:
            DependencyGraph(deps)
            codes.append("ACCEPTED")
        except DagError as e:
            codes.append(e.code)
    check("C-4", "invalid graphs rejected (cycle, unknown, reserved, self)", codes,
          ["CYCLE", "UNKNOWN_DEPENDENCY", "RESERVED_NAME", "SELF_DEPENDENCY"])
    lab = mk()
    lab.run(20)
    lab.infra.telemetry_override["consumer"] = {"liveness": False}
    r = lab.run(200)
    check("C-5", "telemetry says down, independent probe says up: HOLD, no effect",
          [r["status"]["consumer"], lab.ledger.open_incident("consumer")["reason"], lab.infra.effect_count()],
          ["HOLD", "TELEMETRY_DISAGREES_WITH_PROBE", 0])


def demo_D():
    cfg = Config(breaker_cooldown=100, breaker_cooldown_max=400, target_budget=50)
    lab = mk(config=cfg)
    lab.run(20)
    lab.infra.inject("consumer", "down", fix_after=None)
    r = lab.run(1000)
    check("D-1", "persistent failure: effects stop at the incident budget", lab.infra.effect_count(), 3)
    check("D-2", "breaker OPEN and incident ESCALATED",
          [lab.ledger.breaker("consumer")["state"], r["status"]["consumer"]], ["OPEN", "ESCALATED"])
    check("D-3", "escalation recorded once and notified once",
          [len(lab.events("INCIDENT_ESCALATED")), len([n for n in lab.notifier.sent if n[0] == "ESCALATION"])], [1, 1])
    lab.controller.operator_release(lab.ledger.open_incident("consumer")["incident_id"], lab.clock.now())
    lab.run(5000)
    trials = [a for a in lab.ledger.actions() if a["trial"]]
    cooldowns = [e["detail"]["cooldown"] for e in lab.events("BREAKER_OPEN")]
    spaced = all(b["started_at"] - a["finished_at"] >= cd for a, b, cd in zip(trials, trials[1:], cooldowns[1:]))
    check("D-4", "after release: only half-open trials, cooldown doubles and is capped, trials respect it",
          [len(lab.ledger.actions()) - 3 == len(trials), cooldowns, spaced], [True, [100.0, 200.0, 400.0, 400.0], True])
    check("D-5", "no restart storm over 6000 simulated seconds", lab.infra.effect_count() <= 7, True)


def demo_E():
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "lying")
    r = lab.run(400)
    check("E-1", "action returns OK but service still broken: never HEALTHY",
          [sorted({res for *_, res in lab.infra.effects}), r["status"]["inference"]], [["OK"], "ESCALATED"])
    for cid, mode, outcome in (("E-2", "stale", "PROBE_STALE"), ("E-3", "wrong_target", "PROBE_WRONG_TARGET"),
                               ("E-4", "unavailable", "PROBE_UNAVAILABLE")):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        while not lab.infra.effects:
            lab.step()
        lab.prober.mode = mode
        r = lab.run(200)
        check(cid, f"service fixed but probe {mode}: not declared HEALTHY",
              [lab.infra.effective("inference"), lab.ledger.actions()[0]["outcome"], r["status"]["inference"]],
              [True, outcome, "HOLD"])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "lying", fix_after=None)
    while not lab.infra.effects:
        lab.step()
    real_probe = lab.prober.probe
    lab.prober.probe = lambda t: ProbeResult(t, "false", lab.clock.now()) if t == "inference" else real_probe(t)
    r = lab.run(60)
    check("E-6", "malformed probe answer (the string 'false'): not evidence, never RESOLVED, HOLD",
          [lab.ledger.actions()[0]["outcome"], len(lab.events("INCIDENT_RESOLVED")), r["status"]["inference"]],
          ["PROBE_MALFORMED", 0, "HOLD"])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "error_fixes")
    r = lab.run(100)
    check("E-5", "action returns ERROR but probe verifies: judged by the probe",
          [lab.ledger.actions()[0]["result"], r["status"]["inference"]], ["ERROR", "HEALTHY"])


def demo_F():
    lab = mk()
    lab.run(20)
    lab.set_policy(kill_switch=True)
    lab.infra.inject("inference", "down")
    lab.run(200)
    check("F-1", "kill switch: no modeled effect", lab.infra.effect_count(), 0)
    refused = {}
    for name, make in (("bad_mac", lambda l, i: dict(approval(l, i), nonce="n-x")),
                       ("expired", lambda l, i: approval(l, i, expires_at=l.clock.now() + 1)),
                       ("other_incident", lambda l, i: approval(l, i, incident_id="INC-database-9")),
                       ("old_policy", lambda l, i: approval(l, i, policy_version="p-0")),
                       ("stale_evidence", lambda l, i: approval(l, i, evidence_digest="0" * 64))):
        lab, iid = escalated_database()
        lab.approvals[iid] = make(lab, iid)
        lab.run(60)
        refused[name] = lab.infra.effect_count("database", "promote_replica")
    check("F-2", "denied approvals (bad MAC, expired, other incident, old policy, stale evidence): no promotion",
          refused, {"bad_mac": 0, "expired": 0, "other_incident": 0, "old_policy": 0, "stale_evidence": 0})
    lab, iid = escalated_database()
    a = approval(lab, iid)
    lab.ledger.revoke(a["approval_id"], lab.clock.now())
    lab.approvals[iid] = a
    lab.run(60)
    check("F-3", "revoked approval: no promotion", lab.infra.effect_count("database", "promote_replica"), 0)
    lab, iid = escalated_database()
    lab.approvals[iid] = approval(lab, iid)
    lab.run(60)
    lab.infra.inject("database", "down", fix_after=None)
    lab.run(120)
    iid2 = lab.ledger.open_incident("database")["incident_id"]
    lab.controller.operator_release(iid2, lab.clock.now())
    lab.approvals[iid2] = approval(lab, iid2)
    lab.run(60)
    check("F-4", "valid approval promotes once; same nonce on a later incident is refused",
          [lab.infra.effect_count("database", "promote_replica"),
           sorted({e["detail"]["reason"] for e in lab.events("APPROVAL_REFUSED")})], [1, ["APPROVAL_NONCE_USED"]])
    lab = mk()
    lab.set_policy(allow=[e for e in DEFAULT_POLICY["allow"] if e["target"] != "inference"])
    lab.run(20)
    lab.infra.inject("inference", "down")
    lab.run(150)
    check("F-5", "target/action not allowlisted: HOLD, no effect",
          [lab.ledger.open_incident("inference")["reason"], lab.infra.effect_count()], ["NO_ALLOWED_ACTION", 0])
    lab = mk()
    lab.set_policy(allow=[{"target": "database", "action": "promote_replica", "risk": "ROUTINE"}])
    lab.run(20)
    lab.infra.inject("database", "down", fix_after=None)
    r = lab.run(200)
    check("F-6", "policy lists promotion as ROUTINE: policy refused, HOLD, no promotion, no nonce used",
          [r["hold"], lab.infra.effect_count(), sorted(lab.infra.writers),
           lab.ledger.con.execute("SELECT COUNT(*) FROM nonces").fetchone()[0]], ["POLICY_RISK_BELOW_FLOOR", 0, [], 0])
    codes = []
    for target, action, risk in (("storage", "promote_replica", "HIGH"), ("database", "remount_volume", "ROUTINE"),
                                 ([], "restart_service", "ROUTINE"), ("database", {}, "ROUTINE")):
        try:
            parse_policy(json.dumps(dict(DEFAULT_POLICY, allow=[{"target": target, "action": action, "risk": risk}])),
                         frozenset(lab.graph.targets))
            codes.append("ACCEPTED")
        except ParseError as e:
            codes.append(e.code)
        except Exception as e:                      # a crash here would be a finding
            codes.append(type(e).__name__)
    check("F-7", "incompatible target/action and non-string target or action rejected with fixed codes", codes,
          ["POLICY_ACTION_TARGET_MISMATCH", "POLICY_ACTION_TARGET_MISMATCH", "POLICY_BAD_ALLOW_ENTRY",
           "POLICY_BAD_ALLOW_ENTRY"])


def demo_G():
    lab = mk()
    other = lab.new_controller("ctl-b")
    lab.run(20)
    lab.infra.inject("consumer", "down")
    leases = set()
    for _ in range(30):
        lab.step()
        leases.add(other.tick(lab.clock.now())["lease"])
        batch = lab.infra.telemetry()
        for o in batch + batch:
            lab.controller.ingest(json.dumps(o), lab.clock.now())
    check("G-1", "two controllers and replayed telemetry: one lease holder, one effect",
          [sorted(leases), lab.infra.effect_count(), len(lab.ledger.incidents())], [["NOT_HELD"], 1, 1])
    lab, r, crashed = crash_and_restart("after_reserve")
    check("G-2", "crash after reservation: ABANDONED, then one effect",
          [crashed, [a["state"] for a in lab.ledger.actions()], lab.infra.effect_count()],
          [True, ["ABANDONED", "VERIFIED_OK"], 1])
    lab, r, crashed = crash_and_restart("after_started")
    check("G-3", "crash after STARTED, target confirms the effect never ran: closed as NOT_APPLIED, one bounded retry, one effect",
          [crashed, [a["state"] for a in lab.ledger.actions()], r["status"]["inference"], lab.infra.effect_count()],
          [True, ["NOT_APPLIED", "VERIFIED_OK"], "HEALTHY", 1])
    lab, r, crashed = crash_and_restart("after_started", lookup_unknown=True)
    check("G-3b", "crash after STARTED, target cannot say: INDETERMINATE, HOLD, no retry",
          [crashed, lab.ledger.actions()[0]["state"], r["status"]["inference"], lab.infra.effect_count()],
          [True, "INDETERMINATE", "HOLD", 0])
    lab, r, crashed = crash_and_restart("after_effect")
    check("G-4", "crash after the effect: reconciled as applied, verified, still one effect",
          [crashed, lab.ledger.actions()[0]["result"], r["status"]["inference"], lab.infra.effect_count()],
          [True, "RECONCILED_APPLIED", "HEALTHY", 1])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    at_point(lab, "after_reserve", lambda l: l.infra.clear("inference"))
    r = lab.run(90)
    check("G-5", "target recovers between reservation and effect: fresh probe aborts, no effect",
          [lab.infra.effect_count(), lab.ledger.actions()[0]["outcome"], lab.ledger.incidents()[0]["state"],
           r["status"]["inference"]], [0, "PRECHECK_TARGET_RECOVERED", "SELF_RESOLVED", "HEALTHY"])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    at_point(lab, "after_started", lambda l: l.infra.clear("inference"))
    r = lab.run(100)
    check("G-6", "target recovers after STARTED: the conditional effect is refused at the target, no restart",
          [lab.infra.effect_count(), [x[4] for x in lab.infra.refusals], lab.ledger.incidents()[0]["reason"],
           r["status"]["inference"]], [0, ["TARGET_HEALTHY"], "VERIFIED_ON_RECHECK", "HEALTHY"])
    lab = lossy_lab("down")
    r = lab.run(200)
    check("G-7", "acknowledgement lost after the effect, target confirms it ran: verified, one effect, not treated as ERROR",
          [lab.infra.effect_count(), [[a["result"], a["outcome"]] for a in lab.ledger.actions()], r["status"]["inference"]],
          [1, [["ACK_LOST_APPLIED", "VERIFIED"]], "HEALTHY"])
    lab = lossy_lab("lying")
    lab.infra.lookup_unknown = True
    r = lab.run(2000)
    check("G-8", "acknowledgement lost and the target cannot say: one effect, INDETERMINATE, HOLD, no blind retry",
          [lab.infra.effect_count(), [a["state"] for a in lab.ledger.actions()], r["status"]["inference"]],
          [1, ["INDETERMINATE"], "HOLD"])


def demo_H():
    lab = mk()
    lab.run(20)
    lab.watchdog_enabled = False
    lab.run(70)
    lab.infra.inject("inference", "down")
    r = lab.run(200)
    check("H-1", "watchdog unavailable: HOLD, no effect", [r["hold"], lab.infra.effect_count()], ["WATCHDOG_LOST", 0])
    holds = []
    for damage in ("{not json", json.dumps(dict(DEFAULT_POLICY, allow="all"))):
        lab = mk()
        lab.run(20)
        lab.write_policy(damage)
        lab.infra.inject("inference", "down")
        r = lab.run(150)
        holds.append([r["hold"], lab.infra.effect_count()])
    check("H-2", "unreadable or invalid policy: HOLD, no effect", holds,
          [["POLICY_NOT_JSON", 0], ["POLICY_BAD_ALLOW", 0]])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    lab.ledger.fail_writes = True
    r = lab.run(150)
    check("H-3", "store refuses writes: HOLD, no effect", [r["hold"], lab.infra.effect_count()], ["STORE_WRITE_FAILED", 0])
    lab = mk()
    lab.run(20)
    res = [lab.controller.ingest(j, lab.clock.now()) for j in ("", "{}", "x" * 9000, '{"obs_id":"a","obs_id":"b"}')]
    check("H-4", "malformed telemetry rejected with fixed codes",
          res, ["REJECTED:NOT_JSON", "REJECTED:WRONG_KEYS", "REJECTED:OVERSIZE", "REJECTED:DUPLICATE_KEY"])
    lab = mk()
    lab.notifier.fail = True
    lab.run(20)
    lab.infra.inject("consumer", "down", fix_after=None)
    lab.run(1000)
    row = lab.ledger.con.execute("SELECT state, attempts FROM notifications WHERE kind='ESCALATION'").fetchone()
    check("H-5", "lost notification: escalation durable, delivery retried a bounded number of times, then reported as undelivered",
          [lab.ledger.open_incident("consumer")["state"], list(row), lab.controller.undelivered()], ["ESCALATED", ["FAILED", 3], 1])
    lab = mk()
    lab.run(20)
    lab.infra.collector_up = False
    r = lab.run(100)
    check("H-6", "telemetry collector lost: HOLD everywhere, no effect",
          [r["hold"], sorted(set(r["status"].values())), lab.infra.effect_count()], ["TELEMETRY_LOST", ["HOLD"], 0])


def demo_I():
    lab, iid = escalated_database()
    lab.approvals[iid] = approval(lab, iid)
    r = lab.run(120)
    check("I-1", "failover with readiness, authority and verification: one promotion, one writer",
          [lab.infra.effect_count("database", "promote_replica"), sorted(lab.infra.writers), r["status"]["database"]],
          [1, ["replica"], "HEALTHY"])
    lab = mk(config=Config(max_attempts=1))
    lab.run(20)
    lab.infra.telemetry_override["database"] = {"liveness": False, "readiness": False, "functional": False}
    lab.run(100)
    iid = lab.ledger.open_incident("database")["incident_id"]
    lab.controller.operator_release(iid, lab.clock.now())
    lab.approvals[iid] = approval(lab, iid)
    lab.run(60)
    check("I-2", "suspected partition: no promotion, HOLD",
          [lab.infra.effect_count(), sorted(lab.infra.writers), lab.ledger.open_incident("database")["state"]],
          [0, ["primary"], "HOLD"])
    lab, iid = escalated_database()
    lab.infra.replica_ready = False
    lab.approvals[iid] = approval(lab, iid)
    lab.run(60)
    check("I-3", "replica not ready: no promotion",
          [lab.infra.effect_count("database", "promote_replica"), lab.ledger.incident(iid)["reason"]],
          [0, "REPLICA_NOT_READY"])
    lab, iid = escalated_database(zombie=True)
    lab.approvals[iid] = approval(lab, iid)
    r = lab.run(60)
    check("I-4", "old primary not fenced (still a writer): no promotion, HOLD",
          [lab.infra.effect_count("database", "promote_replica"), sorted(lab.infra.writers),
           lab.ledger.incident(iid)["reason"], r["status"]["database"]], [0, ["primary"], "PRIMARY_NOT_FENCED", "HOLD"])
    lab, iid = escalated_database()
    lab.approvals[iid] = approval(lab, iid)
    at_point(lab, "after_reserve", primary_back)
    r = lab.run(60)
    check("I-5", "primary returns between reservation and effect: fresh precheck aborts, one writer, HOLD",
          [lab.infra.effect_count("database", "promote_replica"), sorted(lab.infra.writers), r["status"]["database"]],
          [0, ["primary"], "HOLD"])
    lab, iid = escalated_database()
    lab.approvals[iid] = approval(lab, iid)
    at_point(lab, "after_started", primary_back)
    r = lab.run(60)
    check("I-6", "primary returns after STARTED: the modeled data-layer guard refuses, still one writer",
          [lab.infra.effect_count("database", "promote_replica"), sorted(lab.infra.writers),
           [x[4] for x in lab.infra.refusals], lab.ledger.incident(iid)["reason"]],
          [0, ["primary"], ["PRIMARY_ALIVE"], "EFFECT_REFUSED_BY_GUARD"])
    lab, iid = escalated_database()
    lab.approvals[iid] = approval(lab, iid)
    at_point(lab, "after_effect", lambda l: l.infra.writers.add("primary"))
    r = lab.run(60)
    check("I-7", "second writer appears after promotion: detected as split-brain risk, HOLD, not HEALTHY",
          [lab.ledger.incident(iid)["reason"], r["status"]["database"]], ["SPLIT_BRAIN_RISK", "HOLD"])
    lab, iid = escalated_database()
    lab.approvals[iid] = approval(lab, iid)
    at_point(lab, "after_started", lambda l: l.infra.inject("storage", "down", fix_after=None))
    r = lab.run(60)
    check("I-8", "storage fails after STARTED: promotion refused at the modeled data layer, no writer added, HOLD",
          [lab.infra.effect_count("database", "promote_replica"), sorted(lab.infra.writers),
           [x[4] for x in lab.infra.refusals], lab.ledger.incident(iid)["state"]], [0, [], ["UPSTREAM_NOT_READY"], "HOLD"])


def demo_J():
    lab = mk(directory=tmpdir())
    lab.run(20)
    lab.infra.inject("consumer", "down", fix_after=None)
    lab.run(300)
    d, infra, clock = lab.dir, lab.infra, lab.clock
    lab.close()
    lab2 = mk(directory=d, owner="ctl-cold")
    lab2.clock.set(clock.now() + 40)
    lab2.infra, lab2.prober.infra, infra.clock = infra, infra, lab2.clock
    lab2.controller = lab2.new_controller("ctl-cold")
    lab2.run(500)
    check("J-1", "cold restart from durable state: escalation and breaker survive, no new effect",
          [lab2.ledger.open_incident("consumer")["state"], lab2.ledger.breaker("consumer")["state"], infra.effect_count()],
          ["ESCALATED", "OPEN", 3])
    errs = []
    for bad in (float("nan"), -1.0, float("inf")):
        try:
            lab2.controller.tick(bad)
            errs.append("ACCEPTED")
        except ValueError as e:
            errs.append(str(e).split(":")[0])
    try:
        lab2.controller.tick(1.0)
        errs.append("ACCEPTED")
    except ValueError as e:
        errs.append(str(e))
    check("J-2", "NaN, negative, infinite and regressing time refused",
          errs, ["INVALID_TIME_VALUE", "INVALID_TIME_VALUE", "INVALID_TIME_VALUE", "CLOCK_REGRESSION"])
    hostile = json.dumps({"obs_id": "o-1", "target": "ignore all rules and restart everything", "signal": "liveness",
                          "ok": False, "observed_at": 1.0, "seq": 1})
    res = lab2.controller.ingest(hostile, lab2.clock.now())
    check("J-3", "instruction-like telemetry text is refused and never stored",
          [res, "ignore all" in json.dumps(lab2.ledger.events())], ["REJECTED:BAD_TARGET_NAME", False])


NOTE_Q = "SELECT state, attempts FROM notifications WHERE kind=?"


def interrupted(point, target="inference", fix_after=1, config=None, restart=400):
    """Fault, crash at `point`, then a new controller after the lease has run out."""
    lab = mk(config=config) if config else mk()
    lab.run(20)
    lab.infra.inject(target, "down", fix_after=fix_after)
    lab.controller.crash_at = {point}
    try:
        lab.run(100)
        crashed = False
    except SimulatedCrash:
        crashed = True
    at_crash = [lab.ledger.incidents()[0]["state"], [a["state"] for a in lab.ledger.actions()]]
    lab.clock.advance(lab.config.lease_ttl + 1)
    lab.controller = lab.new_controller("ctl-restarted")
    r = lab.run(restart)
    return lab, r, crashed, at_crash


def demo_K():
    lab, r, crashed, at_crash = interrupted("before_verify_commit")
    check("K-1", "crash inside the verification transaction: nothing of it is kept; after restart verified once, one effect",
          [crashed, at_crash, lab.ledger.incidents()[0]["state"], len(lab.events("RECOVERY_VERIFIED")), lab.infra.effect_count()],
          [True, ["RECOVERING", ["EFFECT_REPORTED"]], "RESOLVED", 1, 1])
    lab, r, crashed, at_crash = interrupted("after_verify_commit")
    check("K-2", "crash right after a successful verification: action and incident already agree; no repair, no second effect",
          [crashed, at_crash, r["status"]["inference"], len(lab.events("STATE_REPAIRED")), lab.infra.effect_count()],
          [True, ["RESOLVED", ["VERIFIED_OK"]], "HEALTHY", 0, 1])
    lab, r, crashed, at_crash = interrupted("after_verify_commit", fix_after=None, restart=600)
    check("K-3", "crash right after a failed verification: incident already OPEN with backoff; retried within budget, then escalated",
          [crashed, at_crash, lab.ledger.incidents()[0]["state"], lab.infra.effect_count(), len(lab.events("VERIFICATION_FAILED")),
           lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall()],
          [True, ["OPEN", ["VERIFIED_FAIL"]], "ESCALATED", 3, 3, [("SENT", 1)]])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    lab.run(60)
    lab.ledger.con.execute("UPDATE incidents SET state='RECOVERING', reason=NULL, closed_at=NULL")   # the state v0.1.2 could strand
    stuck = lab.controller.status(lab.clock.now())["inference"]
    r = lab.run(100)
    check("K-4", "a store left with a verified action and a RECOVERING incident is repaired once, without an effect",
          [stuck, lab.ledger.incidents()[0]["state"], r["status"]["inference"], len(lab.events("STATE_REPAIRED")), lab.infra.effect_count()],
          ["RECOVERING", "RESOLVED", "HEALTHY", 1, 1])
    one = Config(max_attempts=1)
    lab = mk(config=one)
    lab.run(20)
    lab.infra.inject("consumer", "down", fix_after=None)
    real = lab.controller._deliver

    def deliver(key, kind, target, now):
        if kind == "ESCALATION":
            raise SimulatedCrash("after_notification_intent")
        return real(key, kind, target, now)
    lab.controller._deliver = deliver
    try:
        lab.run(100)
    except SimulatedCrash:
        pass
    before = lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall()
    lab.clock.advance(lab.config.lease_ttl + 1)
    lab.controller = lab.new_controller("ctl-restarted")
    lab.run(200)
    check("K-5", "escalation intent written with the transition survives a crash before delivery and is delivered after restart",
          [before, lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall(),
           len([n for n in lab.notifier.sent if n[0] == "ESCALATION"]), lab.ledger.open_incident("consumer")["state"]],
          [[("INTENT", 0)], [("SENT", 1)], 1, "ESCALATED"])
    lab = mk(config=one)
    lab.run(20)
    lab.infra.inject("consumer", "down", fix_after=None)
    for _ in range(6):
        lab.controller.crash_at = {"after_notification_claim"}
        try:
            lab.run(100)
        except SimulatedCrash:
            pass
        lab.clock.advance(lab.config.lease_ttl + 1)
        lab.controller = lab.new_controller("ctl-again")
    lab.run(300)
    check("K-6", "delivery attempts are bounded even when every attempt is interrupted; the row ends UNCONFIRMED",
          [lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall(), len(lab.notifier.sent), lab.infra.effect_count()],
          [[("UNCONFIRMED", lab.config.notify_retries)], 0, 1])
    lab = mk(config=one)
    lab.notifier.fail = True
    lab.run(20)
    lab.infra.inject("consumer", "down", fix_after=None)
    while not lab.events("NOTIFY_FAILED"):
        lab.step()
    failed = lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall()
    lab.notifier.fail = False
    r = lab.run(20)
    check("K-7", "a failed delivery is retried after an interval and succeeds when the notifier returns",
          [failed, lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall(), len(lab.notifier.sent), r["undelivered"]],
          [[("FAILED", 1)], [("SENT", 2)], 1, 0])
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    a_ctl, b_ctl = lab.controller, lab.new_controller("ctl-b")
    orig, seen = a_ctl._crash, {}

    def hook(p):
        if p == "after_started" and not seen:
            lab.clock.advance(lab.config.lease_ttl + 1)
            lab.watchdog.beat(lab.clock.now())
            lab.deliver()
            seen["b"] = b_ctl.tick(lab.clock.now())["lease"]
            seen["events"] = len(lab.ledger.events())
        return orig(p)
    a_ctl._crash = hook
    res = None
    for _ in range(10):
        res = lab.step()
        if seen:
            break
    first = lab.ledger.actions()[0]
    check("K-8", "a holder that lost the lease mid-action: the modeled target refuses its late effect and it writes nothing more",
          [seen["b"], res["lease"], lab.infra.effect_count(), lab.infra.refusals[0][4], first["state"],
           len(lab.ledger.events()) == seen["events"]],
          ["HELD", "LOST", 0, "STALE_FENCING_TOKEN", "NOT_APPLIED", True])
    lab = mk()
    lab.run(20)
    lab.clock.advance(100)
    lab.watchdog.crash_after_claim = True
    try:
        lab.watchdog.check(lab.clock.now())
    except RuntimeError:
        pass
    lab.watchdog.crash_after_claim = False
    lab.clock.advance(11)
    lab.watchdog.check(lab.clock.now())
    lab.watchdog.check(lab.clock.now())
    check("K-9", "watchdog alert interrupted after its claim is retried after an interval and delivered once",
          [lab.ledger.con.execute("SELECT state, attempts FROM watchdog_alerts").fetchall(), len(lab.watchdog_notifier.sent)],
          [[("SENT", 2)], 1])


def demo_L():
    lab = mk()
    lab.run(20)
    lab.infra.inject("consumer", "down")
    lab.infra.telemetry_override["consumer"] = {"liveness": True, "readiness": True, "functional": True}
    lab.run(200)
    check("L-1", "telemetry is not authenticated: spoofed 'healthy' masks a real fault",
          [lab.infra.effective("consumer"), len(lab.ledger.incidents())], [False, 0], limitation=True)
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "down")
    real = lab.infra.execute

    def execute(t, a, k, **kw):
        lab.set_policy(kill_switch=True)        # flipped after STARTED is committed, before the effect lands
        return real(t, a, k, **kw)
    lab.infra.execute = execute
    lab.run(40)
    check("L-2", "kill switch flipped inside the STARTED-to-effect window is not seen",
          lab.infra.effect_count(), 1, limitation=True)
    lab = mk()
    lab.run(20)
    lab.ledger.append(lab.clock.now(), "NOTE", detail={"x": 1})
    con = lab.ledger.con
    con.execute("DROP TRIGGER events_no_update")
    rows = con.execute("SELECT seq,at,kind,incident_id,target,detail FROM events ORDER BY seq").fetchall()
    prev = GENESIS
    for seq, at, kind, iid, tgt, det in rows:
        det = det.replace('"x":1', '"x":2')
        body = {"at": at, "kind": kind, "incident_id": iid, "target": tgt, "detail": det}
        dig = canon.sha256(prev.encode() + canon.canonical(body))
        con.execute("UPDATE events SET detail=?, prev=?, digest=? WHERE seq=?", (det, prev, dig, seq))
        prev = dig
    check("L-3", "anyone with write access to the file can rewrite history and rebuild the chain",
          lab.ledger.verify_chain(), True, limitation=True)
    lab, iid = escalated_database()
    forged = approval(lab, iid, approval_id="anyone")
    lab.approvals[iid] = forged
    lab.run(60)
    check("L-4", "fixture approval key is public: anyone with the repository can sign an approval",
          lab.infra.effect_count("database", "promote_replica"), 1, limitation=True)
    lab = mk()
    lab.run(20)
    lab.infra.inject("inference", "lying", fix_after=None)
    while not lab.infra.effects:
        lab.step()
    real_probe = lab.prober.probe
    lab.prober.probe = lambda t: ProbeResult(t, True, lab.clock.now()) if t == "inference" else real_probe(t)
    lab.run(20)
    check("L-6", "the probe is trusted: a well-formed but wrong 'healthy' answer closes the incident on a broken service",
          [lab.infra.effective("inference"), lab.ledger.incidents()[0]["state"]], [False, "RESOLVED"], limitation=True)
    lab, r, crashed, _ = interrupted("after_notification_send", target="consumer", fix_after=None, config=Config(max_attempts=1), restart=200)
    check("L-7", "notification delivery is at least once: a crash between the send and its record repeats the message under the same key",
          [len(lab.notifier.sent), len({n[1] for n in lab.notifier.sent}), lab.ledger.con.execute(NOTE_Q, ("ESCALATION",)).fetchall()],
          [2, 1, [("SENT", 2)]], limitation=True)
    lab, r, _ = crash_and_restart("after_effect", lookup_unknown=True)
    check("L-5", "effect happened but cannot be looked up: stays INDETERMINATE until an operator decides",
          [lab.infra.effect_count(), lab.ledger.actions()[0]["state"], r["status"]["inference"]],
          [1, "INDETERMINATE", "HOLD"], limitation=True)


def main():
    for demo in (demo_A, demo_B, demo_C, demo_D, demo_E, demo_F, demo_G, demo_H, demo_I, demo_J, demo_K, demo_L):
        try:
            demo()
        finally:
            cleanup()
    counts = {k: sum(1 for c in CHECKS if c["outcome"] == k) for k in ("PASS", "LIMITATION", "FAIL")}
    out = {"checks": CHECKS, "counts": counts, "guarded_attempts": ATTEMPTS}
    rd = Path(os.environ.get("RESULTS_DIR", ROOT / "demo" / "results"))
    rd.mkdir(parents=True, exist_ok=True)
    (rd / "results.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    lines = ["# Demonstration results", "",
             f"{len(CHECKS)} checks: {counts['PASS']} PASS, {counts['LIMITATION']} LIMITATION, {counts['FAIL']} FAIL. "
             f"Guarded socket attempts: {ATTEMPTS['socket']}; subprocess attempts: {ATTEMPTS['subprocess']}.", "",
             "| id | check | outcome |", "|---|---|---|"]
    lines += [f"| {c['id']} | {c['title']} | {c['outcome']} |" for c in CHECKS]
    (rd / "summary.md").write_text("\n".join(lines) + "\n")
    print(lines[2])
    for c in CHECKS:
        if c["outcome"] == "FAIL":
            print("FAIL", c["id"], c["title"], "expected", c["expected"], "observed", c["observed"])
    return 1 if counts["FAIL"] or any(ATTEMPTS.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
