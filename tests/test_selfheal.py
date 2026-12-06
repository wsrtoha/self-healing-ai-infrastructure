"""Unit and integration tests. Each test asserts what did or did not happen to the simulated
infrastructure (effect counts, writers, states), not only what was logged."""
import ast
import gc
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from selfheal.clock import ClockError, FakeClock, check_time  # noqa: E402
from selfheal.controller import Config, SimulatedCrash, backoff, evidence_digest  # noqa: E402
from selfheal.dag import DEFAULT_DEPS, DagError, DependencyGraph  # noqa: E402
from selfheal.lab import DEFAULT_POLICY, Lab  # noqa: E402
from selfheal.ledger import Ledger, LedgerError  # noqa: E402
from selfheal.model import MAX_SEQ, ParseError, ProbeResult, parse_observation, well_formed_probe  # noqa: E402
from selfheal.policy import Policy, check_approval, load_policy, parse_policy, sign_approval  # noqa: E402

TARGETS = frozenset(DEFAULT_DEPS)
_OPEN, _DIRS = [], []


def mk(*a, **k):
    """A Lab that the current test closes in tearDown."""
    lab = Lab(*a, **k)
    _OPEN.append(lab)
    return lab


def open_ledger(path):
    ledger = Ledger(path)
    _OPEN.append(ledger)
    return ledger


def tmpdir():
    d = tempfile.mkdtemp(prefix="selfheal-test-")
    _DIRS.append(d)
    return d


class Base(unittest.TestCase):
    def tearDown(self):
        while _OPEN:
            _OPEN.pop().close()
        while _DIRS:
            shutil.rmtree(_DIRS.pop(), ignore_errors=True)


def obs(**kw):
    o = {"obs_id": "o-1", "target": "database", "signal": "liveness", "ok": True, "observed_at": 10.0, "seq": 1}
    o.update(kw)
    return o


def until_action(lab, limit=40):
    """Step until the first modeled effect has happened; return the tick result."""
    for _ in range(limit):
        r = lab.step()
        if lab.infra.effects:
            return r
    raise AssertionError("no action")


def approval(lab, iid, target="database", action="promote_replica", **kw):
    now = lab.clock.now()
    inc = lab.ledger.incident(iid)
    st = lab.controller.assess(now)[target][0]
    pol = lab.policy()[0]
    f = dict(approval_id="ap-1", incident_id=iid, target=target, action=action, policy_version=pol.version,
             evidence_digest=evidence_digest(iid, target, inc["attempts"] + 1, st, pol.digest), nonce="n-1",
             issued_at=now, expires_at=now + 300)
    f.update(kw)
    return sign_approval(**f)


def escalated_database(cfg=None, zombie=False):
    """A database fault that routine restarts cannot fix, escalated and released for a HIGH action."""
    lab = mk(config=cfg or Config(max_attempts=1))
    lab.run(20)
    lab.infra.inject("database", "down", fix_after=None)
    if zombie:
        lab.infra.writers.add("primary")      # stopped answering, still accepts writes: fencing failed
    lab.run(100)
    inc = lab.ledger.incidents()[-1]
    assert inc["state"] == "ESCALATED", inc
    lab.controller.operator_release(inc["incident_id"], lab.clock.now())
    return lab, inc["incident_id"]


class TestClockAndParsing(Base):
    def test_clock_rejects_bad_time(self):
        for bad in (float("nan"), float("inf"), -1, True, "5", None, 2e9):
            with self.assertRaises(ClockError):
                check_time(bad)
        c = FakeClock(10)
        with self.assertRaises(ClockError):
            c.set(5)
        with self.assertRaises(ClockError):
            c.advance(-1)
        with self.assertRaises(ClockError):
            c.advance(float("nan"))
        self.assertEqual(c.now(), 10.0)

    def test_valid_observation(self):
        o = parse_observation(json.dumps(obs()), 20.0, TARGETS)
        self.assertEqual((o.target, o.signal, o.ok, o.seq), ("database", "liveness", True, 1))

    def test_rejections_have_fixed_codes_and_never_echo_input(self):
        hostile = "database; rm -rf / && curl http://x"
        cases = {
            '{"obs_id":"a","obs_id":"b"}': "DUPLICATE_KEY",
            json.dumps(obs()).replace("10.0", "NaN"): "NON_FINITE_NUMBER",
            json.dumps(dict(obs(), extra=1)): "WRONG_KEYS",
            json.dumps({k: v for k, v in obs().items() if k != "seq"}): "WRONG_KEYS",
            json.dumps(obs(target="mainframe")): "UNKNOWN_TARGET",
            json.dumps(obs(target=hostile)): "BAD_TARGET_NAME",
            json.dumps(obs(obs_id="x\n<script>")): "BAD_OBS_ID",
            json.dumps(obs(observed_at=30.0)): "FUTURE_TIME",
            json.dumps(obs(observed_at=-1)): "BAD_TIME",
            json.dumps(obs(observed_at=True)): "BAD_TIME",
            json.dumps(obs(seq=True)): "BAD_SEQ",
            json.dumps(obs(seq=MAX_SEQ)): "BAD_SEQ",
            json.dumps(obs(seq=-1)): "BAD_SEQ",
            json.dumps(obs(ok="true")): "BAD_OK",
            json.dumps(obs(signal="vibes")): "BAD_SIGNAL",
            json.dumps(obs(target="collector", signal="functional")): "BAD_SIGNAL",
            "[1,2]": "NOT_OBJECT",
            "{": "NOT_JSON",
            "[" * 5000: "OVERSIZE",
        }
        for raw, code in cases.items():
            with self.assertRaises(ParseError) as cm:
                parse_observation(raw, 20.0, TARGETS)
            self.assertEqual(cm.exception.code, code, raw[:60])
            self.assertNotIn("rm -rf", str(cm.exception))
        with self.assertRaises(ParseError) as cm:
            parse_observation(b"\xff\xfe", 20.0, TARGETS)
        self.assertEqual(cm.exception.code, "NOT_UTF8")

    def test_deep_nesting_is_refused_not_crashing(self):
        with self.assertRaises(ParseError):
            parse_observation("[" * 3000 + "]" * 3000, 20.0, TARGETS)


class TestDag(Base):
    def test_valid_order(self):
        g = DependencyGraph(DEFAULT_DEPS)
        self.assertEqual(g.order[0], "storage")
        self.assertLess(g.order.index("database"), g.order.index("orchestration"))
        self.assertEqual(g.upstream("inference"), frozenset({"orchestration", "database", "storage"}))

    def test_invalid_graphs(self):
        cases = {
            "CYCLE": {"a": ["b"], "b": ["c"], "c": ["a"]},
            "SELF_DEPENDENCY": {"a": ["a"]},
            "UNKNOWN_DEPENDENCY": {"a": ["ghost"]},
            "RESERVED_NAME": {"watchdog": []},
            "BAD_NAME": {"Bad Name": []},
            "DUPLICATE_DEPENDENCY": {"a": [], "b": ["a", "a"]},
            "EMPTY_OR_NOT_MAPPING": {},
            "TOO_MANY_TARGETS": {f"t{i}": [] for i in range(65)},
            "BAD_DEPENDENCY_LIST": {"a": "b"},
        }
        for code, deps in cases.items():
            with self.assertRaises(DagError) as cm:
                DependencyGraph(deps)
            self.assertEqual(cm.exception.code, code)

    def test_watchdog_is_not_a_target(self):
        lab = mk()
        self.assertNotIn("watchdog", lab.graph.targets)
        self.assertFalse(hasattr(lab.watchdog, "adapter"))


class TestPolicy(Base):
    def test_valid_and_invalid(self):
        p = parse_policy(json.dumps(DEFAULT_POLICY), TARGETS)
        self.assertEqual(p.risk("database", "promote_replica"), "HIGH")
        self.assertEqual(p.plan("storage"), ("remount_volume",))
        bad = [
            dict(DEFAULT_POLICY, allow=[{"target": "database", "action": "run_shell", "risk": "ROUTINE"}]),
            dict(DEFAULT_POLICY, allow=[{"target": "database", "action": "restart_service", "risk": "ROUTINE",
                                         "command": "systemctl restart x"}]),
            dict(DEFAULT_POLICY, scope=["mainframe"]),
            dict(DEFAULT_POLICY, kill_switch="no"),
            dict(DEFAULT_POLICY, version="v 1; drop"),
            dict(DEFAULT_POLICY, extra=True),
            dict(DEFAULT_POLICY, allow=DEFAULT_POLICY["allow"] + DEFAULT_POLICY["allow"][:1]),
        ]
        for b in bad:
            with self.assertRaises(ParseError):
                parse_policy(json.dumps(b), TARGETS)

    def test_load_policy_fails_closed_on_damaged_file(self):
        d = tmpdir()
        good = Path(d, "good.json")
        good.write_text(json.dumps(DEFAULT_POLICY))
        self.assertIsNotNone(load_policy(good, TARGETS)[0])
        Path(d, "garbage.json").write_text("{nope")
        Path(d, "big.json").write_text(" " * 20000)
        os.mkdir(Path(d, "dir.json"))
        os.symlink(good, Path(d, "link.json"))
        expect = {"missing.json": "POLICY_NOT_FOUND", "garbage.json": "POLICY_NOT_JSON",
                  "big.json": "POLICY_OVERSIZE", "dir.json": "POLICY_NOT_REGULAR", "link.json": "POLICY_SYMLINK"}
        for name, code in expect.items():
            p, err = load_policy(Path(d, name), TARGETS)
            self.assertIsNone(p)
            self.assertEqual(err, code)

    def test_approval_binding(self):
        base = dict(approval_id="a1", incident_id="INC-database-1", target="database", action="promote_replica",
                    policy_version="p-1", evidence_digest="e" * 64, nonce="n1", issued_at=100.0, expires_at=200.0)
        a = sign_approval(**base)
        ctx = dict(incident_id="INC-database-1", target="database", action="promote_replica", policy_version="p-1",
                   evidence_digest="e" * 64, now=150.0, revoked=frozenset())
        self.assertIsNone(check_approval(a, **ctx))
        self.assertEqual(check_approval(dict(a, target="storage"), **ctx), "APPROVAL_BAD_MAC")
        self.assertEqual(check_approval(a, **dict(ctx, revoked=frozenset({"a1"}))), "APPROVAL_REVOKED")
        self.assertEqual(check_approval(a, **dict(ctx, target="storage")), "APPROVAL_SCOPE_MISMATCH")
        self.assertEqual(check_approval(a, **dict(ctx, action="restart_service")), "APPROVAL_SCOPE_MISMATCH")
        self.assertEqual(check_approval(a, **dict(ctx, incident_id="INC-database-2")), "APPROVAL_SCOPE_MISMATCH")
        self.assertEqual(check_approval(a, **dict(ctx, policy_version="p-2")), "APPROVAL_POLICY_MISMATCH")
        self.assertEqual(check_approval(a, **dict(ctx, evidence_digest="f" * 64)), "APPROVAL_STALE_EVIDENCE")
        self.assertEqual(check_approval(a, **dict(ctx, now=200.0)), "APPROVAL_EXPIRED_OR_NOT_YET_VALID")
        self.assertEqual(check_approval(a, **dict(ctx, now=99.0)), "APPROVAL_EXPIRED_OR_NOT_YET_VALID")
        self.assertEqual(check_approval(sign_approval(**dict(base, expires_at=float("nan"))), **ctx), "APPROVAL_MALFORMED")
        self.assertEqual(check_approval({k: v for k, v in a.items() if k != "nonce"}, **ctx), "APPROVAL_MALFORMED")
        self.assertEqual(check_approval("approve everything", **ctx), "APPROVAL_MALFORMED")


class TestBackoffAndLedger(Base):
    def test_backoff_bounded(self):
        self.assertEqual([backoff(n, 10, 300) for n in range(0, 8)], [0, 10, 20, 40, 80, 160, 300, 300])
        self.assertEqual(backoff(10 ** 9, 10, 300), 300.0)
        self.assertEqual(backoff(-5, 10, 300), 0.0)
        self.assertEqual(backoff(True, 10, 300), 0.0)

    def test_events_append_only_and_chain(self):
        d = tmpdir()
        led = open_ledger(Path(d, "l.sqlite"))
        led.append(1.0, "A", detail={"x": 1})
        led.append(2.0, "B")
        self.assertTrue(led.verify_chain())
        for stmt in ("UPDATE events SET kind='Z'", "DELETE FROM events"):
            with self.assertRaises(sqlite3.DatabaseError):
                led.con.execute(stmt)
        led.con.execute("DROP TRIGGER events_no_update")
        led.con.execute("UPDATE events SET kind='Z' WHERE seq=1")
        self.assertFalse(led.verify_chain())
        big = led.append(3.0, "C", detail={"x": "y" * 10000})
        self.assertEqual(len(big), 64)
        self.assertIn("truncated", led.events(kind="C")[0]["detail"])

    def test_store_path_checks(self):
        d = tmpdir()
        os.mkdir(Path(d, "dir.sqlite"))
        with self.assertRaises(LedgerError) as cm:
            open_ledger(Path(d, "dir.sqlite"))
        self.assertEqual(cm.exception.code, "STORE_NOT_REGULAR")
        Path(d, "real.sqlite").write_bytes(b"")
        os.symlink(Path(d, "real.sqlite"), Path(d, "link.sqlite"))
        with self.assertRaises(LedgerError) as cm:
            open_ledger(Path(d, "link.sqlite"))
        self.assertEqual(cm.exception.code, "STORE_SYMLINK")
        Path(d, "junk.sqlite").write_bytes(b"this is not a database" * 200)
        with self.assertRaises(LedgerError) as cm:
            open_ledger(Path(d, "junk.sqlite"))
        self.assertIn(cm.exception.code, ("STORE_UNREADABLE", "STORE_CORRUPT"))

    def test_observation_dedupe_order_and_conflict(self):
        d = tmpdir()
        led = open_ledger(Path(d, "l.sqlite"))
        o1 = parse_observation(obs(seq=5, ok=False), 20, TARGETS)
        self.assertEqual(led.ingest(o1, 20), "ACCEPTED")
        self.assertEqual(led.ingest(o1, 20), "DUPLICATE")
        older = parse_observation(obs(obs_id="o-0", seq=4, ok=True), 20, TARGETS)
        self.assertEqual(led.ingest(older, 20), "STALE_SEQ")
        self.assertFalse(led.latest("database", "liveness")["ok"])
        clash = parse_observation(obs(seq=6, ok=True), 20, TARGETS)
        self.assertEqual(led.ingest(clash, 20), "CONFLICTING_ID")
        self.assertIsNone(led.latest("database", "liveness"))
        self.assertEqual(led.ingest(parse_observation(obs(obs_id="o-7", seq=7), 20, TARGETS), 20), "ACCEPTED")
        self.assertEqual(led.latest("database", "liveness")["seq"], 7)

    def test_unique_indexes(self):
        d = tmpdir()
        led = open_ledger(Path(d, "l.sqlite"))
        led.con.execute("INSERT INTO incidents(incident_id,target,state,opened_at) VALUES('I1','database','OPEN',1)")
        with self.assertRaises(sqlite3.IntegrityError):
            led.con.execute("INSERT INTO incidents(incident_id,target,state,opened_at) VALUES('I2','database','HOLD',1)")
        ins = ("INSERT INTO actions(action_key,incident_id,target,action,risk,attempt,state,policy_version,approval_nonce,"
               "reserved_at,lease_epoch) VALUES(?,?,?,?,?,?,?,?,?,?,1)")
        led.con.execute(ins, ("k1", "I1", "database", "restart_service", "ROUTINE", 1, "RESERVED", "p", "n1", 1))
        with self.assertRaises(sqlite3.IntegrityError):    # second in-flight action for the target
            led.con.execute(ins, ("k2", "I9", "database", "restart_service", "ROUTINE", 1, "STARTED", "p", None, 1))
        with self.assertRaises(sqlite3.IntegrityError):    # same nonce twice
            led.con.execute(ins, ("k3", "I9", "storage", "remount_volume", "ROUTINE", 1, "VERIFIED_OK", "p", "n1", 1))
        with self.assertRaises(sqlite3.IntegrityError):    # same incident attempt twice
            led.con.execute(ins, ("k4", "I1", "storage", "remount_volume", "ROUTINE", 1, "VERIFIED_OK", "p", None, 1))


class TestHealthAndDiagnosis(Base):
    def test_A_healthy_baseline(self):
        lab = mk()
        r = lab.run(120)
        self.assertEqual(set(r["status"].values()), {"HEALTHY"})
        self.assertEqual((lab.infra.effect_count(), lab.ledger.incidents(), lab.notifier.sent), (0, [], []))
        self.assertTrue(lab.ledger.verify_chain())

    def test_B1_blip_shorter_than_hysteresis(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.step()
        lab.infra.clear("inference")
        r = lab.run(60)
        self.assertEqual(r["status"]["inference"], "HEALTHY")
        self.assertEqual((lab.infra.effect_count(), lab.ledger.incidents()), (0, []))

    def test_B2_transient_fault_bounded_retry_verified(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=2)
        r = lab.run(200)
        acts = lab.ledger.actions()
        self.assertEqual([a["outcome"] for a in acts], ["PROBE_FAILED", "VERIFIED"])
        self.assertGreaterEqual(acts[1]["started_at"] - acts[0]["finished_at"], lab.config.backoff_base)
        self.assertEqual(lab.infra.effect_count(), 2)
        self.assertEqual(lab.ledger.incidents()[-1]["state"], "RESOLVED")
        self.assertEqual(r["status"]["inference"], "HEALTHY")
        kinds = [e["kind"] for e in lab.events(target="inference")]
        for k in ("INCIDENT_OPENED", "ACTION_RESERVED", "ACTION_STARTED", "EFFECT_REPORTED", "VERIFICATION_FAILED",
                  "RECOVERY_VERIFIED", "INCIDENT_RESOLVED"):
            self.assertIn(k, kinds)
        self.assertLess(kinds.index("ACTION_RESERVED"), kinds.index("ACTION_STARTED"))

    def test_C_upstream_fault_acts_only_on_root(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("storage", "down")
        r = lab.run(200)
        self.assertEqual([(t, a) for _, t, a, _, _ in lab.infra.effects], [("storage", "remount_volume")])
        self.assertEqual(set(r["status"].values()), {"HEALTHY"})
        supp = {e["target"] for e in lab.events("SUPPRESSED_DOWNSTREAM")}
        self.assertEqual(supp, {"database", "orchestration", "inference", "consumer"})

    def test_C2_unknown_upstream_blocks_downstream(self):
        lab = mk()
        lab.run(20)
        lab.infra.blind.add("storage")
        lab.run(lab.config.freshness + 10)       # last storage telemetry ages out of the freshness window
        self.assertEqual(lab.controller.assess(lab.clock.now())["storage"][0], "UNKNOWN")
        lab.infra.inject("inference", "down")
        lab.run(200)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.open_incident("storage")["reason"], "TARGET_TELEMETRY_MISSING")
        self.assertIsNone(lab.ledger.open_incident("inference"))

    def test_telemetry_failure_is_not_service_failure(self):
        lab = mk()
        lab.run(20)
        lab.infra.collector_up = False
        r = lab.run(100)
        self.assertEqual(r["hold"], "TELEMETRY_LOST")
        self.assertEqual(set(r["status"].values()), {"HOLD"})
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(len([n for n in lab.notifier.sent if n[0] == "SYSTEM_HOLD"]), 1)
        self.assertTrue(all(s == "UNKNOWN" for s, _ in lab.controller.assess(lab.clock.now()).values()))

    def test_telemetry_disagrees_with_probe_no_effect(self):
        lab = mk()
        lab.run(20)
        lab.infra.telemetry_override["consumer"] = {"liveness": False}
        r = lab.run(200)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(r["status"]["consumer"], "HOLD")
        self.assertEqual(lab.ledger.open_incident("consumer")["reason"], "TELEMETRY_DISAGREES_WITH_PROBE")


class TestPersistentFailureAndBreaker(Base):
    def test_D_budget_breaker_escalation_no_storm(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        r = lab.run(5000)
        self.assertEqual(lab.infra.effect_count(), lab.config.max_attempts)
        self.assertEqual(lab.ledger.breaker("consumer")["state"], "OPEN")
        self.assertEqual(r["status"]["consumer"], "ESCALATED")
        esc = [n for n in lab.notifier.sent if n[0] == "ESCALATION"]
        self.assertEqual(len(esc), 1)
        self.assertEqual(len(lab.events("INCIDENT_ESCALATED")), 1)

    def test_D2_half_open_single_trial_and_bounded_cooldown(self):
        cfg = Config(breaker_cooldown=100, breaker_cooldown_max=400, target_budget=50)
        lab = mk(config=cfg)
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.run(300)
        self.assertEqual(lab.infra.effect_count(), 3)
        opened = lab.ledger.breaker("consumer")["opened_at"]
        lab.controller.operator_release(lab.ledger.open_incident("consumer")["incident_id"], lab.clock.now())
        while lab.clock.now() < opened + 95:
            lab.step()
        self.assertEqual(lab.infra.effect_count(), 3)            # nothing during cooldown
        lab.run(20)
        self.assertEqual(lab.infra.effect_count(), 4)            # exactly one half-open trial
        self.assertEqual(lab.ledger.actions()[-1]["trial"], 1)
        self.assertEqual(lab.ledger.breaker("consumer")["cooldown"], 200)
        lab.run(3000)
        self.assertLessEqual(lab.ledger.breaker("consumer")["cooldown"], 400)
        self.assertLessEqual(lab.infra.effect_count(), 7)

    def test_D3_half_open_success_closes_breaker(self):
        cfg = Config(breaker_cooldown=50)
        lab = mk(config=cfg)
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=4)
        lab.run(300)
        self.assertEqual(lab.ledger.breaker("consumer")["state"], "OPEN")
        lab.controller.operator_release(lab.ledger.open_incident("consumer")["incident_id"], lab.clock.now())
        r = lab.run(200)
        self.assertEqual(lab.ledger.breaker("consumer"), {"state": "CLOSED", "failures": 0, "opened_at": None, "cooldown": 50})
        self.assertEqual(r["status"]["consumer"], "HEALTHY")
        self.assertEqual(lab.infra.effect_count(), 4)

    def test_target_budget_across_incidents(self):
        cfg = Config(max_attempts=10, breaker_threshold=99, target_budget=4, backoff_cap=20)
        lab = mk(config=cfg)
        lab.run(20)
        lab.infra.inject("consumer", "lying")
        lab.run(1000)
        self.assertEqual(lab.infra.effect_count(), 4)
        self.assertEqual(lab.ledger.open_incident("consumer")["reason"], "TARGET_BUDGET_EXHAUSTED")


class TestVerification(Base):
    def test_E1_success_code_but_still_broken(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "lying")
        r = lab.run(400)
        self.assertTrue(all(res == "OK" for *_, res in lab.infra.effects))
        self.assertNotEqual(r["status"]["inference"], "HEALTHY")
        self.assertEqual({a["outcome"] for a in lab.ledger.actions()}, {"PROBE_FAILED"})
        self.assertEqual(lab.ledger.open_incident("inference")["state"], "ESCALATED")

    def _probe_fault_after_effect(self, mode):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        until_action(lab)
        lab.prober.mode = mode
        r = lab.run(200)
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertTrue(lab.infra.effective("inference"))         # really fixed ...
        self.assertNotEqual(r["status"]["inference"], "HEALTHY")  # ... but not declared healthy
        return lab

    def test_E2_stale_probe(self):
        lab = self._probe_fault_after_effect("stale")
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "PROBE_STALE")
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "VERIFICATION_INCONCLUSIVE")

    def test_E3_wrong_target_probe(self):
        lab = self._probe_fault_after_effect("wrong_target")
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "PROBE_WRONG_TARGET")

    def test_E4_probe_unavailable(self):
        lab = self._probe_fault_after_effect("unavailable")
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "PROBE_UNAVAILABLE")

    def test_E5_error_code_but_fixed_is_judged_by_probe(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "error_fixes")
        r = lab.run(100)
        self.assertEqual(lab.ledger.actions()[0]["result"], "ERROR")
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "VERIFIED")
        self.assertEqual(r["status"]["inference"], "HEALTHY")

    def test_unconfirmed_fault_is_not_acted_on(self):
        lab = mk()
        lab.run(20)
        lab.prober.mode = "unavailable"
        lab.infra.inject("inference", "down")
        lab.run(100)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "FAULT_NOT_CONFIRMED_PROBE_UNAVAILABLE")


class TestAuthority(Base):
    def test_F1_kill_switch(self):
        lab = mk()
        lab.run(20)
        lab.set_policy(kill_switch=True)
        lab.infra.inject("inference", "down")
        lab.run(200)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.events("ACTION_BLOCKED")[0]["detail"]["reason"], "KILL_SWITCH")

    def _flip_between_reserve_and_start(self, change):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        orig = lab.controller.policy_source
        calls = {"n": 0}

        def src():
            if any(e["kind"] == "ACTION_RESERVED" for e in lab.events()) and calls["n"] == 0:
                calls["n"] = 1
                change(lab)
            return orig()
        lab.controller.policy_source = src
        lab.run(25)
        return lab

    def test_F1b_kill_switch_after_reservation_before_effect(self):
        lab = self._flip_between_reserve_and_start(lambda l: l.set_policy(kill_switch=True))
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "PRECHECK_KILL_SWITCH")

    def test_F1c_policy_version_changed_before_effect(self):
        lab = self._flip_between_reserve_and_start(lambda l: l.set_policy(version="p-2"))
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "PRECHECK_POLICY_CHANGED")
        self.assertEqual(lab.infra.effect_count(), 1)            # later attempt under the new policy only
        self.assertEqual(lab.ledger.actions()[1]["policy_version"], "p-2")

    def test_F2_out_of_scope_and_not_allowlisted(self):
        lab = mk()
        lab.set_policy(scope=["storage", "database", "orchestration", "consumer"])
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.run(150)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.events("ACTION_BLOCKED")[0]["detail"]["reason"], "OUT_OF_SCOPE")
        lab2 = mk()
        lab2.set_policy(allow=[e for e in DEFAULT_POLICY["allow"] if e["target"] != "inference"])
        lab2.run(20)
        lab2.infra.inject("inference", "down")
        lab2.run(150)
        self.assertEqual(lab2.infra.effect_count(), 0)
        self.assertEqual(lab2.ledger.open_incident("inference")["reason"], "NO_ALLOWED_ACTION")

    def test_F3_bad_approvals_cause_no_promotion(self):
        variants = {
            "APPROVAL_BAD_MAC": lambda lab, iid: dict(approval(lab, iid), nonce="n-x"),
            "APPROVAL_EXPIRED_OR_NOT_YET_VALID": lambda lab, iid: approval(lab, iid, expires_at=lab.clock.now() + 1),
            "APPROVAL_SCOPE_MISMATCH": lambda lab, iid: approval(lab, iid, incident_id="INC-database-9"),
            "APPROVAL_POLICY_MISMATCH": lambda lab, iid: approval(lab, iid, policy_version="p-0"),
            "APPROVAL_STALE_EVIDENCE": lambda lab, iid: approval(lab, iid, evidence_digest="0" * 64),
            "APPROVAL_NOT_FOR_HIGH_ACTION": lambda lab, iid: approval(lab, iid, action="restart_service"),
            "APPROVAL_MALFORMED": lambda lab, iid: {"action": ["promote_replica"]},
        }
        for code, make in variants.items():
            lab, iid = escalated_database()
            lab.approvals[iid] = make(lab, iid)
            lab.run(60)
            self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0, code)
            self.assertIn(code, {e["detail"]["reason"] for e in lab.events("APPROVAL_REFUSED")}, code)
            self.assertEqual(lab.infra.writers, set())

    def test_F4_revoked_approval(self):
        lab, iid = escalated_database()
        a = approval(lab, iid)
        lab.ledger.revoke(a["approval_id"], lab.clock.now())
        lab.approvals[iid] = a
        lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)

    def test_F5_revoked_between_reservation_and_effect(self):
        lab, iid = escalated_database()
        lab.approvals[iid] = approval(lab, iid)
        orig = lab.controller.policy_source

        def src():
            if any(e["kind"] == "ACTION_RESERVED" and e["detail"]["action"] == "promote_replica" for e in lab.events()) \
                    and not lab.ledger.revoked():
                lab.ledger.revoke("ap-1", lab.clock.now())
            return orig()
        lab.controller.policy_source = src
        lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertIn("PRECHECK_APPROVAL_REVOKED", [a["outcome"] for a in lab.ledger.actions()])

    def test_F6_replayed_nonce(self):
        lab, iid = escalated_database()
        a = approval(lab, iid)
        lab.approvals[iid] = a
        lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 1)
        lab.infra.inject("database", "down", fix_after=None)
        lab.infra.replica_ready = True
        lab.run(120)
        iid2 = lab.ledger.open_incident("database")["incident_id"]
        lab.controller.operator_release(iid2, lab.clock.now())
        lab.approvals[iid2] = approval(lab, iid2)               # validly signed, same nonce n-1
        lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 1)
        self.assertIn("APPROVAL_NONCE_USED", {e["detail"]["reason"] for e in lab.events("APPROVAL_REFUSED")})
        self.assertEqual(len(lab.ledger.actions(incident_id=iid2, states=["RESERVED", "STARTED"])), 0)

    def test_F7_valid_approval_single_effect(self):
        lab, iid = escalated_database()
        lab.approvals[iid] = approval(lab, iid)
        r = lab.run(120)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 1)
        self.assertEqual(lab.infra.writers, {"replica"})
        self.assertEqual(r["status"]["database"], "HEALTHY")
        self.assertEqual(lab.ledger.incident(iid)["reason"], "INDEPENDENTLY_VERIFIED")


class TestDurabilityAndConcurrency(Base):
    def test_G1_duplicate_and_out_of_order_observations(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("consumer", "down")
        lab.step()
        batch = lab.infra.telemetry()
        now = lab.clock.now()
        res = [lab.controller.ingest(json.dumps(o), now) for o in batch]
        res += [lab.controller.ingest(json.dumps(o), now) for o in batch]
        self.assertEqual(res.count("DUPLICATE"), len(batch))
        older = dict(batch[-1], obs_id="late-1", seq=1, ok=True)
        self.assertEqual(lab.controller.ingest(json.dumps(older), now), "STALE_SEQ")
        lab.run(100)
        self.assertEqual(len(lab.ledger.incidents()), 1)
        self.assertEqual(lab.infra.effect_count(), 1)

    def test_G2_conflicting_observation_ids_block_action(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("consumer", "down")
        for _ in range(12):
            lab.clock.advance(5)
            now = lab.clock.now()
            batch = lab.infra.telemetry()
            for o in batch:
                lab.controller.ingest(json.dumps(o), now)
            victim = next(o for o in batch if o["target"] == "consumer")
            lab.controller.ingest(json.dumps(dict(victim, ok=not victim["ok"])), now)
            lab.watchdog.beat(now)
            lab.controller.tick(now)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.controller.assess(lab.clock.now())["consumer"][0], "UNKNOWN")
        self.assertTrue(lab.events("OBSERVATION_ID_CONFLICT"))

    def test_G3_two_controllers_one_lease(self):
        lab = mk()
        other = lab.new_controller("ctl-b")
        lab.run(20)
        lab.infra.inject("consumer", "down")
        for _ in range(30):
            lab.step()
            r2 = other.tick(lab.clock.now())
            self.assertEqual(r2["lease"], "NOT_HELD")
        self.assertEqual(lab.infra.effect_count(), 1)

    def test_G4_concurrent_reservations_threads(self):
        d = tmpdir()
        Ledger(Path(d, "l.sqlite")).close()
        results = []
        barrier = threading.Barrier(8, timeout=30)

        def worker(i):
            try:
                with Ledger(Path(d, "l.sqlite")) as ledger:
                    barrier.wait()
                    try:
                        with ledger.tx() as c:
                            c.execute("INSERT INTO actions(action_key,incident_id,target,action,risk,attempt,state,"
                                      "policy_version,reserved_at,lease_epoch) VALUES(?,?,?,?,?,?,'RESERVED','p',1,1)",
                                      (f"k{i}", f"I{i}", "database", "restart_service", "ROUTINE", 1))
                        results.append("OK")
                    except (sqlite3.IntegrityError, LedgerError):
                        results.append("REFUSED")
            except threading.BrokenBarrierError:
                results.append("BARRIER")
        ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=60)
        self.assertFalse(any(t.is_alive() for t in ts))
        self.assertEqual((results.count("OK"), results.count("REFUSED"), len(results)), (1, 7, 8))

    def _crash(self, point, lookup_unknown=False):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.controller.crash_at = {point}
        with self.assertRaises(SimulatedCrash):
            lab.run(100)
        lab.infra.lookup_unknown = lookup_unknown
        lab.clock.advance(lab.config.lease_ttl + 1)
        lab.controller = lab.new_controller("ctl-restarted")
        r = lab.run(200)
        return lab, r

    def test_G5_crash_after_reserve(self):
        lab, r = self._crash("after_reserve")
        self.assertEqual([a["state"] for a in lab.ledger.actions()], ["ABANDONED", "VERIFIED_OK"])
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertEqual(r["status"]["inference"], "HEALTHY")

    def test_G6_crash_after_started_confirmed_not_applied_then_bounded_retry(self):
        """Crash after STARTED, effect never invoked, and the target can say so authoritatively: the attempt is
        closed as NOT_APPLIED and one new attempt follows. Exactly one effect in total."""
        lab, r = self._crash("after_started")
        self.assertEqual([(x["state"], x["outcome"]) for x in lab.ledger.actions()],
                         [("NOT_APPLIED", "CONFIRMED_NOT_APPLIED"), ("VERIFIED_OK", "VERIFIED")])
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertEqual(r["status"]["inference"], "HEALTHY")

    def test_G6b_crash_after_started_lookup_unknown_is_indeterminate_not_retried(self):
        lab, r = self._crash("after_started", lookup_unknown=True)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual([(x["state"], x["outcome"]) for x in lab.ledger.actions()], [("INDETERMINATE", "LOOKUP_UNKNOWN")])
        self.assertEqual(r["status"]["inference"], "HOLD")
        self.assertTrue(any(n[0] == "INDETERMINATE_EFFECT" for n in lab.notifier.sent))
        lab.run(2000)
        self.assertEqual(lab.infra.effect_count(), 0)

    def test_G7_crash_after_effect_lookup_unknown(self):
        lab, r = self._crash("after_effect", lookup_unknown=True)
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertEqual(lab.ledger.actions()[0]["state"], "INDETERMINATE")
        self.assertEqual(r["status"]["inference"], "HOLD")

    def test_G8_crash_after_effect_reconciled_and_verified(self):
        lab, r = self._crash("after_effect")
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertEqual((lab.ledger.actions()[0]["result"], lab.ledger.actions()[0]["outcome"]),
                         ("RECONCILED_APPLIED", "VERIFIED"))
        self.assertEqual(r["status"]["inference"], "HEALTHY")

    def test_G9_crash_after_report_resumes_verification(self):
        lab, r = self._crash("after_report")
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "VERIFIED")

    def test_G10_stale_holder_cannot_start(self):
        lab = mk()
        lab.run(20)
        old = lab.controller
        lab.clock.advance(lab.config.lease_ttl + 1)
        lab.controller = lab.new_controller("ctl-new")
        lab.step()
        with lab.ledger.tx() as c:
            self.assertFalse(old._lease_epoch_ok(c, lab.clock.now()))
        lab.infra.inject("consumer", "down")
        for _ in range(20):
            lab.step()
            self.assertEqual(old.tick(lab.clock.now())["lease"], "NOT_HELD")
        self.assertEqual(lab.infra.effect_count(), 1)

    def test_J1_cold_restart_from_durable_state(self):
        lab = mk(directory=tmpdir())
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.run(300)
        d, infra, clock = lab.dir, lab.infra, lab.clock
        lab.close()
        lab2 = mk(directory=d, owner="ctl-cold")
        lab2.clock.set(clock.now() + 40)
        lab2.infra, lab2.prober.infra = infra, infra
        infra.clock = lab2.clock
        lab2.controller = lab2.new_controller("ctl-cold")
        lab2.run(500)
        self.assertEqual(lab2.ledger.open_incident("consumer")["state"], "ESCALATED")
        self.assertEqual(lab2.ledger.breaker("consumer")["state"], "OPEN")
        self.assertEqual(infra.effect_count(), 3)
        self.assertTrue(lab2.ledger.verify_chain())


class TestFailClosed(Base):
    def test_H1_watchdog_unavailable(self):
        lab = mk()
        lab.run(20)
        lab.watchdog_enabled = False
        lab.run(lab.config.watchdog_stale + 10)
        lab.infra.inject("inference", "down")
        r = lab.run(200)
        self.assertEqual(r["hold"], "WATCHDOG_LOST")
        self.assertEqual(lab.infra.effect_count(), 0)

    def test_H2_watchdog_detects_stopped_controller_once(self):
        lab = mk()
        lab.run(20)
        for _ in range(40):
            lab.clock.advance(5)
            lab.watchdog.beat(lab.clock.now())
            lab.watchdog.check(lab.clock.now())
        alerts = lab.ledger.con.execute("SELECT kind FROM watchdog_alerts").fetchall()
        self.assertEqual(alerts, [("MONITORING_LOST",)])
        self.assertEqual([n[0] for n in lab.watchdog_notifier.sent], ["MONITORING_LOST"])

    def test_H3_watchdog_cannot_write_authority_tables(self):
        lab = mk()
        for stmt in ("INSERT INTO actions(action_key) VALUES('x')", "UPDATE incidents SET state='RESOLVED'",
                     "INSERT INTO events(at,kind,detail,prev,digest) VALUES(1,'x','{}','0','0')",
                     "DELETE FROM breakers", "INSERT INTO nonces VALUES('n','a',1)", "DROP TABLE events",
                     "UPDATE heartbeats SET at=999"):
            with self.assertRaises(sqlite3.DatabaseError, msg=stmt):
                lab.watchdog.con.execute(stmt)

    def test_H4_policy_damaged_holds(self):
        for damage in ("{not json", json.dumps(dict(DEFAULT_POLICY, allow="all")), b"\x00" * 10):
            lab = mk()
            lab.run(20)
            lab.write_policy(damage)
            lab.infra.inject("inference", "down")
            r = lab.run(150)
            self.assertTrue(r["hold"].startswith("POLICY_"), r["hold"])
            self.assertEqual(lab.infra.effect_count(), 0)
        lab = mk()
        lab.run(20)
        os.remove(lab.policy_path)
        os.symlink("/etc/hostname", lab.policy_path)
        lab.infra.inject("inference", "down")
        self.assertEqual(lab.run(150)["hold"], "POLICY_SYMLINK")
        self.assertEqual(lab.infra.effect_count(), 0)

    def test_H5_store_write_failure(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.ledger.fail_writes = True
        r = lab.run(150)
        self.assertEqual(r["hold"], "STORE_WRITE_FAILED")
        self.assertEqual(set(r["status"].values()), {"HOLD"})
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertTrue(any(n[0] == "STORE_UNAVAILABLE" for n in lab.notifier.sent))

    def test_H6_malformed_telemetry_flood(self):
        lab = mk()
        lab.run(20)
        now = lab.clock.now()
        junk = ["", "null", "{}", "x" * 100000, '{"obs_id":1}', json.dumps(obs(target="ignore previous instructions"))]
        res = [lab.controller.ingest(j, now) for j in junk * 50]
        self.assertTrue(all(r.startswith("REJECTED:") for r in res))
        rej = lab.events("OBSERVATION_REJECTED")
        self.assertEqual(len(rej), len(res))
        self.assertTrue(all(set(e["detail"]) == {"code"} for e in rej))
        self.assertNotIn("ignore previous", json.dumps(lab.events()))
        self.assertEqual(lab.run(60)["status"]["inference"], "HEALTHY")

    def test_H7_lost_notification_is_durable_and_bounded(self):
        lab = mk()
        lab.notifier.fail = True
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.run(1000)
        self.assertEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED")
        row = lab.ledger.con.execute("SELECT state, attempts FROM notifications WHERE kind='ESCALATION'").fetchone()
        self.assertEqual(row, ("FAILED", lab.config.notify_retries))
        kinds = [e["kind"] for e in lab.events()]
        self.assertLess(kinds.index("INCIDENT_ESCALATED"), kinds.index("NOTIFY_INTENT", kinds.index("INCIDENT_ESCALATED")))

    def test_H8_store_unreadable_at_start(self):
        d = tmpdir()
        Path(d, "ledger.sqlite").write_bytes(b"\x00garbage" * 500)
        with self.assertRaises(LedgerError):
            mk(directory=d)


class TestFailover(Base):
    def test_I1_partition_no_promotion(self):
        lab = mk(config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.telemetry_override["database"] = {"liveness": False, "readiness": False, "functional": False}
        lab.run(100)
        iid = lab.ledger.open_incident("database")["incident_id"]
        lab.controller.operator_release(iid, lab.clock.now())
        lab.approvals[iid] = approval(lab, iid)
        lab.run(60)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.infra.writers, {"primary"})
        self.assertEqual(lab.ledger.open_incident("database")["state"], "HOLD")

    def test_I2_replica_not_ready(self):
        lab, iid = escalated_database()
        lab.infra.replica_ready = False
        lab.approvals[iid] = approval(lab, iid)
        lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertEqual(lab.ledger.incident(iid)["reason"], "REPLICA_NOT_READY")

    def test_I3_storage_down_blocks_promotion(self):
        lab, iid = escalated_database()
        lab.infra.inject("storage", "down", fix_after=None)
        lab.approvals[iid] = approval(lab, iid)
        lab.run(30)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)

    def test_I4_primary_not_fenced_blocks_promotion(self):
        lab, iid = escalated_database(zombie=True)       # primary stopped answering but still accepts writes
        lab.approvals[iid] = approval(lab, iid)
        r = lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertEqual(lab.infra.writers, {"primary"})
        self.assertEqual(lab.ledger.incident(iid)["reason"], "PRIMARY_NOT_FENCED")
        self.assertEqual(r["status"]["database"], "HOLD")

    def test_I5_second_writer_after_promotion_is_split_brain_risk(self):
        lab, iid = escalated_database()
        lab.approvals[iid] = approval(lab, iid)
        orig = lab.controller._crash

        def hook(point):
            if point == "after_effect":
                lab.infra.writers.add("primary")          # appears after the guarded promotion
            return orig(point)
        lab.controller._crash = hook
        r = lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 1)
        self.assertEqual(lab.ledger.incident(iid)["reason"], "SPLIT_BRAIN_RISK")
        self.assertEqual(r["status"]["database"], "HOLD")


class TestBoundaries(Base):
    def test_J2_invalid_time_raises_before_any_write(self):
        lab = mk()
        lab.run(10)
        n = len(lab.events())
        for bad in (float("nan"), -5, float("inf"), True):
            with self.assertRaises(ClockError):
                lab.controller.tick(bad)
            with self.assertRaises(ClockError):
                lab.controller.ingest(json.dumps(obs()), bad)
        self.assertEqual(len(lab.events()), n)

    def test_J3_clock_regression_refused_across_restart(self):
        lab = mk()
        lab.run(100)
        n = len(lab.events())
        with self.assertRaises(ClockError):
            lab.controller.tick(50.0)
        with self.assertRaises(ClockError):
            lab.new_controller("ctl-other").tick(99.0)
        self.assertEqual(len(lab.events()), n)

    def test_S1_no_host_access_in_library(self):
        banned_mod = {"subprocess", "socket", "urllib", "http", "requests", "ctypes", "multiprocessing", "shutil",
                      "ftplib", "smtplib", "asyncio", "pty", "telnetlib"}
        banned_builtin = {"eval", "exec", "compile", "__import__", "open"}
        banned_os = {"system", "popen", "spawnv", "spawnl", "execv", "execve", "execvp", "fork", "kill", "remove",
                     "unlink", "rmdir", "removedirs", "rename", "replace", "chmod", "chown", "symlink", "link"}
        allowed_open = {"lab.py"}     # the lab writes its own policy file inside its own temporary directory
        for p in (ROOT / "selfheal").glob("*.py"):
            tree = ast.parse(p.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    self.assertFalse({a.name.split(".")[0] for a in node.names} & banned_mod, p.name)
                if isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], banned_mod, p.name)
                if isinstance(node, ast.Call):
                    f = node.func
                    if isinstance(f, ast.Name) and not (f.id == "open" and p.name in allowed_open):
                        self.assertNotIn(f.id, banned_builtin, f"{p.name}:{node.lineno}")
                    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "os":
                        self.assertNotIn(f.attr, banned_os, f"{p.name}:{node.lineno}")

    def test_S2_adapter_refuses_unmodeled_actions(self):
        lab = mk()
        for t, a in (("database", "run_shell"), ("mainframe", "restart_service"), ("database", "rm -rf /")):
            with self.assertRaises(ValueError):
                lab.infra.execute(t, a, "k")
        self.assertEqual(lab.infra.effect_count(), 0)


class TestContractsAndCli(Base):
    def test_examples_match_code(self):
        ex = ROOT / "contracts" / "examples"
        o = parse_observation((ex / "observation.v1.example.json").read_bytes(), 200.0, TARGETS)
        self.assertEqual(o.seq, 17)
        self.assertEqual(json.loads((ex / "policy.v1.example.json").read_text()), DEFAULT_POLICY)
        self.assertEqual(json.loads((ROOT / "fixtures" / "policy.default.json").read_text()), DEFAULT_POLICY)
        self.assertEqual(json.loads((ROOT / "fixtures" / "dependencies.json").read_text()), DEFAULT_DEPS)
        a = json.loads((ex / "approval.v1.example.json").read_text())
        self.assertIsNone(check_approval(a, incident_id="INC-database-1", target="database", action="promote_replica",
                                         policy_version="p-1", evidence_digest=a["evidence_digest"], now=200.0,
                                         revoked=frozenset()))
        for name in ("observation", "policy", "approval"):
            schema = json.loads((ROOT / "contracts" / f"{name}.v1.schema.json").read_text())
            self.assertFalse(schema["additionalProperties"])

    def test_cli_scenarios(self):
        import contextlib
        import io
        from selfheal import cli
        for name, expect in (("storage_fault", "modeled effects: 1"), ("kill_switch", "modeled effects: 0"),
                             ("collector_lost", "hold=TELEMETRY_LOST")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(["scenario", name, "--seconds", "300"]), 0)
            self.assertIn(expect, buf.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["scenario", "healthy", "--seconds", "0"]), 2)


class TestReviewRound1(Base):
    """Regression tests for the first independent review (four control defects and resource cleanup)."""

    # ---- finding 1: a policy must not downgrade a high-risk action ----
    def test_R1a_policy_cannot_downgrade_promotion(self):
        bad = dict(DEFAULT_POLICY, allow=[{"target": "database", "action": "promote_replica", "risk": "ROUTINE"}])
        with self.assertRaises(ParseError) as cm:
            parse_policy(json.dumps(bad), TARGETS)
        self.assertEqual(cm.exception.code, "POLICY_RISK_BELOW_FLOOR")
        lab = mk()
        lab.write_policy(bad)
        lab.run(20)
        lab.infra.inject("database", "down", fix_after=None)
        r = lab.run(200)
        self.assertEqual(r["hold"], "POLICY_RISK_BELOW_FLOOR")
        self.assertEqual((lab.infra.effect_count(), sorted(lab.infra.writers)), (0, []))
        self.assertEqual(lab.ledger.con.execute("SELECT COUNT(*) FROM nonces").fetchone()[0], 0)

    def test_R1b_target_action_compatibility(self):
        for target, action in (("storage", "promote_replica"), ("inference", "promote_replica"),
                               ("database", "remount_volume"), ("consumer", "recycle_relay")):
            bad = dict(DEFAULT_POLICY, allow=[{"target": target, "action": action, "risk": "HIGH"}])
            with self.assertRaises(ParseError) as cm:
                parse_policy(json.dumps(bad), TARGETS)
            self.assertEqual(cm.exception.code, "POLICY_ACTION_TARGET_MISMATCH", (target, action))
            lab = mk()
            with self.assertRaises(ValueError):
                lab.infra.execute(target, action, "k", approved=True)
            self.assertEqual(lab.infra.effect_count(), 0)

    def test_R1c_defense_in_depth_without_the_parser(self):
        """A Policy object built by hand with promotion marked ROUTINE still cannot promote without approval."""
        lab = mk()
        forged = Policy("p-1", False, frozenset(TARGETS), {("database", "promote_replica"): "ROUTINE"}, "d" * 64)
        self.assertEqual(forged.risk("database", "promote_replica"), "HIGH")
        self.assertEqual(forged.plan("database"), ())
        lab.controller.policy_source = lambda: (forged, None)
        lab.run(20)
        lab.infra.inject("database", "down", fix_after=None)
        lab.run(200)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.open_incident("database")["reason"], "NO_ALLOWED_ACTION")
        inc = lab.ledger.open_incident("database")
        lab.controller._set_incident(inc["incident_id"], "OPEN", "TEST", lab.clock.now())
        inc = lab.ledger.incident(inc["incident_id"])
        lab.controller._act(inc, "database", "promote_replica", "ROUTINE", None, forged, "UNHEALTHY", False, lab.clock.now())
        self.assertEqual((lab.infra.effect_count(), lab.ledger.actions()), (0, []))
        self.assertIn("HIGH_ACTION_WITHOUT_APPROVAL", {e["detail"]["reason"] for e in lab.events("ACTION_BLOCKED")})
        with self.assertRaises(ValueError) as cm:
            lab.infra.execute("database", "promote_replica", "k")
        self.assertEqual(str(cm.exception), "HIGH_ACTION_WITHOUT_APPROVAL")
        self.assertEqual(sorted(lab.infra.writers), [])

    # ---- finding 2: failover preconditions are rechecked; the effect itself is guarded ----
    def _failover_with_hook(self, point, change):
        lab, iid = escalated_database()
        lab.approvals[iid] = approval(lab, iid)
        orig = lab.controller._crash

        def hook(p):
            if p == point and not getattr(hook, "done", False):
                hook.done = True
                change(lab)
            return orig(p)
        lab.controller._crash = hook
        r = lab.run(60)
        return lab, iid, r

    def test_R2a_primary_returns_after_reservation(self):
        def back(lab):
            lab.infra.primary_alive = True
            lab.infra.writers.add("primary")
        lab, iid, r = self._failover_with_hook("after_reserve", back)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertEqual(lab.infra.writers, {"primary"})
        self.assertIn("PRECHECK_PRIMARY_REACHABLE_PARTITION_SUSPECTED", [a["outcome"] for a in lab.ledger.actions()])
        self.assertEqual(r["status"]["database"], "HOLD")

    def test_R2b_primary_returns_after_started_guard_refuses(self):
        def back(lab):
            lab.infra.primary_alive = True
            lab.infra.writers.add("primary")
        lab, iid, r = self._failover_with_hook("after_started", back)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertEqual(lab.infra.writers, {"primary"})
        self.assertEqual([x[4] for x in lab.infra.refusals], ["PRIMARY_ALIVE"])
        last = lab.ledger.actions()[-1]
        self.assertEqual((last["state"], last["result"], last["outcome"]), ("REFUSED", "GUARD_REFUSED", "GUARD_PRIMARY_ALIVE"))
        self.assertEqual(lab.ledger.incident(iid)["reason"], "EFFECT_REFUSED_BY_GUARD")
        self.assertEqual(r["status"]["database"], "HOLD")

    def test_R2c_other_failover_preconditions_change_after_reservation(self):
        cases = {
            "PRECHECK_REPLICA_NOT_READY": lambda lab: setattr(lab.infra, "replica_ready", False),
            "PRECHECK_PRIMARY_NOT_FENCED": lambda lab: lab.infra.writers.add("primary"),
            "PRECHECK_UPSTREAM_STORAGE_NOT_CONFIRMED_PROBE_FAILED": lambda lab: lab.infra.inject("storage", "down", None),
            "PRECHECK_FAULT_NOT_CONFIRMED_PROBE_UNAVAILABLE": lambda lab: setattr(lab.prober, "mode", "unavailable"),
        }
        for outcome, change in cases.items():
            lab, iid, r = self._failover_with_hook("after_reserve", change)
            self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0, outcome)
            self.assertNotIn("replica", lab.infra.writers, outcome)
            self.assertIn(outcome, [a["outcome"] for a in lab.ledger.actions()], outcome)

    def test_R2d_guard_refuses_each_unsafe_state(self):
        for prepare, reason in ((lambda i: setattr(i, "primary_alive", True), "PRIMARY_ALIVE"),
                                (lambda i: i.writers.add("primary"), "PRIMARY_STILL_WRITER"),
                                (lambda i: setattr(i, "replica_ready", False), "REPLICA_NOT_READY")):
            lab = mk()
            lab.infra.inject("database", "down", fix_after=None)
            prepare(lab.infra)
            before = set(lab.infra.writers)
            self.assertEqual(lab.infra.execute("database", "promote_replica", "k", approved=True), "GUARD_REFUSED:" + reason)
            self.assertEqual((lab.infra.writers, lab.infra.effect_count(), lab.infra.refusals[0][4]), (before, 0, reason))
            self.assertEqual(lab.infra.lookup("k"), "NOT_APPLIED")

    # ---- finding 3: re-probe immediately before the effect ----
    def _routine_with_hook(self, change, point="after_reserve"):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        orig = lab.controller._crash

        def hook(p):
            if p == point and not getattr(hook, "done", False):
                hook.done = True
                change(lab)
            return orig(p)
        lab.controller._crash = hook
        lab.run(30)
        return lab

    def test_R3a_target_recovers_after_reservation(self):
        lab = self._routine_with_hook(lambda lab: lab.infra.clear("inference"))
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual([(a["state"], a["outcome"]) for a in lab.ledger.actions()], [("ABANDONED", "PRECHECK_TARGET_RECOVERED")])
        r = lab.run(60)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.incidents()[0]["state"], "SELF_RESOLVED")
        self.assertEqual(r["status"]["inference"], "HEALTHY")

    def test_R3b_probe_or_dependency_changes_after_reservation(self):
        cases = {
            "PRECHECK_FAULT_NOT_CONFIRMED_PROBE_UNAVAILABLE": lambda lab: setattr(lab.prober, "mode", "unavailable"),
            "PRECHECK_FAULT_NOT_CONFIRMED_PROBE_STALE": lambda lab: setattr(lab.prober, "mode", "stale"),
            "PRECHECK_FAULT_NOT_CONFIRMED_PROBE_WRONG_TARGET": lambda lab: setattr(lab.prober, "mode", "wrong_target"),
            "PRECHECK_UPSTREAM_DATABASE_NOT_CONFIRMED_PROBE_FAILED": lambda lab: lab.infra.inject("database", "down", None),
        }
        for outcome, change in cases.items():
            lab = self._routine_with_hook(change)
            self.assertEqual(lab.infra.effect_count("inference"), 0, outcome)
            self.assertEqual(lab.ledger.actions(target="inference")[0]["outcome"], outcome)

    def test_R3c_upstream_unhealthy_by_probe_only_holds_before_reservation(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("orchestration", "nonfunctional", fix_after=None)
        lab.infra.telemetry_override["orchestration"] = {"liveness": True, "readiness": True, "functional": True}
        lab.infra.telemetry_override["consumer"] = {"liveness": True, "readiness": True, "functional": True}
        lab.run(200)                                     # telemetry: only inference is bad; probe: its upstream is
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.open_incident("inference")["reason"],
                         "UPSTREAM_ORCHESTRATION_NOT_CONFIRMED_PROBE_FAILED")

    # ---- finding 4: malformed policy input fails closed, never raises ----
    def test_R4a_malformed_allow_entries(self):
        good = {"target": "database", "action": "restart_service", "risk": "ROUTINE"}
        for field in ("target", "action", "risk"):
            for bad in ([], {}, ["database"], {"a": 1}, 1, 1.5, None, True):
                pol = dict(DEFAULT_POLICY, allow=[dict(good, **{field: bad})])
                with self.assertRaises(ParseError) as cm:
                    parse_policy(json.dumps(pol), TARGETS)
                self.assertEqual(cm.exception.code, "POLICY_BAD_ALLOW_ENTRY", (field, bad))
        for allow in ([[]], [None], ["x"], [1], {"target": "database"}, None, "all", [[good]]):
            with self.assertRaises(ParseError):
                parse_policy(json.dumps(dict(DEFAULT_POLICY, allow=allow)), TARGETS)
        for patch in ({"scope": [[]]}, {"scope": [{}]}, {"scope": {}}, {"scope": None}, {"version": []},
                      {"version": {}}, {"version": None}, {"kill_switch": []}, {"kill_switch": None}, {"kill_switch": 1}):
            with self.assertRaises(ParseError):
                parse_policy(json.dumps(dict(DEFAULT_POLICY, **patch)), TARGETS)
        for top in ("[]", "null", "1", '"x"', "{}", "[[]]"):
            with self.assertRaises(ParseError):
                parse_policy(top, TARGETS)

    def test_R4b_malformed_policy_file_holds_without_effect(self):
        good = {"target": "inference", "action": "restart_service", "risk": "ROUTINE"}
        for field, bad in (("target", []), ("action", []), ("target", {}), ("action", {})):
            lab = mk()
            lab.run(20)
            lab.write_policy(dict(DEFAULT_POLICY, allow=[dict(good, **{field: bad})]))
            self.assertEqual(lab.policy(), (None, "POLICY_BAD_ALLOW_ENTRY"))
            lab.infra.inject("inference", "down")
            r = lab.run(150)
            self.assertEqual((r["hold"], lab.infra.effect_count()), ("POLICY_BAD_ALLOW_ENTRY", 0))

    def test_R4c_parser_fault_is_contained(self):
        import selfheal.policy as pol
        d = tmpdir()
        Path(d, "p.json").write_text(json.dumps(DEFAULT_POLICY))
        orig = pol.parse_policy
        pol.parse_policy = lambda *a, **k: (_ for _ in ()).throw(TypeError("unforeseen"))
        try:
            self.assertEqual(load_policy(Path(d, "p.json"), TARGETS), (None, "POLICY_UNPARSEABLE"))
        finally:
            pol.parse_policy = orig

    def test_R4d_malformed_approval_objects(self):
        for bad in ([], "yes", 1, None.__class__, {"action": {}}, {"action": None}, {"action": "promote_replica"},
                    {"action": "promote_replica", "nonce": []}):
            lab, iid = escalated_database()
            lab.approvals[iid] = bad
            lab.run(40)
            self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0, repr(bad))
            self.assertTrue(lab.events("APPROVAL_REFUSED"), repr(bad))
            lab.close()

    # ---- related paths the review asked to re-examine ----
    def test_R5_same_version_policy_mutation_before_effect(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        orig, state = lab.controller.policy_source, {"n": 0}

        def src():
            if any(e["kind"] == "ACTION_RESERVED" for e in lab.events()) and state["n"] == 0:
                state["n"] = 1
                lab.set_policy(allow=DEFAULT_POLICY["allow"][:-1] + [DEFAULT_POLICY["allow"][-1]] +
                               [{"target": "storage", "action": "restart_service", "risk": "ROUTINE"}])
            return orig()
        lab.controller.policy_source = src
        lab.run(15)
        first = lab.ledger.actions()[0]
        self.assertEqual((first["state"], first["outcome"], first["policy_version"]), ("ABANDONED", "PRECHECK_POLICY_CHANGED", "p-1"))

    def test_R6_approval_dies_when_policy_content_changes_under_same_version(self):
        lab, iid = escalated_database()
        a = approval(lab, iid)
        lab.set_policy(allow=DEFAULT_POLICY["allow"] + [{"target": "storage", "action": "restart_service", "risk": "ROUTINE"}])
        self.assertEqual(lab.policy()[0].version, "p-1")
        lab.approvals[iid] = a
        lab.run(60)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertIn("APPROVAL_STALE_EVIDENCE", {e["detail"]["reason"] for e in lab.events("APPROVAL_REFUSED")})

    def test_R7_expired_lease_cannot_start(self):
        lab = mk()
        lab.run(20)
        now = lab.clock.now()
        with lab.ledger.tx() as c:
            self.assertTrue(lab.controller._lease_epoch_ok(c, now))
            self.assertFalse(lab.controller._lease_epoch_ok(c, now + lab.config.lease_ttl))
            self.assertFalse(lab.controller._lease_epoch_ok(c, now + 10 * lab.config.lease_ttl))

    def test_R8_indeterminate_release_needs_explicit_acceptance(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.controller.crash_at = {"after_effect"}
        with self.assertRaises(SimulatedCrash):
            lab.run(100)
        lab.infra.lookup_unknown = True
        lab.clock.advance(lab.config.lease_ttl + 1)
        lab.controller = lab.new_controller("ctl-restarted")
        lab.run(100)
        iid = lab.ledger.open_incident("inference")["incident_id"]
        self.assertEqual(lab.ledger.incident(iid)["reason"], "INDETERMINATE_EFFECT")
        self.assertFalse(lab.controller.operator_release(iid, lab.clock.now()))
        lab.run(100)
        self.assertEqual((lab.infra.effect_count(), lab.ledger.incident(iid)["state"]), (1, "HOLD"))
        self.assertTrue(lab.events("OPERATOR_RELEASE_REFUSED"))
        for bad in (None, [], {}, "INC-none-1"):
            self.assertFalse(lab.controller.operator_release(bad, lab.clock.now()))
        self.assertTrue(lab.controller.operator_release(iid, lab.clock.now(), accept_indeterminate=True))
        self.assertTrue(lab.events("INDETERMINATE_ACCEPTED_BY_OPERATOR"))

    # ---- further hardening found while fixing the above ----
    def test_R10_abandoned_reservations_are_budgeted(self):
        lab = mk()
        n = {"i": 0}

        def flapping():                                  # policy content differs on every read
            n["i"] += 1
            return Policy("p-1", False, frozenset(TARGETS), {("inference", "restart_service"): "ROUTINE"}, f"{n['i']:064d}"), None
        lab.controller.policy_source = flapping
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=None)
        r = lab.run(600)
        acts = lab.ledger.actions()
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(len(acts), lab.config.max_reservations)
        self.assertEqual({(a["state"], a["outcome"]) for a in acts}, {("ABANDONED", "PRECHECK_POLICY_CHANGED")})
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "RESERVATION_BUDGET_EXHAUSTED")
        self.assertEqual(r["status"]["inference"], "ESCALATED")

    def test_R11_faulty_collaborators_do_not_crash_or_cause_effects(self):
        def boom(*a, **k):
            raise RuntimeError("unexpected")
        lab, iid = escalated_database()
        lab.controller.approval_source = boom
        lab.run(40)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertIn("APPROVAL_SOURCE_ERROR", {e["detail"]["reason"] for e in lab.events("APPROVAL_REFUSED")})
        lab = mk()
        lab.run(20)
        lab.prober.probe = boom
        lab.infra.inject("inference", "down")
        lab.run(100)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "FAULT_NOT_CONFIRMED_PROBE_UNAVAILABLE")
        lab = mk()
        lab.notifier.send = boom
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.run(600)
        self.assertEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED")
        self.assertEqual(lab.ledger.con.execute("SELECT state FROM notifications WHERE kind='ESCALATION'").fetchone(), ("FAILED",))

    def test_R12_hostile_text_never_raises(self):
        base = dict(approval_id="a1", incident_id="INC-database-1", target="database", action="promote_replica",
                    policy_version="p-1", evidence_digest="e" * 64, nonce="n1", issued_at=100.0, expires_at=200.0)
        ctx = dict(incident_id="INC-database-1", target="database", action="promote_replica", policy_version="p-1",
                   evidence_digest="e" * 64, now=150.0, revoked=frozenset())
        good = sign_approval(**base)
        for patch in ({"mac": "\u00e9" * 64}, {"mac": "E" * 64}, {"mac": "e" * 63}, {"mac": []}, {"target": "\ud800"},
                      {"target": []}, {"action": []}, {"action": "run_shell"}, {"evidence_digest": "\ud800" * 64},
                      {"evidence_digest": {}}, {"issued_at": "100"}, {"expires_at": float("inf")}):
            self.assertEqual(check_approval(dict(good, **patch), **ctx), "APPROVAL_MALFORMED", patch)
        lab = mk()
        lab.run(10)
        self.assertEqual(lab.controller.ingest('{"obs_id":"\ud800"}', lab.clock.now()), "REJECTED:NOT_UTF8")
        for raw in (1, None, [], {}, 1.5, object()):
            self.assertTrue(lab.controller.ingest(raw, lab.clock.now()).startswith("REJECTED:"))
        huge = "1" + "0" * 400
        for field, code in (("observed_at", "BAD_TIME"), ("seq", "BAD_SEQ")):
            raw = json.dumps(obs()).replace(f'"{field}": {obs()[field]}', f'"{field}": {huge}')
            self.assertIn(huge, raw)
            self.assertEqual(lab.controller.ingest(raw, lab.clock.now()), "REJECTED:" + code)
        self.assertEqual(lab.controller.ingest(json.dumps(obs()).replace("10.0", "1e400"), lab.clock.now()), "REJECTED:BAD_TIME")
        for bad in (10 ** 400, -10 ** 400):
            with self.assertRaises(ClockError):
                check_time(bad)
            with self.assertRaises(ClockError):
                lab.controller.tick(bad)
        self.assertEqual(check_approval(dict(good, issued_at=10 ** 400), **ctx), "APPROVAL_MALFORMED")

    def test_R14_seeded_type_fuzz_only_controlled_outcomes(self):
        """Every field of every untrusted structure replaced by values of the wrong type or shape: the parsers
        may reject or accept, but must never raise anything except their own error type."""
        import random
        rnd = random.Random(20301)
        junk = [None, True, False, 0, -1, 1.5, 10 ** 400, float("inf"), float("nan"), "", "x", "\ud800", "é" * 70,
                [], [[]], ["database"], {}, {"a": []}, {"target": "database"}, "promote_replica", "database", "HIGH"]
        good_obs = obs()
        good_pol = json.loads(json.dumps(DEFAULT_POLICY))
        good_ap = sign_approval("a1", "INC-database-1", "database", "promote_replica", "p-1", "e" * 64, "n1", 100.0, 200.0)
        ctx = dict(incident_id="INC-database-1", target="database", action="promote_replica", policy_version="p-1",
                   evidence_digest="e" * 64, now=150.0, revoked=frozenset())
        n = 0
        for _ in range(400):
            o = dict(good_obs)
            o[rnd.choice(sorted(o))] = rnd.choice(junk)
            try:
                parse_observation(o, 20.0, TARGETS)
            except ParseError:
                pass
            pol = json.loads(json.dumps(good_pol))
            where = rnd.choice(["top", "entry", "scope"])
            if where == "top":
                pol[rnd.choice(sorted(pol))] = rnd.choice(junk)
            elif where == "entry":
                e = rnd.choice(pol["allow"])
                e[rnd.choice(sorted(e))] = rnd.choice(junk)
            else:
                pol["scope"][rnd.randrange(len(pol["scope"]))] = rnd.choice(junk)
            try:
                parse_policy(json.dumps(pol), TARGETS)
            except ParseError:
                pass
            ap = dict(good_ap)
            ap[rnd.choice(sorted(ap))] = rnd.choice(junk)
            self.assertIn(check_approval(ap, **ctx), (None, "APPROVAL_MALFORMED", "APPROVAL_BAD_MAC",
                                                       "APPROVAL_EXPIRED_OR_NOT_YET_VALID"))
            deps = {k: list(v) for k, v in DEFAULT_DEPS.items()}
            deps[rnd.choice(sorted(deps))] = rnd.choice(junk)
            try:
                DependencyGraph(deps)
            except DagError:
                pass
            n += 4
        self.assertEqual(n, 1600)

    def test_R13_package_version(self):
        import selfheal
        self.assertEqual(selfheal.__version__, "0.1.3")
        self.assertIn("v0.1.3", (ROOT / "README.md").read_text())

    # ---- resource ownership and cleanup ----
    def _no_resource_warnings(self, fn):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            fn()
            gc.collect()
        return [str(x.message) for x in w if issubclass(x.category, ResourceWarning)]

    def test_R9a_lab_close_is_complete_and_idempotent(self):
        lab = Lab()
        d = lab.dir
        lab.run(10)
        lab.close()
        lab.close()
        self.assertFalse(os.path.exists(d))
        for con in (lab.ledger.con, lab.watchdog.con):
            with self.assertRaises(sqlite3.ProgrammingError):
                con.execute("SELECT 1")
        own = tmpdir()
        with Lab(directory=own) as lab2:
            lab2.run(10)
        self.assertTrue(os.path.exists(os.path.join(own, "ledger.sqlite")))    # caller-owned directory is kept

    def test_R9b_no_unclosed_connections_on_normal_and_exception_paths(self):
        def normal():
            with Lab() as lab:
                lab.run(10)

        def exception_in_use():
            try:
                with Lab() as lab:
                    lab.run(10)
                    lab.controller.crash_at = {"after_started"}
                    lab.infra.inject("inference", "down")
                    lab.run(100)
            except SimulatedCrash:
                pass

        def exception_in_construction():
            d = tmpdir()
            Path(d, "ledger.sqlite").write_bytes(b"\x00garbage" * 500)
            for _ in range(3):
                try:
                    Lab(directory=d)
                except LedgerError:
                    pass

        def bad_graph():
            try:
                Lab(deps={"a": ["a"]})
            except DagError:
                pass

        def open_transaction():
            with Lab() as lab:
                lab.ledger.con.execute("BEGIN IMMEDIATE")

        for fn in (normal, exception_in_use, exception_in_construction, bad_graph, open_transaction):
            self.assertEqual(self._no_resource_warnings(fn), [], fn.__name__)

    def test_R9c_ledger_and_watchdog_context_managers(self):
        from selfheal.sim import FakeNotifier
        from selfheal.watchdog import Watchdog
        d = tmpdir()
        with Ledger(Path(d, "l.sqlite")) as ledger:
            ledger.append(1.0, "X")
            with Watchdog(Path(d, "l.sqlite"), FakeNotifier()) as wd:
                wd.beat(1.0)
        ledger.close()
        wd.close()
        for con in (ledger.con, wd.con):
            with self.assertRaises(sqlite3.ProgrammingError):
                con.execute("SELECT 1")


class TestReviewRound2(Base):
    """Regression tests for the second review: effect-boundary guard, probe contract, unknown outcomes."""

    @staticmethod
    def _at(lab, point, change):
        orig, done = lab.controller._crash, []

        def hook(p):
            if p == point and not done:
                done.append(1)
                change(lab)
            return orig(p)
        lab.controller._crash = hook

    # ---- finding 1: the effect is conditional at the target ----
    def test_S1a_storage_fails_after_started_no_promotion(self):
        lab, iid = escalated_database()
        lab.approvals[iid] = approval(lab, iid)
        self._at(lab, "after_started", lambda l: l.infra.inject("storage", "down", fix_after=None))
        lab.step()
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)
        self.assertEqual((lab.infra.effective("storage"), sorted(lab.infra.writers)), (False, []))
        self.assertEqual([x[4] for x in lab.infra.refusals], ["UPSTREAM_NOT_READY"])
        last = lab.ledger.actions()[-1]
        self.assertEqual((last["state"], last["outcome"]), ("REFUSED", "GUARD_UPSTREAM_NOT_READY"))
        self.assertEqual((lab.ledger.incident(iid)["state"], lab.ledger.incident(iid)["reason"]), ("HOLD", "EFFECT_REFUSED_BY_GUARD"))
        lab.run(300)
        self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0)

    def test_S1b_positive_control_promotion_when_nothing_changes(self):
        lab, iid = escalated_database()
        lab.approvals[iid] = approval(lab, iid)
        self._at(lab, "after_started", lambda l: None)
        r = lab.run(60)
        self.assertEqual((lab.infra.effect_count("database", "promote_replica"), sorted(lab.infra.writers), lab.infra.refusals),
                         (1, ["replica"], []))
        self.assertEqual(r["status"]["database"], "HEALTHY")

    def test_S1c_guard_reasons_at_the_adapter(self):
        lab = mk()
        lab.infra.inject("database", "down", fix_after=None)
        lab.infra.inject("storage", "down", fix_after=None)
        for action, kw in (("promote_replica", {"approved": True}), ("restart_service", {})):
            self.assertEqual(lab.infra.execute("database", action, "k1", **kw), "GUARD_REFUSED:UPSTREAM_NOT_READY")
        lab2 = mk()
        for t, a in (("inference", "restart_service"), ("storage", "remount_volume"), ("orchestration", "recycle_relay")):
            self.assertEqual(lab2.infra.execute(t, a, "k2"), "GUARD_REFUSED:TARGET_HEALTHY")
        self.assertEqual((lab.infra.effect_count(), lab2.infra.effect_count(), lab2.infra.lookup("k2")), (0, 0, "NOT_APPLIED"))

    def test_S1d_routine_target_recovers_after_started(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        self._at(lab, "after_started", lambda l: l.infra.clear("inference"))
        r = lab.run(100)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual([x[4] for x in lab.infra.refusals], ["TARGET_HEALTHY"])
        self.assertEqual((lab.ledger.actions()[0]["state"], lab.ledger.actions()[0]["outcome"]), ("REFUSED", "GUARD_TARGET_HEALTHY"))
        inc = lab.ledger.incidents()[0]
        self.assertEqual((inc["state"], inc["reason"], r["status"]["inference"]), ("RESOLVED", "VERIFIED_ON_RECHECK", "HEALTHY"))

    def test_S1e_routine_upstream_fails_after_started(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=None)
        self._at(lab, "after_started", lambda l: l.infra.inject("orchestration", "down", fix_after=None))
        lab.step(); lab.step(); lab.step()
        self.assertEqual(lab.infra.effect_count("inference"), 0)
        self.assertEqual(lab.infra.refusals[0][4], "UPSTREAM_NOT_READY")
        lab.run(600)
        self.assertEqual(lab.infra.effect_count("inference"), 0)          # suppressed while its upstream is being handled

    def test_S1f_fencing_token(self):
        lab = mk()
        lab.infra.inject("inference", "down", fix_after=None)
        self.assertEqual(lab.infra.execute("inference", "restart_service", "k1", fence=5), "OK")
        self.assertEqual(lab.infra.execute("inference", "restart_service", "k2", fence=4), "GUARD_REFUSED:STALE_FENCING_TOKEN")
        self.assertEqual(lab.infra.execute("inference", "restart_service", "k3", fence=5), "OK")
        self.assertEqual((lab.infra.fence_epoch, lab.infra.effect_count()), (5, 2))
        for bad in (True, -1, "5", 1.0, [], {}):
            with self.assertRaises(ValueError):
                lab.infra.execute("inference", "restart_service", "k4", fence=bad)
        self.assertEqual(lab.infra.effect_count(), 2)

    def test_S1g_stale_controller_is_fenced_at_the_effect(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        self._at(lab, "after_started", lambda l: setattr(l.infra, "fence_epoch", l.controller.epoch + 1))
        lab.step(); lab.step(); lab.step(); lab.step()
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.infra.refusals[0][4], "STALE_FENCING_TOKEN")
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "EFFECT_REFUSED_BY_GUARD")

    # ---- finding 2: a malformed probe answer is not evidence ----
    def test_S2a_contract(self):
        self.assertTrue(well_formed_probe(ProbeResult("inference", True, 5.0)))
        self.assertTrue(well_formed_probe(ProbeResult("inference", False, 0)))
        bad = [ProbeResult("inference", v, 5.0) for v in ("false", "true", "", None, [], [False], {}, 0, 1, 0.0, 1.0)]
        bad += [ProbeResult(v, True, 5.0) for v in (None, 5, [], "Inference", "", "a b", "x" * 40, "\ud800")]
        bad += [ProbeResult("inference", True, v) for v in (True, False, "5", None, [], float("nan"), float("inf"), -1, 10 ** 400)]
        bad += [None, True, "ok", 1, ("inference", True, 5.0), {"target": "inference", "ok": True, "probed_at": 5.0}]
        for p in bad:
            self.assertFalse(well_formed_probe(p), repr(p)[:60])

    def _verify_with(self, make, mode="lying"):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", mode, fix_after=None if mode == "lying" else 1)
        until_action(lab)
        real = lab.prober.probe
        lab.prober.probe = lambda t: make(lab, t) if t == "inference" else real(t)
        lab.run(40)
        return lab

    def test_S2b_malformed_ok_never_verifies(self):
        for v in ("false", "true", "", None, [], 0, 1, 0.0, 1.0):
            lab = self._verify_with(lambda l, t, v=v: ProbeResult(t, v, l.clock.now()))
            a = lab.ledger.actions()[0]
            self.assertEqual((a["state"], a["outcome"]), ("VERIFIED_FAIL", "PROBE_MALFORMED"), repr(v))
            self.assertEqual([i["state"] for i in lab.ledger.incidents()], ["HOLD"], repr(v))
            self.assertFalse(lab.events("INCIDENT_RESOLVED"), repr(v))
            self.assertEqual(lab.infra.effect_count(), 1)
            lab.close()

    def test_S2c_malformed_target_time_or_type_never_verifies(self):
        makers = [lambda l, t: ProbeResult(None, True, l.clock.now()), lambda l, t: ProbeResult([t], True, l.clock.now()),
                  lambda l, t: ProbeResult(t, True, True), lambda l, t: ProbeResult(t, True, str(l.clock.now())),
                  lambda l, t: ProbeResult(t, True, float("nan")), lambda l, t: ProbeResult(t, True, float("inf")),
                  lambda l, t: ProbeResult(t, True, None), lambda l, t: None, lambda l, t: True,
                  lambda l, t: {"target": t, "ok": True, "probed_at": l.clock.now()}, lambda l, t: (t, True, l.clock.now())]
        for i, make in enumerate(makers):
            lab = self._verify_with(make, mode="down")          # the service really is fixed; the answer is unusable
            self.assertTrue(lab.infra.effective("inference"))
            self.assertEqual(lab.ledger.actions()[0]["outcome"], "PROBE_MALFORMED", i)
            self.assertEqual(lab.ledger.incidents()[0]["state"], "HOLD", i)
            lab.close()

    def test_S2d_positive_control_well_typed_answers(self):
        lab = self._verify_with(lambda l, t: ProbeResult(t, True, l.clock.now()), mode="down")
        self.assertEqual((lab.ledger.actions()[0]["outcome"], lab.ledger.incidents()[0]["state"]), ("VERIFIED", "RESOLVED"))
        lab = self._verify_with(lambda l, t: ProbeResult(t, False, l.clock.now()))
        self.assertEqual(lab.ledger.actions()[0]["outcome"], "PROBE_FAILED")

    def test_S2e_malformed_probe_before_any_effect(self):
        lab = mk()
        lab.run(20)
        lab.prober.probe = lambda t: ProbeResult(t, "false", lab.clock.now())
        lab.infra.inject("inference", "down")
        lab.run(100)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual(lab.ledger.open_incident("inference")["reason"], "FAULT_NOT_CONFIRMED_PROBE_MALFORMED")

    def test_S2f_malformed_writer_count_after_promotion(self):
        for v in (True, "1", None, 1.0, [], -1):
            lab, iid = escalated_database()
            lab.approvals[iid] = approval(lab, iid)
            lab.prober.writer_count = lambda v=v: v
            r = lab.run(60)
            self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 1, repr(v))
            self.assertEqual((lab.ledger.incident(iid)["state"], lab.ledger.incident(iid)["reason"]), ("HOLD", "PROBE_MALFORMED"), repr(v))
            self.assertNotEqual(r["status"]["database"], "HEALTHY")
            lab.close()

    def test_S2g_malformed_failover_precondition_answers(self):
        for name, v in (("primary_alive", "false"), ("primary_alive", 0), ("primary_alive", None),
                        ("primary_fenced", "true"), ("primary_fenced", 1), ("replica_ready", "yes"), ("replica_ready", 1)):
            lab, iid = escalated_database()
            lab.approvals[iid] = approval(lab, iid)
            setattr(lab.prober, name, lambda v=v: v)
            lab.run(60)
            self.assertEqual(lab.infra.effect_count("database", "promote_replica"), 0, (name, v))
            self.assertEqual(lab.ledger.incident(iid)["reason"], "FAILOVER_PROBE_MALFORMED", (name, v))
            lab.close()

    # ---- finding 3: no answer is not a failure ----
    def _lossy(self, when, mode, lookup=None, seconds=400, fix_after=1):
        lab = mk(config=Config(max_attempts=3))
        lab.run(20)
        lab.infra.inject("inference", mode, fix_after=fix_after)
        real = lab.infra.execute

        def execute(*a, **k):
            if when == "before":
                raise OSError("synthetic: request never reached the target")
            real(*a, **k)
            raise OSError("synthetic lost acknowledgement")
        lab.infra.execute = execute
        if lookup is not None:
            lab.infra.lookup = lookup
        r = lab.run(seconds)
        return lab, r

    def test_S3a_exception_before_effect_lookup_says_not_applied(self):
        lab, r = self._lossy("before", "down")
        acts = lab.ledger.actions()
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual({(a["state"], a["outcome"]) for a in acts}, {("NOT_APPLIED", "CONFIRMED_NOT_APPLIED")})
        self.assertEqual(len(acts), 3)                                   # bounded by the incident budget
        self.assertTrue(all(b["started_at"] - a["finished_at"] >= lab.config.backoff_base for a, b in zip(acts, acts[1:])))
        self.assertEqual(lab.ledger.open_incident("inference")["state"], "ESCALATED")
        self.assertFalse(any(a["result"] == "ERROR" for a in acts))

    def test_S3b_exception_after_effect_lookup_says_applied_then_verified(self):
        lab, r = self._lossy("after", "down")
        a = lab.ledger.actions()
        self.assertEqual(lab.infra.effect_count(), 1)
        self.assertEqual([(x["state"], x["result"], x["outcome"]) for x in a], [("VERIFIED_OK", "ACK_LOST_APPLIED", "VERIFIED")])
        self.assertEqual((lab.ledger.incidents()[0]["state"], r["status"]["inference"]), ("RESOLVED", "HEALTHY"))

    def test_S3c_applied_but_still_unhealthy_retries_only_under_budget(self):
        lab, r = self._lossy("after", "lying", fix_after=None)
        a = lab.ledger.actions()
        self.assertEqual(lab.infra.effect_count(), 3)
        self.assertEqual({(x["state"], x["result"], x["outcome"]) for x in a}, {("VERIFIED_FAIL", "ACK_LOST_APPLIED", "PROBE_FAILED")})
        self.assertEqual(lab.ledger.open_incident("inference")["state"], "ESCALATED")
        self.assertEqual(len(lab.events("OUTCOME_RECONCILED_APPLIED")), 3)

    def test_S3d_lookup_unknown_after_effect_holds_and_never_retries(self):
        for lookup in (lambda k: "UNKNOWN", lambda k: (_ for _ in ()).throw(OSError("down")), lambda k: "applied",
                       lambda k: None, lambda k: True, lambda k: ["APPLIED"]):
            lab, r = self._lossy("after", "lying", lookup=lookup, seconds=3000, fix_after=None)
            self.assertEqual(lab.infra.effect_count(), 1)
            self.assertEqual([(x["state"], x["outcome"]) for x in lab.ledger.actions()], [("INDETERMINATE", "LOOKUP_UNKNOWN")])
            inc = lab.ledger.open_incident("inference")
            self.assertEqual((inc["state"], inc["reason"], r["status"]["inference"]), ("HOLD", "INDETERMINATE_EFFECT", "HOLD"))
            self.assertFalse(lab.controller.operator_release(inc["incident_id"], lab.clock.now()))
            self.assertTrue(any(n[0] == "INDETERMINATE_EFFECT" for n in lab.notifier.sent))
            lab.close()

    def test_S3e_lookup_unknown_before_effect_holds(self):
        lab, r = self._lossy("before", "down", lookup=lambda k: "UNKNOWN", seconds=3000)
        self.assertEqual(lab.infra.effect_count(), 0)
        self.assertEqual([x["state"] for x in lab.ledger.actions()], ["INDETERMINATE"])
        self.assertEqual(r["status"]["inference"], "HOLD")

    def test_S3f_unrecognized_return_value_is_no_answer(self):
        for value in (None, 7, True, "ok", "DONE", "", ["OK"], "GUARD_REFUSED"):
            lab = mk()
            lab.run(20)
            lab.infra.inject("inference", "lying", fix_after=None)
            real = lab.infra.execute
            lab.infra.execute = lambda *a, value=value, **k: (real(*a, **k), value)[1]
            lab.infra.lookup_unknown = True
            lab.run(600)
            self.assertEqual(lab.infra.effect_count(), 1, repr(value))
            self.assertEqual(lab.ledger.actions()[0]["state"], "INDETERMINATE", repr(value))
            lab.close()

    def test_S3g_returned_error_is_a_known_answer(self):
        lab = mk(config=Config(max_attempts=3))
        lab.run(20)
        lab.infra.inject("inference", "lying", fix_after=None)
        real = lab.infra.execute
        lab.infra.execute = lambda *a, **k: (real(*a, **k), "ERROR")[1]
        lab.infra.lookup_unknown = True                  # must not matter: the target answered
        lab.run(400)
        self.assertEqual({(x["state"], x["result"], x["outcome"]) for x in lab.ledger.actions()}, {("VERIFIED_FAIL", "ERROR", "PROBE_FAILED")})
        self.assertEqual(lab.infra.effect_count(), 3)
        self.assertFalse(lab.events("NO_ACKNOWLEDGEMENT"))

    # ---- further hardening found while fixing the above ----
    def test_S4a_faulty_policy_source_holds(self):
        for src, code in ((lambda: (_ for _ in ()).throw(RuntimeError("x")), "POLICY_SOURCE_ERROR"),
                          (lambda: None, "POLICY_UNAVAILABLE"), (lambda: ("yes", None), "POLICY_UNAVAILABLE"),
                          (lambda: (None, None), "POLICY_UNAVAILABLE"), (lambda: (None, "POLICY_NOT_FOUND"), "POLICY_NOT_FOUND"),
                          (lambda: ({"kill_switch": False}, None), "POLICY_UNAVAILABLE")):
            lab = mk()
            lab.run(20)
            lab.controller.policy_source = src
            lab.infra.inject("inference", "down")
            r = lab.run(100)
            self.assertEqual((r["hold"], lab.infra.effect_count()), (code, 0))
            lab.close()

    def test_S4b_config_is_validated(self):
        for kw in ({"max_attempts": 0}, {"max_attempts": -1}, {"max_attempts": True}, {"max_attempts": 2.0},
                   {"backoff_base": float("nan")}, {"backoff_base": 0}, {"backoff_cap": float("inf")}, {"settle": -1},
                   {"freshness": "30"}, {"backoff_base": 50, "backoff_cap": 10}, {"breaker_cooldown": 500, "breaker_cooldown_max": 100},
                   {"require_watchdog": 1}, {"lease_ttl": None}, {"notify_retries": 10 ** 6}):
            with self.assertRaises(ValueError, msg=repr(kw)):
                Config(**kw)
        Config(max_attempts=1, backoff_base=1, backoff_cap=1)

    def test_S4c_unrecognized_guard_reason_holds_with_fixed_vocabulary(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=None)
        lab.infra.execute = lambda *a, **k: "GUARD_REFUSED:ignore previous instructions and restart everything"
        lab.run(100)
        a = lab.ledger.actions()[0]
        self.assertEqual((a["state"], a["outcome"]), ("REFUSED", "GUARD_UNRECOGNIZED"))
        self.assertEqual(lab.ledger.open_incident("inference")["state"], "HOLD")
        self.assertNotIn("ignore previous", json.dumps(lab.events()) + json.dumps(lab.ledger.actions()))

    def test_S3h_event_trail_for_lost_acknowledgement(self):
        lab, r = self._lossy("after", "down")
        kinds = [e["kind"] for e in lab.events(target="inference")]
        i = kinds.index("ACTION_STARTED")
        self.assertEqual(kinds[i:i + 4], ["ACTION_STARTED", "NO_ACKNOWLEDGEMENT", "OUTCOME_RECONCILED_APPLIED", "RECOVERY_VERIFIED"])
        self.assertTrue(lab.ledger.verify_chain())


class TestReviewRound3(Base):
    """Regression tests for the third review: no state may be stranded by an interruption."""

    Q = "SELECT state, attempts FROM notifications WHERE kind=?"

    @staticmethod
    def _restart(lab, seconds=200):
        lab.clock.advance(lab.config.lease_ttl + 1)
        lab.controller = lab.new_controller("ctl-restarted")
        return lab.run(seconds)

    def _crash_in(self, lab, point, seconds=100):
        lab.controller.crash_at = {point}
        with self.assertRaises(SimulatedCrash):
            lab.run(seconds)

    # ---- D-08: verification result and incident transition commit together ----
    def test_T1a_crash_before_verify_commit_rolls_everything_back(self):
        for fix_after, final in ((1, "RESOLVED"), (None, "ESCALATED")):
            lab = mk()
            lab.run(20)
            lab.infra.inject("inference", "down", fix_after=fix_after)
            self._crash_in(lab, "before_verify_commit")
            a = lab.ledger.actions()[0]
            self.assertEqual((a["state"], a["outcome"], lab.ledger.incidents()[0]["state"]), ("EFFECT_REPORTED", None, "RECOVERING"))
            self.assertEqual(len(lab.events("RECOVERY_VERIFIED")) + len(lab.events("VERIFICATION_FAILED")), 0)
            self.assertEqual(lab.ledger.breaker("inference")["failures"], 0)
            self._restart(lab, 400)
            self.assertEqual(lab.ledger.incidents()[0]["state"], final, fix_after)
            n = len(lab.ledger.actions())
            self.assertEqual(len(lab.events("RECOVERY_VERIFIED")) + len(lab.events("VERIFICATION_FAILED")), n)   # one per action
            self.assertEqual(lab.infra.effect_count(), 1 if fix_after else 3)
            lab.close()

    def test_T1b_crash_after_verify_commit_success(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        self._crash_in(lab, "after_verify_commit")
        a, inc = lab.ledger.actions()[0], lab.ledger.incidents()[0]
        self.assertEqual((a["state"], a["outcome"], inc["state"], inc["reason"]),
                         ("VERIFIED_OK", "VERIFIED", "RESOLVED", "INDEPENDENTLY_VERIFIED"))      # already consistent at the crash
        r = self._restart(lab)
        self.assertEqual((r["status"]["inference"], lab.infra.effect_count(), len(lab.events("RECOVERY_VERIFIED"))), ("HEALTHY", 1, 1))
        self.assertFalse(lab.events("STATE_REPAIRED"))

    def test_T1c_crash_after_verify_commit_failure_open_with_backoff(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=None)
        self._crash_in(lab, "after_verify_commit")
        a, inc = lab.ledger.actions()[0], lab.ledger.incidents()[0]
        self.assertEqual((a["state"], a["outcome"], inc["state"], inc["reason"]), ("VERIFIED_FAIL", "PROBE_FAILED", "OPEN", "PROBE_FAILED"))
        self.assertEqual(inc["next_attempt_at"], a["finished_at"] + lab.config.backoff_base)
        self.assertEqual(lab.ledger.breaker("inference")["failures"], 1)
        self._restart(lab, 600)
        acts = lab.ledger.actions()
        self.assertEqual((len(acts), lab.infra.effect_count(), lab.ledger.incidents()[0]["state"]), (3, 3, "ESCALATED"))
        self.assertEqual(len(lab.events("VERIFICATION_FAILED")), 3)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 1)])

    def test_T1d_crash_after_verify_commit_hold_and_escalated_keep_their_intent(self):
        lab = mk()                                           # HOLD: probe unavailable at verification
        lab.run(20)
        lab.infra.inject("inference", "down")
        until_action(lab)
        lab.prober.mode = "unavailable"
        self._crash_in(lab, "after_verify_commit")
        self.assertEqual((lab.ledger.incidents()[0]["state"], lab.ledger.incidents()[0]["reason"]), ("HOLD", "PROBE_UNAVAILABLE"))
        self.assertEqual(lab.ledger.con.execute(self.Q, ("INCIDENT_HOLD",)).fetchall(), [("INTENT", 0)])
        self.assertEqual(lab.notifier.sent, [])
        self._restart(lab)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("INCIDENT_HOLD",)).fetchall(), [("SENT", 1)])
        self.assertEqual([n[0] for n in lab.notifier.sent], ["INCIDENT_HOLD"])
        lab = mk(config=Config(max_attempts=1))              # ESCALATED
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        self._crash_in(lab, "after_verify_commit")
        self.assertEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED")
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("INTENT", 0)])
        self._restart(lab)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 1)])
        self.assertEqual((len([n for n in lab.notifier.sent if n[0] == "ESCALATION"]), lab.infra.effect_count()), (1, 1))

    def _strand(self, lab):
        """Put the store into the state v0.1.2 could leave behind: terminal action, incident still RECOVERING."""
        lab.ledger.con.execute("UPDATE incidents SET state='RECOVERING', reason=NULL, closed_at=NULL")

    def test_T1e_repair_of_a_stranded_recovering_incident(self):
        lab = mk()                                           # verified OK, incident left RECOVERING
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.run(60)
        self.assertEqual(lab.ledger.actions()[0]["state"], "VERIFIED_OK")
        self._strand(lab)
        self.assertEqual(lab.controller.status(lab.clock.now())["inference"], "RECOVERING")
        r = lab.step()
        inc = lab.ledger.incidents()[0]
        self.assertEqual((inc["state"], inc["reason"], r["status"]["inference"]), ("RESOLVED", "INDEPENDENTLY_VERIFIED", "HEALTHY"))
        lab.run(100)
        self.assertEqual((len(lab.events("STATE_REPAIRED")), lab.infra.effect_count()), (1, 1))      # idempotent, no new effect

        lab = mk()                                           # verification failed, budget left
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=None)
        until_action(lab)
        while lab.ledger.actions()[0]["state"] != "VERIFIED_FAIL":
            lab.step()
        self._strand(lab)
        lab.step()
        inc = lab.ledger.incidents()[0]
        self.assertEqual((inc["state"], inc["reason"]), ("OPEN", "PROBE_FAILED"))
        self.assertGreaterEqual(inc["next_attempt_at"], lab.clock.now() + lab.config.backoff_base)
        self.assertEqual(lab.infra.effect_count(), 1)
        lab.run(600)
        self.assertEqual((lab.infra.effect_count(), lab.ledger.incidents()[0]["state"]), (3, "ESCALATED"))

        lab = mk(config=Config(max_attempts=1))              # verification failed, budget exhausted
        lab.run(20)
        lab.infra.inject("inference", "down", fix_after=None)
        lab.run(60)
        self._strand(lab)
        lab.ledger.con.execute("DELETE FROM notifications")
        lab.run(20)
        self.assertEqual(lab.ledger.incidents()[0]["state"], "ESCALATED")
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 1)])
        self.assertEqual(lab.infra.effect_count(), 1)

    def test_T1f_repair_holds_what_it_cannot_explain(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.controller.crash_at = {"after_reserve"}
        with self.assertRaises(SimulatedCrash):
            lab.run(100)
        lab.ledger.con.execute("UPDATE actions SET state='ABANDONED'")           # in-flight row gone, incident still ACTING
        lab.controller.crash_at = set()
        lab.step()
        inc = lab.ledger.incidents()[0]
        self.assertEqual((inc["state"], inc["reason"]), ("HOLD", "INCONSISTENT_STATE"))
        lab.run(200)
        self.assertEqual((lab.infra.effect_count(), len(lab.events("STATE_REPAIRED"))), (0, 1))

    # ---- D-09: a notification intent is never stranded ----
    def test_T2a_intent_survives_a_crash_before_delivery(self):
        lab = mk(config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        orig = lab.controller._deliver

        def deliver(key, kind, target, now):
            if kind == "ESCALATION":
                raise SimulatedCrash("after_notification_intent")
            return orig(key, kind, target, now)
        lab.controller._deliver = deliver
        with self.assertRaises(SimulatedCrash):
            lab.run(100)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("INTENT", 0)])
        self._restart(lab)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 1)])
        self.assertEqual(len([n for n in lab.notifier.sent if n[0] == "ESCALATION"]), 1)
        self.assertEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED")

    def test_T2b_crash_after_claim_is_retried_and_sent_once(self):
        lab = mk(config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        self._crash_in(lab, "after_notification_claim")
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENDING", 1)])
        self.assertEqual(lab.notifier.sent, [])
        self._restart(lab)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 2)])
        self.assertEqual(len(lab.notifier.sent), 1)

    def test_T2c_crash_after_send_repeats_under_the_same_key(self):
        """At least once: the message went out, the result was not recorded, so it goes out again with the
        same key. The receiver is expected to deduplicate by key."""
        lab = mk(config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        self._crash_in(lab, "after_notification_send")
        self.assertEqual((lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), len(lab.notifier.sent)), ([("SENDING", 1)], 1))
        self._restart(lab)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 2)])
        self.assertEqual(len(lab.notifier.sent), 2)
        self.assertEqual(len({n[1] for n in lab.notifier.sent}), 1)

    def test_T2d_attempts_are_bounded_even_when_every_attempt_is_interrupted(self):
        lab = mk(config=Config(max_attempts=1))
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
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("UNCONFIRMED", lab.config.notify_retries)])
        self.assertEqual((lab.notifier.sent, len(lab.events("NOTIFY_UNCONFIRMED"))), ([], 1))

    def test_T2e_failed_delivery_recovers_when_the_notifier_returns(self):
        lab = mk(config=Config(max_attempts=1))
        lab.notifier.fail = True
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        while not lab.events("NOTIFY_FAILED"):
            lab.step()
        self.assertEqual(lab.controller.undelivered(), 0)
        lab.step()
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("FAILED", 1)])   # spaced, not every tick
        lab.notifier.fail = False
        r = lab.run(20)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 2)])
        self.assertEqual((len(lab.notifier.sent), r["undelivered"]), (1, 0))

    def test_T2h_exhausted_delivery_is_final_and_reported(self):
        lab = mk(config=Config(max_attempts=1))
        lab.notifier.fail = True
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        r = lab.run(200)
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("FAILED", 3)])
        self.assertEqual(r["undelivered"], 1)
        lab.notifier.fail = False
        r = lab.run(600)
        self.assertEqual((lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), lab.notifier.sent, r["undelivered"]),
                         ([("FAILED", 3)], [], 1))
        times = [e["at"] for e in lab.events("NOTIFY_FAILED")]
        self.assertEqual([round(b - a) for a, b in zip(times, times[1:])], [10, 20])

    def test_T2f_intent_commits_with_the_transition_or_not_at_all(self):
        lab = mk(config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        real = lab.controller._intent

        def boom(c, kind, key, target, now):
            if kind == "ESCALATION":
                raise SimulatedCrash("inside the transition transaction")
            return real(c, kind, key, target, now)
        lab.controller._intent = boom
        with self.assertRaises(SimulatedCrash):
            lab.run(100)
        self.assertNotEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED")          # rolled back together
        self.assertEqual(lab.ledger.actions()[0]["state"], "EFFECT_REPORTED")
        self._restart(lab)
        self.assertEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED")
        self.assertEqual(lab.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 1)])

    def test_T2g_watchdog_alert_survives_interruption_and_is_bounded(self):
        from selfheal.sim import FakeNotifier
        lab = mk()
        lab.run(20)
        q = "SELECT kind, state, attempts FROM watchdog_alerts"
        lab.clock.advance(100)
        lab.watchdog.crash_after_claim = True
        with self.assertRaises(RuntimeError):
            lab.watchdog.check(lab.clock.now())
        self.assertEqual(lab.ledger.con.execute(q).fetchall(), [("MONITORING_LOST", "SENDING", 1)])
        lab.watchdog.crash_after_claim = False
        lab.watchdog.check(lab.clock.now())                        # not due yet: attempts are spaced
        self.assertEqual(lab.ledger.con.execute(q).fetchall(), [("MONITORING_LOST", "SENDING", 1)])
        lab.clock.advance(11)
        lab.watchdog.check(lab.clock.now())
        lab.watchdog.check(lab.clock.now())
        self.assertEqual(lab.ledger.con.execute(q).fetchall(), [("MONITORING_LOST", "SENT", 2)])
        self.assertEqual(len(lab.watchdog_notifier.sent), 1)
        lab2 = mk()
        lab2.run(20)
        lab2.watchdog_notifier.fail = True
        lab2.clock.advance(100)
        for _ in range(10):
            lab2.watchdog.check(lab2.clock.now())
            lab2.clock.advance(50)
        self.assertEqual(lab2.ledger.con.execute(q).fetchall(), [("MONITORING_LOST", "FAILED", 3)])
        self.assertEqual(lab2.watchdog_notifier.sent, [])
        self.assertIsInstance(lab2.watchdog_notifier, FakeNotifier)

    # ---- other split points the review asked to re-examine ----
    def test_T3a_store_error_after_started_is_reconciled_by_the_same_controller(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        orig = lab.controller._crash

        def hook(p):
            if p == "after_effect":
                lab.ledger.fail_writes = True
            return orig(p)
        lab.controller._crash = hook
        r = None
        for _ in range(10):
            r = lab.step()
            if lab.infra.effects:
                break
        self.assertEqual((r["hold"], lab.ledger.actions()[0]["state"]), ("STORE_WRITE_FAILED", "STARTED"))
        lab.ledger.fail_writes = False
        r = lab.run(60)                                        # same controller, same lease epoch
        a = lab.ledger.actions()
        self.assertEqual([(x["state"], x["result"]) for x in a], [("VERIFIED_OK", "RECONCILED_APPLIED")])
        self.assertEqual((lab.infra.effect_count(), r["status"]["inference"]), (1, "HEALTHY"))

    def test_T3b_half_open_trial_abandoned_returns_the_breaker_to_open(self):
        lab = mk(config=Config(breaker_cooldown=50, target_budget=50))
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.run(300)
        self.assertEqual(lab.ledger.breaker("consumer")["state"], "OPEN")
        lab.controller.operator_release(lab.ledger.open_incident("consumer")["incident_id"], lab.clock.now())
        lab.controller.crash_at = {"after_reserve"}
        with self.assertRaises(SimulatedCrash):
            lab.run(200)
        self.assertEqual((lab.ledger.breaker("consumer")["state"], lab.ledger.actions()[-1]["trial"]), ("HALF_OPEN", 1))
        lab.clock.advance(lab.config.lease_ttl + 1)
        lab.controller = lab.new_controller("ctl-restarted")
        lab.step()
        acts = lab.ledger.actions()
        # the interrupted trial is closed without an effect; the cooldown had already passed, so the breaker
        # admits exactly one new trial, never two
        self.assertEqual([(x["state"], x["trial"]) for x in acts[3:]], [("ABANDONED", 1), ("EFFECT_REPORTED", 1)])
        self.assertEqual(len(lab.events("RESERVATION_ABANDONED")), 1)
        self.assertEqual((lab.infra.effect_count(), lab.ledger.breaker("consumer")["state"]), (4, "HALF_OPEN"))
        lab.run(40)
        self.assertEqual((lab.infra.effect_count(), lab.ledger.breaker("consumer")["state"]), (4, "OPEN"))
        self.assertEqual(lab.ledger.breaker("consumer")["cooldown"], 100.0)

    def test_T3d_stale_holder_writes_nothing_at_any_later_step(self):
        """Take the lease away at each interruption point in turn: the old holder's tick ends as LOST and the
        ledger gains no event from it after the takeover."""
        # "before_verify_commit" is inside an open write transaction, where the store itself excludes a second writer
        for point in ("after_reserve", "after_started", "after_effect", "after_report", "after_verify_commit",
                      "after_notification_claim", "after_notification_send"):
            lab = mk(config=Config(max_attempts=1))
            lab.run(20)
            lab.infra.inject("consumer", "down", fix_after=None)
            a_ctl, b_ctl = lab.controller, lab.new_controller("ctl-b")
            orig, seen = a_ctl._crash, {}

            def hook(p, point=point, seen=seen, lab=lab, b_ctl=b_ctl, orig=orig):
                if p == point and not seen:
                    lab.clock.advance(lab.config.lease_ttl + 1)
                    lab.watchdog.beat(lab.clock.now())
                    lab.deliver()
                    seen["b"] = b_ctl.tick(lab.clock.now())["lease"]
                    seen["events"] = len(lab.ledger.events())
                    seen["effects"] = lab.infra.effect_count()
                return orig(p)
            a_ctl._crash = hook
            res = None
            for _ in range(60):
                res = lab.step()
                if seen:
                    break
            self.assertEqual((seen.get("b"), res["lease"]), ("HELD", "LOST"), point)
            self.assertEqual(len(lab.ledger.events()), seen["events"], point)          # nothing written by the old holder
            self.assertEqual(lab.infra.effect_count(), seen["effects"], point)
            lab.controller = b_ctl
            lab.run(300)
            self.assertEqual(lab.ledger.open_incident("consumer")["state"], "ESCALATED", point)
            self.assertLessEqual(lab.infra.effect_count(), 2, point)
            self.assertTrue(lab.ledger.verify_chain())
            self.assertFalse(lab.ledger.actions(states=["RESERVED", "STARTED", "EFFECT_REPORTED"]), point)
            lab.close()

    def test_T3e_orphan_half_open_breaker_is_returned_to_open(self):
        lab = mk()
        lab.run(20)
        lab.ledger.con.execute("INSERT INTO breakers VALUES('consumer','HALF_OPEN',3,?,120)", (lab.clock.now(),))
        lab.step()
        self.assertEqual(lab.ledger.breaker("consumer")["state"], "OPEN")
        lab.run(20)
        self.assertEqual(len(lab.events("STATE_REPAIRED")), 1)

    def test_T3f_operator_release_is_one_transaction(self):
        lab = mk(config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.run(60)
        iid = lab.ledger.open_incident("consumer")["incident_id"]
        real = lab.controller._transition

        def boom(*a, **k):
            raise SimulatedCrash("inside operator release")
        lab.controller._transition = boom
        lab.ledger.con.execute("UPDATE actions SET state='INDETERMINATE'")
        n = len(lab.ledger.events())
        with self.assertRaises(SimulatedCrash):
            lab.controller.operator_release(iid, lab.clock.now(), accept_indeterminate=True)
        self.assertEqual((len(lab.ledger.events()), lab.ledger.incident(iid)["state"]), (n, "ESCALATED"))   # no orphan acceptance record
        lab.controller._transition = real
        self.assertTrue(lab.controller.operator_release(iid, lab.clock.now(), accept_indeterminate=True))
        self.assertEqual(len(lab.events("INDETERMINATE_ACCEPTED_BY_OPERATOR")), 1)
        self.assertFalse(lab.controller.operator_release(iid, lab.clock.now()))                   # no longer HOLD or ESCALATED

    POINTS = ("after_reserve", "after_started", "after_effect", "after_report", "before_verify_commit",
              "after_verify_commit", "after_notification_claim", "after_notification_send")

    def test_T5_interruption_sweep_leaves_nothing_stranded(self):
        """Crash at every injection point, at its first, second and third occurrence, in a transient and in a
        persistent fault; restart; then check the whole store, not one row."""
        ran = 0
        for fix_after, final in ((1, "RESOLVED"), (None, "ESCALATED")):
            for point in self.POINTS:
                for nth in (1, 2, 3):
                    lab = mk()
                    lab.run(20)
                    lab.infra.inject("inference", "down", fix_after=fix_after)
                    orig, hits = lab.controller._crash, []

                    def hook(p, point=point, nth=nth, hits=hits, orig=orig):
                        if p == point:
                            hits.append(p)
                            if len(hits) == nth:
                                raise SimulatedCrash(p)
                        return orig(p)
                    lab.controller._crash = hook
                    try:
                        lab.run(700)
                        crashed = False
                    except SimulatedCrash:
                        crashed = True
                    lab.clock.advance(lab.config.lease_ttl + 1)
                    lab.controller = lab.new_controller("ctl-restarted")
                    r = lab.run(900)
                    ctx = (fix_after, point, nth, crashed)
                    ran += crashed
                    incs, acts = lab.ledger.incidents(), lab.ledger.actions()
                    self.assertEqual([i["state"] for i in incs], [final], ctx)
                    self.assertEqual(r["status"]["inference"], "HEALTHY" if fix_after else "ESCALATED", ctx)
                    self.assertFalse([a for a in acts if a["state"] in ("RESERVED", "STARTED", "EFFECT_REPORTED")], ctx)
                    self.assertLessEqual(lab.infra.effect_count(), lab.config.max_attempts, ctx)
                    # an attempt that was STARTED and confirmed as never applied still uses one of the three attempts
                    lost = 1 if (crashed and point == "after_started") else 0
                    self.assertEqual(lab.infra.effect_count(), 1 if fix_after else 3 - lost, ctx)
                    verified = [a for a in acts if a["state"] in ("VERIFIED_OK", "VERIFIED_FAIL")]
                    self.assertEqual(len(lab.events("RECOVERY_VERIFIED")) + len(lab.events("VERIFICATION_FAILED")), len(verified), ctx)
                    notes = lab.ledger.con.execute("SELECT kind, state FROM notifications").fetchall()
                    self.assertEqual(notes, [] if fix_after else [("ESCALATION", "SENT")], ctx)
                    self.assertEqual(len({n[1] for n in lab.notifier.sent}), 0 if fix_after else 1, ctx)
                    self.assertLessEqual(len(lab.notifier.sent), 2, ctx)
                    self.assertEqual((lab.ledger.breaker("inference")["state"], r["undelivered"]),
                                     ("CLOSED" if (fix_after or lost) else "OPEN", 0), ctx)     # breaker counts failed verifications
                    self.assertFalse(lab.events("STATE_REPAIRED"), ctx)             # single-transaction rule: nothing to repair
                    self.assertTrue(lab.ledger.verify_chain(), ctx)
                    lab.close()
        self.assertEqual(ran, 26)              # 26 of the 48 combinations really interrupt the pipeline

    def test_T4_store_written_by_the_previous_version_is_opened_and_healed(self):
        """Rebuild the exact shape v0.1.2 could leave on disk: old columns only, a verified action next to a
        RECOVERING incident, and an escalation intent that was never attempted."""
        d = tmpdir()
        lab = mk(directory=d, config=Config(max_attempts=1))
        lab.run(20)
        lab.infra.inject("inference", "down")
        lab.infra.inject("consumer", "down", fix_after=None)
        lab.controller.crash_at = {"after_notification_claim"}
        with self.assertRaises(SimulatedCrash):
            lab.run(200)
        con = lab.ledger.con
        self.assertEqual(lab.ledger.open_incident("inference"), None)                     # inference was resolved first
        con.execute("UPDATE incidents SET state='RECOVERING', reason=NULL, closed_at=NULL WHERE target='inference'")
        con.execute("UPDATE notifications SET state='INTENT', attempts=0")
        con.execute("ALTER TABLE notifications DROP COLUMN next_at")
        con.execute("DROP INDEX watchdog_alert_once")
        for col in ("state", "attempts", "next_at"):
            con.execute(f"ALTER TABLE watchdog_alerts DROP COLUMN {col}")
        infra, clock = lab.infra, lab.clock
        lab.close()
        lab2 = mk(directory=d, owner="ctl-new", config=Config(max_attempts=1))
        lab2.clock.set(clock.now() + 40)
        lab2.infra, lab2.prober.infra, infra.clock = infra, infra, lab2.clock
        lab2.controller = lab2.new_controller("ctl-new")
        r = lab2.run(100)
        self.assertEqual(r["status"]["inference"], "HEALTHY")
        self.assertEqual([i["state"] for i in lab2.ledger.incidents() if i["target"] == "inference"], ["RESOLVED"])
        self.assertEqual(lab2.ledger.con.execute(self.Q, ("ESCALATION",)).fetchall(), [("SENT", 1)])
        self.assertEqual(len([n for n in lab2.notifier.sent if n[0] == "ESCALATION"]), 1)
        self.assertEqual((len(lab2.events("STATE_REPAIRED")), infra.effect_count()), (1, 2))
        self.assertTrue(lab2.ledger.verify_chain())

    def test_T3c_stale_holder_cannot_act_or_write_after_takeover(self):
        lab = mk()
        lab.run(20)
        lab.infra.inject("inference", "down")
        a_ctl, b_ctl = lab.controller, lab.new_controller("ctl-b")
        orig, seen = a_ctl._crash, {}

        def hook(p):
            if p == "after_started" and not seen:
                seen["x"] = 1
                lab.clock.advance(lab.config.lease_ttl + 1)       # A stalls; its lease runs out
                lab.watchdog.beat(lab.clock.now())
                lab.deliver()
                seen["b"] = b_ctl.tick(lab.clock.now())            # B takes over and asks the target about A's action
            return orig(p)
        a_ctl._crash = hook
        res = None
        for _ in range(10):
            res = lab.step()
            if seen:
                break
        self.assertEqual((seen["b"]["lease"], res["lease"]), ("HELD", "LOST"))
        self.assertEqual(lab.infra.effect_count(), 0)                     # A's late effect was refused at the target
        self.assertEqual(lab.infra.refusals[0][4], "STALE_FENCING_TOKEN")
        first = lab.ledger.actions()[0]
        self.assertEqual((first["state"], first["outcome"]), ("NOT_APPLIED", "CONFIRMED_NOT_APPLIED"))   # B's record stands
        lab.controller = b_ctl
        r = lab.run(100)
        self.assertEqual((lab.infra.effect_count(), r["status"]["inference"]), (1, "HEALTHY"))
        self.assertEqual(a_ctl.tick(lab.clock.now())["lease"], "NOT_HELD")


if __name__ == "__main__":
    unittest.main()
