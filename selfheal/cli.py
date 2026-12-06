"""Command line: run one named synthetic scenario and print the outcome.

    python3 -m selfheal.cli scenarios
    python3 -m selfheal.cli scenario storage_fault [--events]

Every scenario runs in a fresh temporary directory with simulated services only.
"""
import argparse
import sys

from .lab import Lab


def _transient(lab):
    lab.infra.inject("inference", "down", fix_after=2)


def _storage(lab):
    lab.infra.inject("storage", "down")


def _persistent(lab):
    lab.infra.inject("consumer", "down", fix_after=None)


def _lying(lab):
    lab.infra.inject("inference", "lying")


def _kill(lab):
    lab.set_policy(kill_switch=True)
    lab.infra.inject("inference", "down")


def _collector(lab):
    lab.infra.collector_up = False


def _disagree(lab):
    lab.infra.telemetry_override["consumer"] = {"liveness": False}


SCENARIOS = {
    "healthy": (lambda lab: None, "no fault: nothing happens"),
    "transient": (_transient, "fault fixed on the second attempt, verified by the probe"),
    "storage_fault": (_storage, "upstream fault: only storage is remediated, downstream suppressed"),
    "persistent": (_persistent, "fault never fixed: budget, breaker, escalation"),
    "lying_restart": (_lying, "action reports OK but nothing changes: never declared healthy"),
    "kill_switch": (_kill, "kill switch on: no modeled effect"),
    "collector_lost": (_collector, "telemetry pipeline lost: HOLD, no effect"),
    "telemetry_disagrees": (_disagree, "telemetry says down, probe says up: HOLD, no effect"),
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="selfheal")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scenarios")
    sc = sub.add_parser("scenario")
    sc.add_argument("name", choices=sorted(SCENARIOS))
    sc.add_argument("--events", action="store_true", help="print the full event trail")
    sc.add_argument("--seconds", type=int, default=600)
    a = ap.parse_args(argv)
    if a.cmd == "scenarios":
        for name, (_, desc) in sorted(SCENARIOS.items()):
            print(f"{name:20} {desc}")
        return 0
    if not 0 < a.seconds <= 100000:
        print("seconds must be between 1 and 100000")
        return 2
    with Lab() as lab:
        lab.run(20)
        SCENARIOS[a.name][0](lab)
        r = lab.run(a.seconds)
        print(f"scenario {a.name} at t={lab.clock.now():.0f}s  hold={r['hold']}")
        for t, st in r["status"].items():
            print(f"  {t:14} {st}")
        print(f"modeled effects: {lab.infra.effect_count()}  incidents: {len(lab.ledger.incidents())}  "
              f"notifications: {len(lab.notifier.sent)}  event chain ok: {lab.ledger.verify_chain()}")
        for inc in lab.ledger.incidents():
            print(f"  {inc['incident_id']:20} {inc['state']:14} {inc['reason']}")
        if a.events:
            for e in lab.events():
                print(f"  t={e['at']:<7.0f} {e['kind']:28} {e['target'] or '':14} {e['detail']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
