"""Independent watchdog: an observer with no remediation authority.

The watchdog has no adapter, no policy and no approval key. It opens its own SQLite connection to the
ledger file with an authorizer that allows reads, transaction control and writes to exactly two tables:
`watchdog_beat` (its own heartbeat, which the controller requires before any effect) and
`watchdog_alerts`. Any attempt to write incidents, actions, breakers, nonces or events is refused by
SQLite itself, not by convention (proven by tests).

check(now): if the controller heartbeat is missing or older than `stale_after`, the watchdog records one
MONITORING_LOST alert per staleness episode and delivers it through its own notifier. Durable first: the
alert row is committed before any send, each attempt is claimed (SENDING, attempts+1) before the send, and
an alert that was interrupted or failed is retried on later checks, spaced by a doubling interval, at most
`max_attempts` times. Delivery
is at least once with a stable key; an attempt whose result was never recorded ends as UNCONFIRMED.
Limitation: watchdog and controller share one host and one file in this lab; a real watchdog would run
elsewhere (the historical case in docs/case-studies.md used a separate cloud observer).
"""
import sqlite3

from .ledger import LedgerError, connect

WRITABLE = frozenset({"watchdog_beat", "watchdog_alerts", "sqlite_sequence"})
_WRITE_OPS = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE}
_ALLOWED_OPS = {sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_PRAGMA,
                sqlite3.SQLITE_FUNCTION}


def _authorizer(op, arg1, arg2, dbname, source):
    if op in _WRITE_OPS:
        return sqlite3.SQLITE_OK if arg1 in WRITABLE else sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK if op in _ALLOWED_OPS else sqlite3.SQLITE_DENY


class Watchdog:
    def __init__(self, ledger_path, notifier, stale_after=60.0):
        self.con = connect(ledger_path)
        self.closed = False
        self.con.set_authorizer(_authorizer)
        self.notifier = notifier
        self.stale_after = stale_after
        self.max_attempts = 3
        self.retry_base = 10.0               # seconds before the second attempt; doubles after that
        self.crash_after_claim = False       # fault injection

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def beat(self, now):
        try:
            self.con.execute("BEGIN IMMEDIATE")
            self.con.execute("INSERT INTO watchdog_beat VALUES('watchdog',?) "
                             "ON CONFLICT(name) DO UPDATE SET at=excluded.at", (now,))
            self.con.execute("COMMIT")
        except sqlite3.DatabaseError:
            if self.con.in_transaction:
                self.con.execute("ROLLBACK")
            raise LedgerError("WATCHDOG_WRITE_FAILED")

    def check(self, now) -> str:
        row = self.con.execute("SELECT at FROM heartbeats WHERE name='controller'").fetchone()
        if row is not None and 0 <= now - row[0] <= self.stale_after:
            return "CONTROLLER_ALIVE"
        episode = -1.0 if row is None else row[0]      # one alert per last-seen heartbeat
        self._tx("INSERT OR IGNORE INTO watchdog_alerts(at,kind,episode) VALUES(?, 'MONITORING_LOST', ?)", (now, episode))
        alert_id, state, attempts, next_at = self.con.execute(
            "SELECT id,state,attempts,next_at FROM watchdog_alerts WHERE kind='MONITORING_LOST' AND episode=?", (episode,)).fetchone()
        if state in ("INTENT", "FAILED", "SENDING") and next_at <= now:
            if attempts >= self.max_attempts:
                if state == "SENDING":                 # the last attempt's result was never recorded
                    self._tx("UPDATE watchdog_alerts SET state='UNCONFIRMED' WHERE id=?", (alert_id,))
            else:
                self._tx("UPDATE watchdog_alerts SET state='SENDING', attempts=attempts+1, next_at=? WHERE id=?",
                         (now + self.retry_base * 2 ** attempts, alert_id))
                if self.crash_after_claim:
                    raise RuntimeError("simulated watchdog crash after claim")
                try:
                    self.notifier.send("MONITORING_LOST", f"watchdog:{episode}", None)
                    ok = True
                except Exception:
                    ok = False
                self._tx("UPDATE watchdog_alerts SET state=? WHERE id=?", ("SENT" if ok else "FAILED", alert_id))
        return "MONITORING_LOST"

    def _tx(self, sql, args):
        try:
            self.con.execute("BEGIN IMMEDIATE")
            self.con.execute(sql, args)
            self.con.execute("COMMIT")
        except sqlite3.DatabaseError:
            if self.con.in_transaction:
                self.con.execute("ROLLBACK")
            raise LedgerError("WATCHDOG_WRITE_FAILED")

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            if self.con.in_transaction:
                self.con.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        self.con.close()
