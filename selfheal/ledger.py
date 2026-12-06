"""Durable incident and action ledger (SQLite, standard library).

What the ledger guarantees inside this lab:
  * events are append-only at the SQL level (triggers refuse UPDATE and DELETE) and hash-chained;
    `verify_chain` detects an edited or removed row. This is tamper-evident against accidental or
    naive edits only: anyone who can write the file can rebuild the chain. It is not tamper-proof.
  * at most one unresolved incident per target (partial unique index);
  * at most one in-flight action per target and per incident attempt (unique indexes), and every
    reservation runs in a BEGIN IMMEDIATE transaction, so two controllers on the same file cannot both
    reserve an effect for the same target;
  * each approval nonce can be consumed once (primary key);
  * a notification is a row with a stable key. Its intent is written in the same transaction as the state
    change it reports; each delivery attempt is claimed (SENDING, attempts+1) before the send. States:
    INTENT -> SENDING -> SENT | FAILED (retried with a growing interval, up to the limit) | UNCONFIRMED
    (result never recorded and the limit is reached). Delivery is at least once, never exactly once;
  * an action is marked STARTED in a committed transaction before the modeled effect is invoked. After a
    crash, RESERVED means "effect never invoked" and STARTED means "effect may or may not have happened":
    the controller asks the target and only an unknown answer is left INDETERMINATE. Nothing is retried
    on a guess.
Not guaranteed: exactly-once external effects, protection against a process that edits the file
directly, durability beyond what SQLite with synchronous=FULL gives on the local file system.
"""
import contextlib
import json
import os
import sqlite3
import stat

from . import canon

OPEN_STATES = ("OPEN", "ACTING", "RECOVERING", "HOLD", "ESCALATED")
INFLIGHT = ("RESERVED", "STARTED", "EFFECT_REPORTED")
GENESIS = "0" * 64
MAX_DETAIL = 2048

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, kind TEXT NOT NULL,
  incident_id TEXT, target TEXT, detail TEXT NOT NULL, prev TEXT NOT NULL, digest TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
  BEGIN SELECT RAISE(ABORT, 'APPEND_ONLY'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
  BEGIN SELECT RAISE(ABORT, 'APPEND_ONLY'); END;
CREATE TABLE IF NOT EXISTS observations(
  obs_id TEXT PRIMARY KEY, target TEXT NOT NULL, signal TEXT NOT NULL, ok INTEGER NOT NULL,
  observed_at REAL NOT NULL, seq INTEGER NOT NULL, digest TEXT NOT NULL, received_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS obs_latest ON observations(target, signal, seq);
CREATE TABLE IF NOT EXISTS conflicts(target TEXT NOT NULL, seq INTEGER NOT NULL, obs_id TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(
  incident_id TEXT PRIMARY KEY, target TEXT NOT NULL, state TEXT NOT NULL, reason TEXT,
  opened_at REAL NOT NULL, closed_at REAL, attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at REAL NOT NULL DEFAULT 0, budget_floor INTEGER NOT NULL DEFAULT 0,
  reservation_floor INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident ON incidents(target)
  WHERE state IN ({",".join(repr(s) for s in OPEN_STATES)});
CREATE TABLE IF NOT EXISTS actions(
  action_key TEXT PRIMARY KEY, incident_id TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL,
  risk TEXT NOT NULL, attempt INTEGER NOT NULL, state TEXT NOT NULL, policy_version TEXT NOT NULL,
  approval_nonce TEXT UNIQUE, trial INTEGER NOT NULL DEFAULT 0,
  reserved_at REAL NOT NULL, started_at REAL, reported_at REAL, verify_after REAL, finished_at REAL,
  result TEXT, outcome TEXT, lease_epoch INTEGER NOT NULL, UNIQUE(incident_id, attempt));
CREATE UNIQUE INDEX IF NOT EXISTS one_inflight_per_target ON actions(target)
  WHERE state IN ({",".join(repr(s) for s in INFLIGHT)});
CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, approval_id TEXT NOT NULL, used_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS revocations(approval_id TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS breakers(
  target TEXT PRIMARY KEY, state TEXT NOT NULL, failures INTEGER NOT NULL, opened_at REAL,
  cooldown REAL NOT NULL);
CREATE TABLE IF NOT EXISTS hysteresis(
  target TEXT PRIMARY KEY, bad_since REAL, bad_count INTEGER NOT NULL, good_count INTEGER NOT NULL,
  last_status TEXT);
CREATE TABLE IF NOT EXISTS notifications(
  key TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT, state TEXT NOT NULL, created_at REAL NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS heartbeats(name TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS watchdog_beat(name TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS watchdog_alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, kind TEXT NOT NULL,
  episode REAL NOT NULL, state TEXT NOT NULL DEFAULT 'INTENT', attempts INTEGER NOT NULL DEFAULT 0,
  next_at REAL NOT NULL DEFAULT 0);
"""


class LedgerError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _check_path(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        raise LedgerError("STORE_UNREADABLE")
    if stat.S_ISLNK(st.st_mode):
        raise LedgerError("STORE_SYMLINK")
    if not stat.S_ISREG(st.st_mode):
        raise LedgerError("STORE_NOT_REGULAR")


def connect(path, read_only=False) -> sqlite3.Connection:
    """Open the store. On any failure the connection is closed before LedgerError is raised."""
    _check_path(path)
    con = None
    try:
        if read_only:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, isolation_level=None, timeout=2.0)
        else:
            con = sqlite3.connect(str(path), isolation_level=None, timeout=2.0)
        con.execute("PRAGMA foreign_keys=ON")
        if not read_only:
            con.execute("PRAGMA synchronous=FULL")
        res = con.execute("PRAGMA quick_check").fetchone()
        if not res or res[0] != "ok":
            raise LedgerError("STORE_CORRUPT")
        return con
    except sqlite3.Error:
        if con is not None:
            con.close()
        raise LedgerError("STORE_UNREADABLE")
    except LedgerError:
        if con is not None:
            con.close()
        raise


class Ledger:
    def __init__(self, path):
        self.path = str(path)
        self.con = connect(self.path)
        self.fail_writes = False          # fault injection: the store refuses every write
        self.closed = False
        try:
            self.con.executescript(SCHEMA)
            self._migrate()
        except sqlite3.Error:
            self.close()
            raise LedgerError("STORE_UNWRITABLE")

    # Columns added after v0.1.2. A store written by an older version gets them on open; its rows keep their
    # data and take the defaults (a notification is due at once; a watchdog alert counts as not yet delivered).
    _ADDED = (("notifications", "next_at", "REAL NOT NULL DEFAULT 0"),
              ("watchdog_alerts", "state", "TEXT NOT NULL DEFAULT 'INTENT'"),
              ("watchdog_alerts", "attempts", "INTEGER NOT NULL DEFAULT 0"),
              ("watchdog_alerts", "next_at", "REAL NOT NULL DEFAULT 0"))

    def _migrate(self):
        for table, column, decl in self._ADDED:
            have = {r[1] for r in self.con.execute(f"PRAGMA table_info({table})").fetchall()}
            if column not in have:
                self.con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        self.con.execute("CREATE UNIQUE INDEX IF NOT EXISTS watchdog_alert_once ON watchdog_alerts(kind, episode)")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ---------- transactions ----------
    @contextlib.contextmanager
    def tx(self):
        if self.fail_writes:
            raise LedgerError("STORE_WRITE_FAILED")
        try:
            self.con.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError:
            raise LedgerError("STORE_BUSY")
        try:
            yield self.con
        except BaseException:
            self.con.execute("ROLLBACK")
            raise
        else:
            try:
                self.con.execute("COMMIT")
            except sqlite3.DatabaseError:
                self.con.execute("ROLLBACK")
                raise LedgerError("STORE_WRITE_FAILED")

    def close(self):
        """Idempotent. Rolls back an open transaction, then closes the connection."""
        if self.closed:
            return
        self.closed = True
        try:
            if self.con.in_transaction:
                self.con.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        self.con.close()

    # ---------- events ----------
    def append(self, at, kind, incident_id=None, target=None, detail=None):
        with self.tx() as c:
            return self._append(c, at, kind, incident_id, target, detail)

    @staticmethod
    def _append(c, at, kind, incident_id=None, target=None, detail=None):
        d = canon.canonical(detail or {}).decode()
        if len(d) > MAX_DETAIL:
            d = canon.canonical({"truncated": True, "sha256": canon.sha256(d.encode())}).decode()
        row = c.execute("SELECT digest FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row[0] if row else GENESIS
        body = {"at": at, "kind": kind, "incident_id": incident_id, "target": target, "detail": d}
        dig = canon.sha256(prev.encode() + canon.canonical(body))
        c.execute("INSERT INTO events(at,kind,incident_id,target,detail,prev,digest) VALUES(?,?,?,?,?,?,?)",
                  (at, kind, incident_id, target, d, prev, dig))
        return dig

    def events(self, kind=None, incident_id=None, target=None):
        q, args = "SELECT seq,at,kind,incident_id,target,detail FROM events WHERE 1=1", []
        for col, v in (("kind", kind), ("incident_id", incident_id), ("target", target)):
            if v is not None:
                q += f" AND {col}=?"
                args.append(v)
        return [{"seq": s, "at": a, "kind": k, "incident_id": i, "target": t, "detail": json.loads(d)}
                for s, a, k, i, t, d in self.con.execute(q + " ORDER BY seq", args)]

    def verify_chain(self) -> bool:
        prev = GENESIS
        for at, kind, iid, tgt, d, p, dig in self.con.execute(
                "SELECT at,kind,incident_id,target,detail,prev,digest FROM events ORDER BY seq"):
            body = {"at": at, "kind": kind, "incident_id": iid, "target": tgt, "detail": d}
            if p != prev or canon.sha256(prev.encode() + canon.canonical(body)) != dig:
                return False
            prev = dig
        return True

    # ---------- observations ----------
    def ingest(self, obs, now) -> str:
        """Return ACCEPTED, DUPLICATE, CONFLICTING_ID or STALE_SEQ. The whole check-and-insert is one transaction."""
        dig = canon.digest(obs.as_dict())
        with self.tx() as c:
            row = c.execute("SELECT digest, target, seq FROM observations WHERE obs_id=?", (obs.obs_id,)).fetchone()
            if row:
                if row[0] == dig:
                    return "DUPLICATE"
                c.execute("INSERT INTO conflicts(target,seq,obs_id,at) VALUES(?,?,?,?)", (row[1], row[2], obs.obs_id, now))
                if obs.target != row[1]:
                    c.execute("INSERT INTO conflicts(target,seq,obs_id,at) VALUES(?,?,?,?)",
                              (obs.target, obs.seq, obs.obs_id, now))
                self._append(c, now, "OBSERVATION_ID_CONFLICT", None, obs.target, {"obs_id": obs.obs_id})
                return "CONFLICTING_ID"
            mx = c.execute("SELECT MAX(seq) FROM observations WHERE target=? AND signal=?",
                           (obs.target, obs.signal)).fetchone()[0]
            if mx is not None and obs.seq <= mx:
                return "STALE_SEQ"
            c.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?,?)",
                      (obs.obs_id, obs.target, obs.signal, int(obs.ok), obs.observed_at, obs.seq, dig, now))
            return "ACCEPTED"

    def latest(self, target, signal):
        """Newest observation for (target, signal) newer than any id conflict on the target, else None."""
        floor = self.con.execute("SELECT MAX(seq) FROM conflicts WHERE target=?", (target,)).fetchone()[0]
        floor = -1 if floor is None else floor
        row = self.con.execute(
            "SELECT ok, observed_at, seq FROM observations WHERE target=? AND signal=? AND seq>? "
            "ORDER BY seq DESC LIMIT 1", (target, signal, floor)).fetchone()
        return None if row is None else {"ok": bool(row[0]), "observed_at": row[1], "seq": row[2]}

    # ---------- incidents and actions ----------
    def open_incident(self, target):
        row = self.con.execute(
            f"SELECT incident_id FROM incidents "
            f"WHERE target=? AND state IN ({','.join('?' * len(OPEN_STATES))})", (target, *OPEN_STATES)).fetchone()
        return None if row is None else self.incident(row[0])

    def incident(self, incident_id):
        row = self.con.execute(
            "SELECT incident_id,target,state,reason,opened_at,attempts,next_attempt_at,closed_at,budget_floor,"
            "reservation_floor FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        return None if row is None else dict(zip(
            ("incident_id", "target", "state", "reason", "opened_at", "attempts", "next_attempt_at", "closed_at",
             "budget_floor", "reservation_floor"), row))

    def incidents(self):
        return [self.incident(r[0]) for r in self.con.execute("SELECT incident_id FROM incidents ORDER BY opened_at, incident_id")]

    def actions(self, incident_id=None, target=None, states=None):
        q, args = "SELECT * FROM actions WHERE 1=1", []
        if incident_id:
            q += " AND incident_id=?"
            args.append(incident_id)
        if target:
            q += " AND target=?"
            args.append(target)
        if states:
            q += f" AND state IN ({','.join('?' * len(states))})"
            args.extend(states)
        cur = self.con.execute(q + " ORDER BY reserved_at, action_key", args)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    def revoked(self) -> frozenset:
        return frozenset(r[0] for r in self.con.execute("SELECT approval_id FROM revocations"))

    def revoke(self, approval_id, now):
        with self.tx() as c:
            c.execute("INSERT OR IGNORE INTO revocations VALUES(?,?)", (approval_id, now))
            self._append(c, now, "APPROVAL_REVOKED", detail={"approval_id": approval_id})

    def breaker(self, target):
        row = self.con.execute("SELECT state,failures,opened_at,cooldown FROM breakers WHERE target=?", (target,)).fetchone()
        return {"state": "CLOSED", "failures": 0, "opened_at": None, "cooldown": None} if row is None else \
            dict(zip(("state", "failures", "opened_at", "cooldown"), row))

    def heartbeat(self, name, now):
        with self.tx() as c:
            c.execute("INSERT INTO heartbeats VALUES(?,?) ON CONFLICT(name) DO UPDATE SET at=excluded.at", (name, now))

    def heartbeat_at(self, name, table="heartbeats"):
        assert table in ("heartbeats", "watchdog_beat")
        row = self.con.execute(f"SELECT at FROM {table} WHERE name=?", (name,)).fetchone()
        return None if row is None else row[0]
