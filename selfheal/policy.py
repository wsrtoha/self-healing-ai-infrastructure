"""Remediation policy and owner approvals (fixture authority).

Policy file (JSON, at most 16 KiB, read with safeio.read_regular):
    {"version": "p-1", "kill_switch": false, "scope": ["storage", ...],
     "allow": [{"target": "database", "action": "restart_service", "risk": "ROUTINE"},
               {"target": "database", "action": "promote_replica", "risk": "HIGH"}]}
Only (target, action) pairs listed in `allow` exist. Actions come from the closed set ACTIONS and take
no free parameters: there is no field anywhere for a command, path, URL or executable text. A policy
that cannot be read or parsed is not a permissive default: `load_policy` returns (None, code) and the
controller holds every target (fail closed).

A policy file cannot weaken the built-in rules. RISK_FLOOR gives each action a minimum risk that code
enforces whatever the file says: `promote_replica` is always HIGH, so a file that lists it as ROUTINE is
refused (POLICY_RISK_BELOW_FLOOR). ACTION_TARGETS limits where an action makes sense (promotion only on
the database, remount only on storage, relay recycle only on orchestration); other pairings are refused
(POLICY_ACTION_TARGET_MISMATCH). The controller and the simulated adapter apply the same floor again, so a
Policy object built without the parser still cannot cause a HIGH action without an approval.

Approvals. A HIGH action needs an approval bound to one incident, target, action, policy version and
evidence digest, with a nonce, an issue time and an expiry. It is authenticated with HMAC-SHA256 under
FIXTURE_KEY, a key derived from a public seed. FIXTURE_KEY is lab fixture authority only: anyone with
this repository can sign an approval. It demonstrates binding and checking, not real owner identity.
"""
import hashlib
import hmac
from dataclasses import dataclass

from . import canon
from .clock import check_time, ClockError
from .model import ParseError, load_json_bounded, valid_id, valid_name
from .safeio import ReadRefused, read_regular

ACTIONS = frozenset({"restart_service", "recycle_relay", "remount_volume", "promote_replica"})
RISKS = ("ROUTINE", "HIGH")
RISK_FLOOR = {"restart_service": "ROUTINE", "recycle_relay": "ROUTINE", "remount_volume": "ROUTINE",
              "promote_replica": "HIGH"}
ACTION_TARGETS = {"restart_service": None, "recycle_relay": frozenset({"orchestration"}),
                  "remount_volume": frozenset({"storage"}), "promote_replica": frozenset({"database"})}


def floor_risk(action) -> str:
    """Minimum risk of an action. Unknown or malformed actions are HIGH."""
    return RISK_FLOOR.get(action, "HIGH") if isinstance(action, str) else "HIGH"


def effective_risk(declared, action) -> str:
    return "HIGH" if "HIGH" in (declared, floor_risk(action)) else "ROUTINE"


def compatible(target, action) -> bool:
    if not isinstance(action, str) or action not in ACTIONS or not isinstance(target, str):
        return False
    allowed = ACTION_TARGETS[action]
    return allowed is None or target in allowed

MAX_POLICY_BYTES = 16 * 1024
FIXTURE_KEY = hashlib.sha256(b"selfheal-lab public fixture seed - not a secret").digest()
APPROVAL_KEYS = frozenset({"approval_id", "incident_id", "target", "action", "policy_version",
                           "evidence_digest", "nonce", "issued_at", "expires_at", "mac"})


@dataclass(frozen=True)
class Policy:
    version: str
    kill_switch: bool
    scope: frozenset
    allow: dict          # (target, action) -> declared risk
    digest: str = ""     # sha256 of the canonical policy content; changes when anything in the file changes

    def risk(self, target, action):
        """Effective risk of an allowed, compatible pair, else None. Never below the built-in floor."""
        if not isinstance(target, str) or not isinstance(action, str):
            return None
        declared = self.allow.get((target, action))
        if declared is None or not compatible(target, action):
            return None
        return effective_risk(declared, action)

    def plan(self, target, risk="ROUTINE") -> tuple:
        return tuple(sorted(a for (t, a) in self.allow if t == target and self.risk(t, a) == risk))


def parse_policy(raw, known_targets) -> Policy:
    obj = load_json_bounded(raw, MAX_POLICY_BYTES)
    if not isinstance(obj, dict) or set(obj) != {"version", "kill_switch", "scope", "allow"}:
        raise ParseError("POLICY_WRONG_KEYS")
    if not valid_id(obj["version"]):
        raise ParseError("POLICY_BAD_VERSION")
    if not isinstance(obj["kill_switch"], bool):
        raise ParseError("POLICY_BAD_KILL_SWITCH")
    scope = obj["scope"]
    if not isinstance(scope, list) or not all(valid_name(t) and t in known_targets for t in scope) \
            or len(set(scope)) != len(scope):
        raise ParseError("POLICY_BAD_SCOPE")
    allow = {}
    if not isinstance(obj["allow"], list) or len(obj["allow"]) > 64:
        raise ParseError("POLICY_BAD_ALLOW")
    for e in obj["allow"]:
        if not isinstance(e, dict) or set(e) != {"target", "action", "risk"}:
            raise ParseError("POLICY_BAD_ALLOW_ENTRY")
        if not all(isinstance(e[k], str) for k in ("target", "action", "risk")):
            raise ParseError("POLICY_BAD_ALLOW_ENTRY")          # types first: a list or object is not hashable
        if e["target"] not in known_targets or e["action"] not in ACTIONS or e["risk"] not in RISKS:
            raise ParseError("POLICY_BAD_ALLOW_ENTRY")
        if not compatible(e["target"], e["action"]):
            raise ParseError("POLICY_ACTION_TARGET_MISMATCH")
        if effective_risk(e["risk"], e["action"]) != e["risk"]:
            raise ParseError("POLICY_RISK_BELOW_FLOOR")
        k = (e["target"], e["action"])
        if k in allow:
            raise ParseError("POLICY_DUPLICATE_ALLOW")
        allow[k] = e["risk"]
    return Policy(obj["version"], obj["kill_switch"], frozenset(scope), allow, canon.digest(obj))


def load_policy(path, known_targets):
    """Return (Policy, None) or (None, code). Never raises for a damaged or missing file."""
    try:
        raw = read_regular(path, MAX_POLICY_BYTES)
    except ReadRefused as e:
        return None, "POLICY_" + e.code
    try:
        return parse_policy(raw, known_targets), None
    except ParseError as e:
        return None, e.code if e.code.startswith("POLICY_") else "POLICY_" + e.code
    except Exception:                      # any unforeseen parser fault still fails closed
        return None, "POLICY_UNPARSEABLE"


def _is_hex64(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _mac(fields: dict, key: bytes) -> str:
    return hmac.new(key, canon.canonical(fields), hashlib.sha256).hexdigest()


def sign_approval(approval_id, incident_id, target, action, policy_version, evidence_digest, nonce,
                  issued_at, expires_at, key: bytes = FIXTURE_KEY) -> dict:
    fields = {"approval_id": approval_id, "incident_id": incident_id, "target": target, "action": action,
              "policy_version": policy_version, "evidence_digest": evidence_digest, "nonce": nonce,
              "issued_at": issued_at, "expires_at": expires_at}
    return dict(fields, mac=_mac(fields, key))


def check_approval(a, *, incident_id, target, action, policy_version, evidence_digest, now,
                   revoked, key: bytes = FIXTURE_KEY):
    """Return None when the approval authorizes exactly this effect now, else a fixed reason code.
    Nonce reuse is checked separately and atomically by the ledger when the action is reserved."""
    if not isinstance(a, dict) or set(a) != APPROVAL_KEYS:
        return "APPROVAL_MALFORMED"
    for k in ("approval_id", "incident_id", "policy_version", "nonce"):
        if not valid_id(a[k]):
            return "APPROVAL_MALFORMED"
    if not valid_name(a["target"]) or not isinstance(a["action"], str) or a["action"] not in ACTIONS:
        return "APPROVAL_MALFORMED"
    if not _is_hex64(a["mac"]) or not _is_hex64(a["evidence_digest"]):
        return "APPROVAL_MALFORMED"      # also keeps non-ASCII text away from the constant-time comparison
    try:
        issued, expires = check_time(a["issued_at"]), check_time(a["expires_at"])
    except ClockError:
        return "APPROVAL_MALFORMED"
    fields = {k: v for k, v in a.items() if k != "mac"}
    if not hmac.compare_digest(_mac(fields, key), a["mac"]):
        return "APPROVAL_BAD_MAC"
    if a["approval_id"] in revoked:
        return "APPROVAL_REVOKED"
    if (a["incident_id"], a["target"], a["action"]) != (incident_id, target, action):
        return "APPROVAL_SCOPE_MISMATCH"
    if a["policy_version"] != policy_version:
        return "APPROVAL_POLICY_MISMATCH"
    if a["evidence_digest"] != evidence_digest:
        return "APPROVAL_STALE_EVIDENCE"
    if not (issued <= now < expires) or expires <= issued:
        return "APPROVAL_EXPIRED_OR_NOT_YET_VALID"
    return None
