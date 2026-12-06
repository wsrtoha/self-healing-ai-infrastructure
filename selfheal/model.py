"""Typed records and strict, bounded parsing of untrusted telemetry.

An observation is one statement from the telemetry pipeline about one signal of one target:

    {"obs_id": "o-17", "target": "database", "signal": "readiness",
     "ok": true, "observed_at": 120.0, "seq": 17}

Parsing is strict. Input is at most MAX_INPUT_BYTES of UTF-8 JSON; duplicate keys, NaN and Infinity
are refused; the object must have exactly the six keys above with the right types; names and ids
must match short fixed patterns; times must be finite, non-negative and not after `now`; `seq` is a
non-negative integer below 2**53. Every refusal is a ParseError with a fixed code. The error never
echoes the raw input, so hostile strings in telemetry cannot reach logs or operator text verbatim.
"""
import json
import re
from dataclasses import dataclass

from .clock import in_time_range

STATUSES = ("UNKNOWN", "DEGRADED", "UNHEALTHY", "RECOVERING", "HEALTHY", "HOLD", "ESCALATED")
SIGNALS = ("liveness", "readiness", "functional")
COLLECTOR = "collector"          # heartbeat of the telemetry pipeline itself, not a service
RESERVED_NAMES = frozenset({COLLECTOR, "watchdog", "controller"})
NAME_RX = re.compile(r"[a-z][a-z0-9_]{0,31}")
ID_RX = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
MAX_SEQ = 2 ** 53
MAX_INPUT_BYTES = 4096
OBS_KEYS = frozenset({"obs_id", "target", "signal", "ok", "observed_at", "seq"})


class ParseError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Observation:
    obs_id: str
    target: str
    signal: str
    ok: bool
    observed_at: float
    seq: int

    def as_dict(self) -> dict:
        return {"obs_id": self.obs_id, "target": self.target, "signal": self.signal, "ok": self.ok,
                "observed_at": self.observed_at, "seq": self.seq}


@dataclass(frozen=True)
class ProbeResult:
    """Result of an independent functional probe. `target` is what the probe actually checked."""
    target: str
    ok: bool
    probed_at: float


def well_formed_probe(p) -> bool:
    """Strict contract for an independent probe result: the exact record type, a valid target name, a real
    boolean (not a string, number or None) and a finite in-range timestamp. Anything else is not evidence."""
    return (isinstance(p, ProbeResult) and valid_name(p.target) and type(p.ok) is bool
            and in_time_range(p.probed_at))


def valid_name(s) -> bool:
    return isinstance(s, str) and NAME_RX.fullmatch(s) is not None


def valid_id(s) -> bool:
    return isinstance(s, str) and ID_RX.fullmatch(s) is not None


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ParseError("DUPLICATE_KEY")
        out[k] = v
    return out


def _no_constants(_):
    raise ParseError("NON_FINITE_NUMBER")


def load_json_bounded(raw, max_bytes: int = MAX_INPUT_BYTES):
    if isinstance(raw, str):
        try:
            raw = raw.encode("utf-8", errors="strict")
        except UnicodeError:              # lone surrogates and similar
            raise ParseError("NOT_UTF8")
    if not isinstance(raw, (bytes, bytearray)):
        raise ParseError("NOT_BYTES")
    if len(raw) > max_bytes:
        raise ParseError("OVERSIZE")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError("NOT_UTF8")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_constants)
    except ParseError:
        raise
    except (ValueError, RecursionError):
        raise ParseError("NOT_JSON")


def parse_observation(raw, now: float, known_targets) -> Observation:
    obj = load_json_bounded(raw) if not isinstance(raw, dict) else raw
    if not isinstance(obj, dict):
        raise ParseError("NOT_OBJECT")
    if set(obj) != OBS_KEYS:
        raise ParseError("WRONG_KEYS")
    if not valid_id(obj["obs_id"]):
        raise ParseError("BAD_OBS_ID")
    t = obj["target"]
    if not valid_name(t):
        raise ParseError("BAD_TARGET_NAME")
    if t not in known_targets and t != COLLECTOR:
        raise ParseError("UNKNOWN_TARGET")
    if obj["signal"] not in SIGNALS:
        raise ParseError("BAD_SIGNAL")
    if t == COLLECTOR and obj["signal"] != "liveness":
        raise ParseError("BAD_SIGNAL")
    if not isinstance(obj["ok"], bool):
        raise ParseError("BAD_OK")
    at = obj["observed_at"]
    if not in_time_range(at):
        raise ParseError("BAD_TIME")
    if at > now:
        raise ParseError("FUTURE_TIME")
    seq = obj["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or seq >= MAX_SEQ:
        raise ParseError("BAD_SEQ")
    return Observation(obj["obs_id"], t, obj["signal"], obj["ok"], float(at), seq)
