"""Deterministic fake clock and strict time validation.

All lab time is simulated seconds since the start of a scenario. Nothing here reads the host clock.
Times must be finite, non-negative numbers no larger than MAX_TIME; booleans are refused. The clock
never moves backwards: `advance` takes a finite non-negative step and `set` refuses an earlier time.
"""
import math

MAX_TIME = 1_000_000_000.0


class ClockError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def in_time_range(t) -> bool:
    """True for a finite real number in [0, MAX_TIME]. Integers of any size are compared without conversion,
    so a very large integer is simply out of range instead of overflowing a float."""
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        return False
    if isinstance(t, float) and not math.isfinite(t):
        return False
    return 0 <= t <= MAX_TIME


def check_time(t, name: str = "time") -> float:
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        raise ClockError(f"INVALID_TIME_TYPE:{name}")
    if not in_time_range(t):
        raise ClockError(f"INVALID_TIME_VALUE:{name}")
    return float(t)


class FakeClock:
    def __init__(self, start: float = 0.0):
        self._t = check_time(start, "start")

    def now(self) -> float:
        return self._t

    def advance(self, dt: float) -> float:
        dt = check_time(dt, "step")
        self._t = check_time(self._t + dt, "time")
        return self._t

    def set(self, t: float) -> float:
        t = check_time(t, "time")
        if t < self._t:
            raise ClockError("CLOCK_REGRESSION")
        self._t = t
        return self._t
