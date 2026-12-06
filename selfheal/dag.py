"""Validated dependency graph of synthetic targets.

`deps` maps each target to the targets it depends on (its upstreams), for example
    {"storage": [], "database": ["storage"], "orchestration": ["database"],
     "inference": ["orchestration"], "consumer": ["orchestration"]}
The graph is refused (DagError with a fixed code) when a name is malformed or reserved, a dependency
is not itself a declared target, a target depends on itself, there is a cycle, or there are more
than MAX_TARGETS targets. The watchdog and the telemetry collector are observers and can never be
targets. Order is deterministic: upstream before downstream, ties by name.
"""
from .model import RESERVED_NAMES, valid_name

MAX_TARGETS = 64


class DagError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class DependencyGraph:
    def __init__(self, deps):
        if not isinstance(deps, dict) or not deps:
            raise DagError("EMPTY_OR_NOT_MAPPING")
        if len(deps) > MAX_TARGETS:
            raise DagError("TOO_MANY_TARGETS")
        clean = {}
        for t, ups in deps.items():
            if not valid_name(t):
                raise DagError("BAD_NAME")
            if t in RESERVED_NAMES:
                raise DagError("RESERVED_NAME")
            if not isinstance(ups, (list, tuple)) or not all(isinstance(u, str) for u in ups):
                raise DagError("BAD_DEPENDENCY_LIST")
            if len(set(ups)) != len(ups):
                raise DagError("DUPLICATE_DEPENDENCY")
            clean[t] = tuple(sorted(ups))
        for t, ups in clean.items():
            for u in ups:
                if u == t:
                    raise DagError("SELF_DEPENDENCY")
                if u not in clean:
                    raise DagError("UNKNOWN_DEPENDENCY")
        self._deps = clean
        self.order = self._topo()

    def _topo(self):
        remaining = {t: set(u) for t, u in self._deps.items()}
        order = []
        while remaining:
            ready = sorted(t for t, u in remaining.items() if not u)
            if not ready:
                raise DagError("CYCLE")
            for t in ready:
                order.append(t)
                del remaining[t]
            for u in remaining.values():
                u.difference_update(ready)
        return tuple(order)

    @property
    def targets(self) -> frozenset:
        return frozenset(self._deps)

    def direct(self, t) -> tuple:
        return self._deps[t]

    def upstream(self, t) -> frozenset:
        seen, stack = set(), list(self._deps[t])
        while stack:
            u = stack.pop()
            if u not in seen:
                seen.add(u)
                stack.extend(self._deps[u])
        return frozenset(seen)

    def as_dict(self) -> dict:
        return {t: list(u) for t, u in sorted(self._deps.items())}


DEFAULT_DEPS = {
    "storage": [],
    "database": ["storage"],
    "orchestration": ["database"],
    "inference": ["orchestration"],
    "consumer": ["orchestration"],
}
