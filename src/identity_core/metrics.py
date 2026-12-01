"""Minimal thread-safe metrics registry with Prometheus text exposition."""

from __future__ import annotations

import threading
from collections import defaultdict

_BUCKETS = (0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


def _lbl(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{str(v).replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"' for k, v in sorted(labels.items()))
    return "{" + inner + "}"


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple], float] = defaultdict(float)
        self._gauges: dict[tuple[str, tuple], float] = {}
        self._hist: dict[tuple[str, tuple], list[float]] = {}
        self._help: dict[str, str] = {}

    def describe(self, name: str, text: str) -> None:
        self._help[name] = text

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        with self._lock:
            self._counters[(name, tuple(sorted(labels.items())))] += value

    def set(self, name: str, value: float, **labels: str) -> None:
        with self._lock:
            self._gauges[(name, tuple(sorted(labels.items())))] = value

    def observe(self, name: str, value: float, **labels: str) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            h = self._hist.setdefault(key, [0.0] * (len(_BUCKETS) + 2))
            for i, b in enumerate(_BUCKETS):
                if value <= b:
                    h[i] += 1
            h[-2] += 1  # count (+Inf bucket)
            h[-1] += value  # sum

    def get(self, name: str, **labels: str) -> float:
        with self._lock:
            return self._counters.get((name, tuple(sorted(labels.items()))), 0.0)

    def render(self) -> str:
        out: list[str] = []
        with self._lock:
            names = sorted({n for n, _ in self._counters} | {n for n, _ in self._gauges} | {n for n, _ in self._hist})
            for n in names:
                if n in self._help:
                    out.append(f"# HELP {n} {self._help[n]}")
                kinds = (
                    "counter" if any(k[0] == n for k in self._counters)
                    else "gauge" if any(k[0] == n for k in self._gauges) else "histogram"
                )
                out.append(f"# TYPE {n} {kinds}")
                for (name, lab), v in sorted(self._counters.items()):
                    if name == n:
                        out.append(f"{n}{_lbl(dict(lab))} {v:g}")
                for (name, lab), v in sorted(self._gauges.items()):
                    if name == n:
                        out.append(f"{n}{_lbl(dict(lab))} {v:g}")
                for (name, lab), h in sorted(self._hist.items()):
                    if name == n:
                        base = dict(lab)
                        for i, b in enumerate(_BUCKETS):
                            out.append(f"{n}_bucket{_lbl({**base, 'le': repr(b)})} {h[i]:g}")
                        out.append(f"{n}_bucket{_lbl({**base, 'le': '+Inf'})} {h[-2]:g}")
                        out.append(f"{n}_count{_lbl(base)} {h[-2]:g}")
                        out.append(f"{n}_sum{_lbl(base)} {h[-1]:.9g}")
        return "\n".join(out) + "\n"
