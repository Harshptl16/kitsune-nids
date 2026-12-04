"""Turn per-packet scores into alerts, with debounce (owner: Vrajkumar).

A single high score is often noise. An alert fires when at least `k` of the
last `n` scored packets exceed the threshold. While that condition stays true
the incident stays open (no duplicate alerts); it closes once the window
falls back below k for `hold` seconds, and the next burst opens a new alert.
With hold=0 an alert closes the moment the window drops below k.

    alerter = Alerter(threshold, k=5, n=50)
    for result in detector results:
        alert = alerter.update(result.packet, result.score)
        if alert: print(alert)

Each alert records the first and peak packet of the burst and which source
hosts sent the most over-threshold packets, so the dashboard can name the
likely attacker.
"""

from __future__ import annotations

import time
from collections import Counter, deque
from dataclasses import dataclass, field

from nids.capture import Packet

from .threshold import Threshold


@dataclass
class Alert:
    start_ts: float
    peak_ts: float
    peak_score: float
    threshold: float
    top_sources: list[tuple[str, int]]        # (src_ip, over-threshold packets), most first
    top_source_macs: list[tuple[str, int]]
    packets_over: int = 0
    end_ts: float | None = None               # set when the incident closes
    id: int = 0

    def top_source(self) -> str:
        """The address that sent the most over-threshold packets: the likely attacker."""
        return self.top_sources[0][0] if self.top_sources else "unknown"

    def summary(self) -> str:
        who = ", ".join(f"{ip} ({n})" for ip, n in self.top_sources[:3]) or "unknown"
        when = time.strftime("%H:%M:%S", time.localtime(self.start_ts))
        return (f"ALERT #{self.id} at {when}: likely source {self.top_source()}; "
                f"peak score {self.peak_score:.3g} (threshold {self.threshold:.3g}); sources: {who}")

    def update_line(self) -> str:
        n = self.top_sources[0][1] if self.top_sources else 0
        return (f"  ... #{self.id} still open: likely source {self.top_source()} "
                f"({n} packets over, peak {self.peak_score:.3g})")

    def closed_line(self) -> str:
        lasted = (self.end_ts or self.start_ts) - self.start_ts
        return (f"ENDED #{self.id} after {lasted:.1f}s: likely source {self.top_source()}, "
                f"{self.packets_over} packets over, peak {self.peak_score:.3g}")


@dataclass
class Alerter:
    threshold: Threshold
    k: int = 5
    n: int = 50
    hold: float = 0.0                         # seconds of quiet (packet time) before an open alert closes
    _quiet_since: float | None = field(default=None, init=False)
    _window: deque = field(default_factory=deque, init=False)
    _over_in_window: int = field(default=0, init=False)
    _open: Alert | None = field(default=None, init=False)
    _src: Counter = field(default_factory=Counter, init=False)
    _mac: Counter = field(default_factory=Counter, init=False)
    alerts: list[Alert] = field(default_factory=list, init=False)

    def __post_init__(self):
        if not 1 <= self.k <= self.n:
            raise ValueError("need 1 <= k <= n")

    def update(self, pkt: Packet, score: float) -> Alert | None:
        """Feed one scored packet. Returns an Alert only when a new incident opens."""
        over = self.threshold.is_anomalous(score)
        self._window.append(over)
        self._over_in_window += over
        if len(self._window) > self.n:
            self._over_in_window -= self._window.popleft()

        if over:
            self._src[pkt.src_ip] += 1
            self._mac[pkt.src_mac] += 1

        firing = self._over_in_window >= self.k
        if firing:
            self._quiet_since = None
        if firing and self._open is None:
            self._open = Alert(start_ts=pkt.ts, peak_ts=pkt.ts, peak_score=score,
                               threshold=self.threshold.value, top_sources=[], top_source_macs=[],
                               id=len(self.alerts) + 1)
            self.alerts.append(self._open)
            self._refresh(self._open)
            return self._open
        if self._open is not None:
            if over:
                if score > self._open.peak_score:
                    self._open.peak_score, self._open.peak_ts = score, pkt.ts
                self._refresh(self._open)
            if not firing:
                if self._quiet_since is None:
                    self._quiet_since = pkt.ts
                if pkt.ts - self._quiet_since < self.hold:
                    return None
                self._open.end_ts = self._quiet_since
                self._quiet_since = None
                self._open = None
                self._src.clear()
                self._mac.clear()
        elif self._over_in_window == 0:
            self._src.clear()
            self._mac.clear()
        return None

    def _refresh(self, alert: Alert) -> None:
        alert.top_sources = self._src.most_common(5)
        alert.top_source_macs = self._mac.most_common(5)
        alert.packets_over = sum(self._src.values())

    @property
    def open_alert(self) -> Alert | None:
        return self._open
