"""Detection logic: turn parsed SSH events into alerts."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Deque, Dict, Iterable, List

from .parser import SSHEvent


@dataclass
class Alert:
    rule: str
    severity: str  # low | medium | high | critical
    mitre: List[str]
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    users: List[str] = field(default_factory=list)
    description: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d


@dataclass
class DetectorConfig:
    threshold: int = 5            # failures from one IP ...
    window: timedelta = timedelta(minutes=2)   # ... inside this window = brute force
    spray_users: int = 5          # distinct usernames from one IP = password spraying
    success_after: int = 3        # failures before a success = possible compromise


class Detector:
    """Stateful detector. Feed events in time order, then call finish()."""

    def __init__(self, config: DetectorConfig | None = None):
        self.cfg = config or DetectorConfig()
        self.alerts: List[Alert] = []
        self._recent: Dict[str, Deque[SSHEvent]] = defaultdict(deque)
        self._fail_total: Counter = Counter()
        self._users_per_ip: Dict[str, set] = defaultdict(set)
        self._brute_open: Dict[str, Alert] = {}
        self._spray_flagged: set = set()
        self.stats = Counter()
        self.failed_by_ip: Counter = Counter()
        self.failed_by_user: Counter = Counter()

    def feed(self, event: SSHEvent) -> None:
        self.stats[event.kind] += 1
        if event.kind in ("failed", "invalid_user"):
            self._on_failure(event)
        elif event.kind == "accepted":
            self._on_success(event)

    def _on_failure(self, e: SSHEvent) -> None:
        if e.kind == "invalid_user":
            # Count the username for spraying, but the matching "Failed password" line counts the attempt.
            self._users_per_ip[e.ip].add(e.user)
            return

        self.failed_by_ip[e.ip] += 1
        self.failed_by_user[e.user] += 1
        self._fail_total[e.ip] += 1
        self._users_per_ip[e.ip].add(e.user)

        q = self._recent[e.ip]
        q.append(e)
        while q and e.timestamp - q[0].timestamp > self.cfg.window:
            q.popleft()

        open_alert = self._brute_open.get(e.ip)
        if open_alert and e.timestamp - open_alert.last_seen <= self.cfg.window:
            open_alert.last_seen = e.timestamp
            open_alert.count += 1
            if e.user not in open_alert.users:
                open_alert.users.append(e.user)
        elif len(q) >= self.cfg.threshold:
            alert = Alert(
                rule="SSH brute force",
                severity="medium",
                mitre=["T1110.001"],
                source_ip=e.ip,
                first_seen=q[0].timestamp,
                last_seen=e.timestamp,
                count=len(q),
                users=sorted({x.user for x in q}),
                description=f"{len(q)}+ failed SSH logins within {int(self.cfg.window.total_seconds())}s",
            )
            self._brute_open[e.ip] = alert
            self.alerts.append(alert)

        users = self._users_per_ip[e.ip]
        if len(users) >= self.cfg.spray_users and e.ip not in self._spray_flagged:
            self._spray_flagged.add(e.ip)
            self.alerts.append(Alert(
                rule="SSH password spraying / username enumeration",
                severity="medium",
                mitre=["T1110.003"],
                source_ip=e.ip,
                first_seen=e.timestamp,
                last_seen=e.timestamp,
                count=len(users),
                users=sorted(users),
                description=f"{len(users)} distinct usernames tried from one source",
            ))

    def _on_success(self, e: SSHEvent) -> None:
        prior = self._fail_total[e.ip]
        if prior >= self.cfg.success_after:
            self.alerts.append(Alert(
                rule="Successful SSH login after repeated failures",
                severity="high",
                mitre=["T1110", "T1078"],
                source_ip=e.ip,
                first_seen=e.timestamp,
                last_seen=e.timestamp,
                count=prior,
                users=[e.user],
                description=f"Login as '{e.user}' succeeded after {prior} failures from the same IP - possible compromised account",
            ))
            if e.user == "root":
                self.alerts[-1].severity = "critical"

    def run(self, events: Iterable[SSHEvent]) -> List[Alert]:
        for ev in sorted(events, key=lambda x: x.timestamp):
            self.feed(ev)
        return self.alerts
