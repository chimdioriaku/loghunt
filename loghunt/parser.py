"""Parse OpenSSH events out of Linux auth.log / secure log lines."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

# Classic syslog prefix: "Dec  8 22:14:03 hostname sshd[1234]: message"
SYSLOG_PREFIX = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
# RFC 3339 prefix used by newer rsyslog defaults: "2026-12-08T22:14:03.123456+00:00 host sshd[1234]: ..."
ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)

FAILED = re.compile(
    r"^Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\da-fA-F.:]+) port \d+"
)
ACCEPTED = re.compile(
    r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>[\da-fA-F.:]+) port \d+"
)
INVALID_USER = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[\da-fA-F.:]+)")


@dataclass(frozen=True)
class SSHEvent:
    timestamp: datetime
    host: str
    kind: str  # "failed" | "accepted" | "invalid_user"
    user: str
    ip: str
    method: Optional[str] = None
    invalid_user: bool = False


def _parse_timestamp(raw: str, year: int) -> datetime:
    if "T" in raw:
        return datetime.fromisoformat(raw)
    # Syslog timestamps have no year; collapse double spaces before day numbers.
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: int) -> Optional[SSHEvent]:
    line = line.rstrip("\n")
    prefix = SYSLOG_PREFIX.match(line) or ISO_PREFIX.match(line)
    if not prefix:
        return None
    ts = _parse_timestamp(prefix["ts"], year)
    host, msg = prefix["host"], prefix["msg"]

    if m := FAILED.match(msg):
        return SSHEvent(ts, host, "failed", m["user"], m["ip"], m["method"], bool(m["invalid"]))
    if m := ACCEPTED.match(msg):
        return SSHEvent(ts, host, "accepted", m["user"], m["ip"], m["method"])
    if m := INVALID_USER.match(msg):
        return SSHEvent(ts, host, "invalid_user", m["user"] or "<empty>", m["ip"], None, True)
    return None


def parse_lines(lines: Iterable[str], year: int) -> Iterator[SSHEvent]:
    for line in lines:
        event = parse_line(line, year)
        if event:
            yield event
