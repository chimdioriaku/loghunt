from datetime import timedelta
from pathlib import Path

from loghunt.detector import Detector, DetectorConfig
from loghunt.parser import parse_line, parse_lines

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


def test_parse_failed_invalid_user():
    e = parse_line("Dec  6 21:30:00 srv sshd[111]: Failed password for invalid user admin from 198.51.100.23 port 4444 ssh2", 2026)
    assert e.kind == "failed" and e.user == "admin" and e.invalid_user and e.ip == "198.51.100.23"


def test_parse_accepted_publickey():
    e = parse_line("Dec 16 09:01:02 srv sshd[222]: Accepted publickey for chimdi from 192.168.56.10 port 5000 ssh2: ED25519 SHA256:x", 2026)
    assert e.kind == "accepted" and e.method == "publickey" and e.timestamp.day == 16


def test_parse_iso_timestamp_and_ipv6():
    e = parse_line("2026-12-06T21:30:00.123+00:00 srv sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2", 2026)
    assert e.ip == "2001:db8::1" and e.user == "root"


def test_ignores_non_ssh_lines():
    assert parse_line("Dec  6 21:30:00 srv CRON[9]: pam_unix(cron:session): session opened", 2026) is None


def _lines(n, ip="203.0.113.9", user="root", gap=2):
    return [f"Dec  6 21:00:{i * gap:02d} srv sshd[1]: Failed password for {user} from {ip} port 1 ssh2" for i in range(n)]


def test_brute_force_triggers_at_threshold():
    alerts = Detector(DetectorConfig(threshold=5)).run(parse_lines(_lines(5), 2026))
    assert [a.rule for a in alerts] == ["SSH brute force"]


def test_below_threshold_no_alert():
    assert Detector(DetectorConfig(threshold=5)).run(parse_lines(_lines(4), 2026)) == []


def test_slow_attempts_outside_window_no_alert():
    cfg = DetectorConfig(threshold=5, window=timedelta(seconds=5))
    assert Detector(cfg).run(parse_lines(_lines(6, gap=9), 2026)) == []


def test_success_after_failures_is_high():
    lines = _lines(4, user="devops") + ["Dec  6 21:01:00 srv sshd[1]: Accepted password for devops from 203.0.113.9 port 1 ssh2"]
    alerts = Detector().run(parse_lines(lines, 2026))
    hits = [a for a in alerts if a.rule.startswith("Successful")]
    assert len(hits) == 1 and hits[0].severity == "high"


def test_root_success_is_critical():
    lines = _lines(4) + ["Dec  6 21:01:00 srv sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2"]
    alerts = Detector().run(parse_lines(lines, 2026))
    assert any(a.severity == "critical" for a in alerts)


def test_sample_log_end_to_end():
    with open(SAMPLE) as fh:
        alerts = Detector().run(parse_lines(fh, 2026))
    rules = {a.rule for a in alerts}
    assert "SSH brute force" in rules
    assert "SSH password spraying / username enumeration" in rules
    assert "Successful SSH login after repeated failures" in rules
    # The admin's single typo then correct login must not alert.
    assert not any(a.source_ip == "192.168.56.10" for a in alerts)
