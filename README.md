# LogHunt

A lightweight Python tool that hunts through Linux SSH authentication logs for brute-force attacks, password spraying and suspicious successful logins. It is the kind of first-pass triage a SOC analyst does on a Linux host, turned into a repeatable script.

No dependencies beyond the Python 3.9+ standard library.

## What it detects

| Rule | Logic (defaults) | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| SSH brute force | 5+ failed logins from one IP within 120 s | Medium | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| Password spraying / username enumeration | 5+ different usernames tried from one IP | Medium | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| Successful login after repeated failures | A login succeeds from an IP that already failed 3+ times | High (Critical if `root`) | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |

The last rule is the one that matters most: failed attempts are noise on any internet-facing server, but a success after a burst of failures means an attacker may now be inside.

## Usage

```bash
git clone https://github.com/chimdioriaku/loghunt.git
cd loghunt

# Run against the included sample log
python3 -m loghunt samples/auth.log --year 2026

# Run against a real host (needs read access to the log)
sudo python3 -m loghunt /var/log/auth.log          # Debian / Ubuntu
sudo python3 -m loghunt /var/log/secure            # RHEL / CentOS

# Pipe from journald on systemd hosts
journalctl -u ssh --no-pager -o short | python3 -m loghunt -

# Export alerts as JSON Lines for Splunk
python3 -m loghunt samples/auth.log --year 2026 --json alerts.jsonl
```

Tune the thresholds with `--threshold`, `--window`, `--spray-users` and `--success-after`. Run `python3 -m loghunt -h` for the full list.

The exit code is `2` when any high or critical alert fires and `0` otherwise, so LogHunt can run from cron or a CI job and trigger a notification.

## Example output

```
[HIGH    ] Successful SSH login after repeated failures | src=192.0.2.77 | 8 | users=devops | 2026-12-06 21:51:46 -> 21:51:46 | MITRE T1110,T1078
[MEDIUM  ] SSH brute force | src=203.0.113.45 | 25 | users=root | 2026-12-06 21:30:00 -> 21:30:53 | MITRE T1110.001
[MEDIUM  ] SSH brute force | src=198.51.100.23 | 8 | users=admin,oracle,postgres,test,ubuntu... | 2026-12-06 21:35:56 -> 21:36:25 | MITRE T1110.001
[MEDIUM  ] SSH password spraying / username enumeration | src=198.51.100.23 | 5 | users=admin,oracle,postgres,test,ubuntu | 2026-12-06 21:36:10 -> 21:36:10 | MITRE T1110.003
[MEDIUM  ] SSH brute force | src=192.0.2.77 | 8 | users=devops | 2026-12-06 21:51:30 -> 21:51:44 | MITRE T1110.001

=== Summary ===
SSH events parsed : 55  (failed 42, invalid user 8, accepted 5)
Alerts            : 5
Top source IPs by failed logins:
  203.0.113.45                             25
  ...
```

## Sending alerts to Splunk

Each line of the `--json` file is one alert. In Splunk, add the file as a monitored input with sourcetype `_json`, then:

```spl
sourcetype=_json rule=*
| stats count by severity, rule, source_ip
| sort - count
```

## How it works

1. **`parser.py`** reads each line with regular expressions for the OpenSSH messages that matter (`Failed password`, `Accepted ...`, `Invalid user`). It handles both classic syslog and RFC 3339 timestamps, and IPv4 and IPv6 addresses.
2. **`detector.py`** keeps a sliding time window of failures per source IP, a set of usernames per IP, and a running failure count. Events are processed in time order.
3. **`cli.py`** prints alerts sorted by severity, a summary of top attacking IPs and targeted accounts, and optionally writes JSON.

## Tests

```bash
pip install pytest
pytest -q
```

## Next steps

- GeoIP and threat-intel lookup (AbuseIPDB) for source IPs
- Watch mode that tails the log live
- Output in Wazuh / Sigma rule format

## Notes

The sample log uses the IP ranges reserved for documentation (RFC 5737), not real addresses. Only run LogHunt on systems you own or are authorised to monitor.

## License

MIT
