"""Command-line entry point: python -m loghunt <logfile>"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta

from . import __version__
from .detector import Detector, DetectorConfig
from .parser import parse_lines

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="loghunt",
        description="Detect SSH brute force, password spraying and suspicious logins in Linux auth logs.",
    )
    p.add_argument("logfile", nargs="?", default="-", help="auth.log / secure file, or - for stdin")
    p.add_argument("--threshold", type=int, default=5, help="failures from one IP that trigger a brute-force alert (default 5)")
    p.add_argument("--window", type=int, default=120, help="time window in seconds (default 120)")
    p.add_argument("--spray-users", type=int, default=5, help="distinct usernames from one IP that trigger a spraying alert (default 5)")
    p.add_argument("--success-after", type=int, default=3, help="failures before a success that trigger a high alert (default 3)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps (they don't include one)")
    p.add_argument("--json", metavar="FILE", help="write alerts as JSON Lines (one alert per line, ready for Splunk)")
    p.add_argument("--quiet", action="store_true", help="only print alerts, no summary")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = DetectorConfig(
        threshold=args.threshold,
        window=timedelta(seconds=args.window),
        spray_users=args.spray_users,
        success_after=args.success_after,
    )

    fh = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    with fh:
        events = list(parse_lines(fh, args.year))

    det = Detector(cfg)
    alerts = sorted(det.run(events), key=lambda a: (SEV_ORDER[a.severity], a.first_seen))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            for a in alerts:
                out.write(json.dumps(a.to_dict()) + "\n")

    for a in alerts:
        print(f"[{a.severity.upper():8}] {a.rule} | src={a.source_ip} | {a.count} | "
              f"users={','.join(a.users[:5])}{'...' if len(a.users) > 5 else ''} | "
              f"{a.first_seen:%Y-%m-%d %H:%M:%S} -> {a.last_seen:%H:%M:%S} | MITRE {','.join(a.mitre)}")

    if not args.quiet:
        print("\n=== Summary ===")
        print(f"SSH events parsed : {len(events)}  "
              f"(failed {det.stats['failed']}, invalid user {det.stats['invalid_user']}, accepted {det.stats['accepted']})")
        print(f"Alerts            : {len(alerts)}")
        print("Top source IPs by failed logins:")
        for ip, n in det.failed_by_ip.most_common(5):
            print(f"  {ip:<40} {n}")
        print("Most targeted usernames:")
        for user, n in det.failed_by_user.most_common(5):
            print(f"  {user:<40} {n}")

    # Non-zero exit when high/critical alerts exist, so it can be used in scripts or cron.
    return 2 if any(a.severity in ("high", "critical") for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
