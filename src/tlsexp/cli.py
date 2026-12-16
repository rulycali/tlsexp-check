"""Command line entry point for the TLS expiry checker."""

from __future__ import annotations

import argparse
import csv
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

from .hosts import HostEntry, HostListError, load_hosts
from .store import Store

DEFAULT_DAYS = 21
EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_USAGE = 2
CSV_FIELDS = ("host", "port", "not_after", "days_left", "status")


def fetch_window(entry: HostEntry, timeout: float = 8.0) -> tuple[float, float]:
    """Return (not_before, not_after) as POSIX timestamps for one host."""
    context = ssl.create_default_context()
    with socket.create_connection((entry.host, entry.port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=entry.host) as tls:
            cert = tls.getpeercert()
    if not cert:
        raise ssl.SSLError("peer sent no certificate")
    not_before = ssl.cert_time_to_seconds(cert["notBefore"])
    not_after = ssl.cert_time_to_seconds(cert["notAfter"])
    return not_before, not_after


def classify(days_left: int, threshold: int) -> str:
    if days_left < 0:
        return "expired"
    if days_left < threshold:
        return "warning"
    return "ok"


def evaluate(
    entry: HostEntry,
    not_before: float,
    not_after: float,
    threshold: int,
    now: datetime | None = None,
) -> dict:
    current = now or datetime.now(timezone.utc)
    days_left = int((not_after - current.timestamp()) // 86400)
    return {
        "host": entry.host,
        "port": entry.port,
        "not_before": datetime.fromtimestamp(not_before, timezone.utc).isoformat(timespec="seconds"),
        "not_after": datetime.fromtimestamp(not_after, timezone.utc).isoformat(timespec="seconds"),
        "days_left": days_left,
        "status": classify(days_left, threshold),
    }


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def render(rows: list[dict]) -> str:
    lines = [f"{'host':<28}{'port':>6}{'days':>7}  status"]
    for row in rows:
        lines.append(f"{row['host']:<28}{row['port']:>6}{row['days_left']:>7}  {row['status']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlsexp", description="Check certificate expiry for a host list."
    )
    parser.add_argument("hosts", type=Path, help="file with one host or host:port per line")
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS, help="fail below this many days")
    parser.add_argument("--db", type=Path, default=Path("tlsexp.sqlite3"), help="SQLite history file")
    parser.add_argument("--timeout", type=float, default=8.0, help="per host socket timeout")
    parser.add_argument("--csv", type=Path, help="write the report to this CSV file")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.days < 0:
        print("tlsexp: --days must not be negative", file=sys.stderr)
        return EXIT_USAGE
    try:
        entries = load_hosts(args.hosts)
    except (OSError, HostListError) as exc:
        print(f"tlsexp: {exc}", file=sys.stderr)
        return EXIT_USAGE
    rows: list[dict] = []
    failures = 0
    with Store(args.db) as store:
        for entry in entries:
            try:
                not_before, not_after = fetch_window(entry, args.timeout)
            except (OSError, ssl.SSLError) as exc:
                failures += 1
                print(f"tlsexp: {entry.key}: {exc}", file=sys.stderr)
                continue
            row = evaluate(entry, not_before, not_after, args.days)
            store.record(row)
            rows.append(row)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(render(rows))
    if args.csv:
        write_csv(args.csv, rows)
    below = any(row["status"] != "ok" for row in rows)
    if failures:
        return EXIT_USAGE
    return EXIT_THRESHOLD if below else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
