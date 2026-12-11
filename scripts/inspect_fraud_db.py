#!/usr/bin/env python3
"""
Offline, privacy-redacted forensic inspector and blackhole verifier for Xiaomi/HyperOS
fraud_detection_data.db SQLite databases.

Strictly aggregates counts, sequence counters, earliest/latest UTC timestamps, retention
spans, and SQLite RAISE(IGNORE) trigger coverage without ever querying or printing PII fields
(such as tel_number_md5, pkg_name, app_name, md5, source, or tel_location).

Usage:
  python inspect_fraud_db.py <db_path>
  python inspect_fraud_db.py <db_path> --json
  python inspect_fraud_db.py <db_path> --verify-blackhole
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

EXPECTED_TABLES_TS: dict[str, str] = {
    "install_app": "install_finish_time",
    "fraud_url": "access_time",
    "voip_record": "voip_record_start_time",
    "fraud_phone": "call_start_time",
    "airplane_mode": "airplane_mode_change_time",
    "call_forwarding": "timestamp",
    "screen_share": "screen_share_start_time",
    "screenshot": "screenshort_time",
}


def validate_identifier(name: str) -> str:
    """Validate SQL identifier against strict allowlist to prevent injection."""
    if not IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQLite identifier encountered: {name!r}")
    return name


def normalize_epoch_seconds(value: int | float | None) -> float | None:
    """Convert millisecond or second Unix epoch value into seconds."""
    if value is None:
        return None
    num = float(value)
    if num <= 0:
        return None
    if num > 1e11:
        return num / 1000.0
    return num


def format_utc(ts_sec: float | None) -> str | None:
    """Format Unix epoch seconds as an ISO-8601 UTC string."""
    if ts_sec is None:
        return None
    return datetime.fromtimestamp(ts_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _detect_timestamp_column(cursor: sqlite3.Cursor, table: str) -> str | None:
    validate_identifier(table)
    cols = [row[1] for row in cursor.execute(f'PRAGMA table_info("{table}")').fetchall()]
    preferred = EXPECTED_TABLES_TS.get(table)
    if preferred and preferred in cols:
        return preferred
    for col in cols:
        if col == "timestamp" or col.endswith("_time"):
            return col
    return None


def inspect_database(db_path: Path | str) -> dict[str, Any]:
    """Inspect a SQLite fraud_detection_data.db file read-only without reading PII columns."""
    path = Path(db_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Database file not found: {path}")

    ro_uri = f"{path.as_uri()}?mode=ro"
    conn = sqlite3.connect(ro_uri, uri=True)
    try:
        cur = conn.cursor()
        user_version = cur.execute("PRAGMA user_version").fetchone()[0]

        all_tables = [
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' AND name != 'android_metadata' "
                "ORDER BY name"
            ).fetchall()
        ]
        for t in all_tables:
            validate_identifier(t)

        has_seq_table = (
            cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
            ).fetchone()
            is not None
        )
        seq_map: dict[str, int] = {}
        if has_seq_table:
            for name, seq in cur.execute("SELECT name, seq FROM sqlite_sequence").fetchall():
                seq_map[str(name)] = int(seq or 0)

        triggers_raw = cur.execute(
            "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger' ORDER BY name"
        ).fetchall()
        trigger_flags: dict[str, dict[str, bool]] = {}
        trigger_names: list[str] = []
        for trig_name, tbl_name, trig_sql in triggers_raw:
            trigger_names.append(str(trig_name))
            sql_text = trig_sql or ""
            entry = trigger_flags.setdefault(
                str(tbl_name),
                {"before_insert_ignore": False, "before_update_ignore": False},
            )
            has_ignore = bool(re.search(r"RAISE\s*\(\s*IGNORE\s*\)", sql_text, re.IGNORECASE))
            if has_ignore and re.search(r"\bBEFORE\s+INSERT\b", sql_text, re.IGNORECASE):
                entry["before_insert_ignore"] = True
            if has_ignore and re.search(r"\bBEFORE\s+UPDATE\b", sql_text, re.IGNORECASE):
                entry["before_update_ignore"] = True

        table_reports: dict[str, dict[str, Any]] = {}
        total_rows = 0
        for table in all_tables:
            row_count = int(cur.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
            total_rows += row_count
            ts_col = _detect_timestamp_column(cur, table)
            earliest_sec: float | None = None
            latest_sec: float | None = None
            if ts_col is not None and row_count > 0:
                validate_identifier(ts_col)
                min_raw, max_raw = cur.execute(
                    f'SELECT MIN("{ts_col}"), MAX("{ts_col}") FROM "{table}"'
                ).fetchone()
                earliest_sec = normalize_epoch_seconds(min_raw)
                latest_sec = normalize_epoch_seconds(max_raw)

            span_hours: float | None = None
            if earliest_sec is not None and latest_sec is not None:
                span_hours = round(max(0.0, (latest_sec - earliest_sec) / 3600.0), 2)

            flags = trigger_flags.get(
                table, {"before_insert_ignore": False, "before_update_ignore": False}
            )
            table_reports[table] = {
                "row_count": row_count,
                "sqlite_sequence": seq_map.get(table, 0),
                "earliest_utc": format_utc(earliest_sec),
                "latest_utc": format_utc(latest_sec),
                "retention_span_hours": span_hours,
                "exceeds_72h": bool(span_hours is not None and span_hours > 72.0),
                "before_insert_ignore": flags["before_insert_ignore"],
                "before_update_ignore": flags["before_update_ignore"],
            }

        missing_expected = [t for t in EXPECTED_TABLES_TS if t not in table_reports]
        extra_tables = [t for t in all_tables if t not in EXPECTED_TABLES_TS]
        non_zero_sequences = {k: v for k, v in seq_map.items() if v != 0}

        blackhole_failures: list[str] = []
        if missing_expected:
            blackhole_failures.append(f"Missing expected tables: {', '.join(missing_expected)}")
        if total_rows != 0:
            blackhole_failures.append(f"Database contains {total_rows} total rows (expected 0)")
        if non_zero_sequences:
            blackhole_failures.append(f"Non-zero sqlite_sequence entries: {non_zero_sequences}")
        for table in EXPECTED_TABLES_TS:
            rep = table_reports.get(table)
            if not rep:
                continue
            if not rep["before_insert_ignore"]:
                blackhole_failures.append(f"Table {table} missing BEFORE INSERT RAISE(IGNORE) trigger")
            if not rep["before_update_ignore"]:
                blackhole_failures.append(f"Table {table} missing BEFORE UPDATE RAISE(IGNORE) trigger")
        if len(trigger_names) < 2 * len(EXPECTED_TABLES_TS):
            blackhole_failures.append(
                f"Expected at least {2 * len(EXPECTED_TABLES_TS)} triggers, found {len(trigger_names)}"
            )

        return {
            "file_size_bytes": os.path.getsize(path),
            "user_version": int(user_version),
            "total_rows": total_rows,
            "trigger_count": len(trigger_names),
            "missing_expected_tables": missing_expected,
            "extra_tables": extra_tables,
            "sqlite_sequence": seq_map,
            "tables": table_reports,
            "blackhole_verified": len(blackhole_failures) == 0,
            "blackhole_failures": blackhole_failures,
        }
    finally:
        conn.close()


def format_text_report(report: dict[str, Any], label: str) -> str:
    """Format forensic report as concise, redacted plain text."""
    lines = [
        f"=== Privacy-Redacted DB Report: {label} ===",
        f"Size (bytes)      : {report['file_size_bytes']}",
        f"PRAGMA user_version: {report['user_version']}",
        f"Total Rows        : {report['total_rows']}",
        f"Active Triggers   : {report['trigger_count']}",
        f"Blackhole Status  : {'PASS' if report['blackhole_verified'] else 'FAIL'}",
        "",
        "Table                Rows  Seq    Earliest UTC          Latest UTC            Span(h)  >72h   Triggers(I/U)",
        "-" * 106,
    ]
    for table, info in report["tables"].items():
        trig_str = (
            f"{'Y' if info['before_insert_ignore'] else 'N'}/"
            f"{'Y' if info['before_update_ignore'] else 'N'}"
        )
        span_str = f"{info['retention_span_hours']:.2f}" if info["retention_span_hours"] is not None else "-"
        lines.append(
            f"{table:<20} {info['row_count']:>4}  {info['sqlite_sequence']:>4}   "
            f"{(info['earliest_utc'] or '-'):<20}  {(info['latest_utc'] or '-'):<20}  "
            f"{span_str:>7}  {str(info['exceeds_72h']):<5}  {trig_str}"
        )
    if report["blackhole_failures"]:
        lines.append("")
        lines.append("Blackhole Verification Failures:")
        for reason in report["blackhole_failures"]:
            lines.append(f"  - {reason}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("db_path", type=Path, help="Path to local copy of fraud_detection_data.db")
    parser.add_argument("--json", action="store_true", help="Output redacted report as JSON")
    parser.add_argument(
        "--verify-blackhole",
        action="store_true",
        help="Exit non-zero unless DB has 0 rows, empty sequence, and all 16 RAISE(IGNORE) triggers",
    )
    args = parser.parse_args(argv)

    try:
        report = inspect_database(args.db_path)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(format_text_report(report, args.db_path.name))

    if args.verify_blackhole and not report["blackhole_verified"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
