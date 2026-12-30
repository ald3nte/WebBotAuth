#!/usr/bin/env python3
"""Validate a D1 export SQL dump and print aggregate counts only.

Checks (fail closed, exit 0/1):
- non-empty UTF-8 SQL text containing ``CREATE TABLE`` markers for the
  expected D1 register tables;
- the dump loads into a temporary SQLite database (no network, no existing
  database touched); ``ATTACH``/``DETACH``/``load_extension`` and unexpected
  pragmas are denied by a SQLite authorizer;
- ``PRAGMA integrity_check`` returns ``ok``;
- ``licenses``, ``webhook_events`` and ``license_counters`` exist with their
  required columns;
- prints only aggregate counts (row counts, status histograms, min/max
  ``term_end`` and the ``email_sent_at IS NULL`` count) -- never row contents,
  e-mails, names, certificates, hashes or raw SQLite error text;
- fails closed (nonzero) if the temporary SQLite directory cannot be removed.

Stdlib only (Python 3.8+).
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import sqlite3
import sys
import tempfile

EXPECTED_TABLES: dict[str, set[str]] = {
    "licenses": {
        "id",
        "license_id",
        "paddle_transaction_id",
        "customer_email",
        "tier",
        "issued_at",
        "term_start",
        "term_end",
        "status",
        "email_sent_at",
        "certificate_text",
        "certificate_html",
    },
    "webhook_events": {
        "event_id",
        "event_type",
        "received_at",
        "processed_at",
        "status",
        "error",
    },
    "license_counters": {
        "year",
        "last_number",
    },
}

# Pragmas a wrangler D1 export may legitimately contain. Everything else is
# denied while loading the dump.
ALLOWED_PRAGMAS = frozenset(
    {
        "defer_foreign_keys",
        "foreign_keys",
    }
)


def fail(errors: list[str]) -> int:
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return 1


def create_table_marker_regex(table: str) -> re.Pattern[str]:
    quoted = r'(?:"|`|\[)?' + re.escape(table) + r'(?:"|`|\])?'
    return re.compile(
        r"(?im)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + quoted + r"\s*\("
    )


def safe_label(value: object, max_length: int = 32) -> str:
    """Return a short schema-like label for histograms, or a placeholder."""
    if not isinstance(value, str):
        return "(unrecognized)"
    if 1 <= len(value) <= max_length and re.fullmatch(r"[A-Za-z0-9_.:-]+", value):
        return value
    return "(unrecognized)"


def safe_date(value: object) -> str:
    """Return a date-like aggregate value, or a placeholder."""
    if value is None:
        return "none"
    if isinstance(value, str) and 1 <= len(value) <= 40 and re.fullmatch(
        r"[0-9TtZz:.+\- ]+", value
    ):
        return value
    return "(unrecognized)"


def make_authorizer():
    denied_actions = {
        getattr(sqlite3, "SQLITE_ATTACH", -1),
        getattr(sqlite3, "SQLITE_DETACH", -1),
    }

    def authorizer(action, arg1, arg2, db_name, source):  # noqa: ANN001
        if action in denied_actions:
            return sqlite3.SQLITE_DENY
        if action == getattr(sqlite3, "SQLITE_PRAGMA", -1):
            pragma = (arg1 or "").lower()
            if pragma not in ALLOWED_PRAGMAS:
                return sqlite3.SQLITE_DENY
        if action == getattr(sqlite3, "SQLITE_FUNCTION", -1):
            function_name = (arg2 or "").lower()
            if function_name in {"load_extension", "readfile", "writefile"}:
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    return authorizer


def format_histogram(rows: list[tuple[object, object]]) -> str:
    if not rows:
        return "none"
    parts = []
    for status, count in rows:
        parts.append(f"{safe_label(status)}={int(count)}")
    return ", ".join(parts)


def verify(sql_path: pathlib.Path, min_tables: int) -> int:
    errors: list[str] = []

    if not sql_path.is_file():
        return fail([f"SQL dump file does not exist: {sql_path}"])

    try:
        raw = sql_path.read_bytes()
    except OSError as exc:
        return fail([f"Could not read SQL dump: {exc}"])

    if not raw:
        return fail(["SQL dump is empty."])

    try:
        sql_text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return fail(["SQL dump is not valid UTF-8."])

    if "\x00" in sql_text:
        return fail(["SQL dump contains NUL bytes."])
    if not sql_text.strip():
        return fail(["SQL dump contains only whitespace."])

    for table in EXPECTED_TABLES:
        if not create_table_marker_regex(table).search(sql_text):
            errors.append(f"SQL dump is missing a CREATE TABLE statement for {table!r}.")
    if errors:
        return fail(errors)

    temp_dir = tempfile.mkdtemp(prefix="webbotauth-d1-verify-")
    db_path = os.path.join(temp_dir, "verify.sqlite3")
    connection: sqlite3.Connection | None = None
    try:
        try:
            connection = sqlite3.connect(db_path)
            if hasattr(connection, "set_authorizer"):
                connection.set_authorizer(make_authorizer())
            connection.executescript(sql_text)
            connection.commit()
            if hasattr(connection, "set_authorizer"):
                connection.set_authorizer(None)
        except sqlite3.Error as exc:
            # Never echo sqlite error text: it can contain SQL tokens or row data.
            return fail([f"SQL dump failed to load into temporary SQLite (invalid SQL: {type(exc).__name__})."])

        try:
            integrity_rows = connection.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.Error as exc:
            return fail([f"PRAGMA integrity_check failed: {type(exc).__name__}."])
        integrity_result = (
            integrity_rows[0][0] if len(integrity_rows) == 1 and integrity_rows[0] else None
        )
        if integrity_result != "ok":
            return fail(["SQL dump failed PRAGMA integrity_check."])

        try:
            user_tables = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
        except sqlite3.Error as exc:
            return fail([f"Could not list tables: {type(exc).__name__}."])

        table_set = set(user_tables)
        for table in EXPECTED_TABLES:
            if table not in table_set:
                errors.append(f"Required table {table!r} is missing from the loaded dump.")
        if len(user_tables) < min_tables:
            errors.append(
                f"Expected at least {min_tables} user table(s), found {len(user_tables)}."
            )

        for table, required_columns in EXPECTED_TABLES.items():
            if table not in table_set:
                continue
            try:
                column_rows = connection.execute(
                    f'PRAGMA table_info("{table}")'
                ).fetchall()
            except sqlite3.Error as exc:
                errors.append(f"Could not inspect columns for {table!r}: {type(exc).__name__}.")
                continue
            actual_columns = {row[1] for row in column_rows}
            missing = sorted(required_columns - actual_columns)
            if missing:
                errors.append(f"Table {table!r} is missing required column(s): {', '.join(missing)}.")

        if errors:
            return fail(errors)

        try:
            row_counts = {
                table: int(connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
                for table in EXPECTED_TABLES
            }
            license_histogram = connection.execute(
                "SELECT status, COUNT(*) FROM licenses GROUP BY status ORDER BY status"
            ).fetchall()
            webhook_histogram = connection.execute(
                "SELECT status, COUNT(*) FROM webhook_events GROUP BY status ORDER BY status"
            ).fetchall()
            term_range = connection.execute(
                "SELECT MIN(term_end), MAX(term_end) FROM licenses"
            ).fetchone()
            email_null_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM licenses WHERE email_sent_at IS NULL"
                ).fetchone()[0]
            )
        except sqlite3.Error as exc:
            return fail([f"Could not compute aggregate counts: {type(exc).__name__}."])

        extra_tables = len(user_tables) - len(EXPECTED_TABLES)
        print(
            "SQL dump verified: integrity_check=ok, "
            f"tables={len(user_tables)} (expected={len(EXPECTED_TABLES)}, additional={extra_tables}), "
            "required columns=ok."
        )
        for table in ("licenses", "webhook_events", "license_counters"):
            print(f"{table} rows: {row_counts[table]}")
        print(f"licenses status histogram: {format_histogram(license_histogram)}")
        print(f"webhook_events status histogram: {format_histogram(webhook_histogram)}")
        print(
            "licenses term_end min/max: "
            f"{safe_date(term_range[0] if term_range else None)} / "
            f"{safe_date(term_range[1] if term_range else None)}"
        )
        print(f"licenses email_sent_at IS NULL: {email_null_count}")
        return 0
    finally:
        if connection is not None:
            try:
                connection.close()
            except sqlite3.Error:
                pass
        try:
            if os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
        except OSError:
            pass
        if os.path.exists(temp_dir):
            raise RuntimeError("temporary verification directory cleanup failed")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sql", help="Path to the decrypted D1 export .sql file")
    parser.add_argument(
        "--min-tables",
        type=int,
        default=len(EXPECTED_TABLES),
        help="Minimum number of user tables required (default: 3)",
    )
    args = parser.parse_args(argv)

    if args.min_tables < len(EXPECTED_TABLES):
        return fail(
            [f"--min-tables must be at least {len(EXPECTED_TABLES)} (all expected tables are required)."]
        )

    try:
        return verify(pathlib.Path(args.sql), args.min_tables)
    except Exception as exc:  # noqa: BLE001 - fail closed without printing row data
        return fail([f"Unexpected verification error ({type(exc).__name__})."])


if __name__ == "__main__":
    raise SystemExit(main())
