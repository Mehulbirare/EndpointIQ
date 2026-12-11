"""Versioned SQLite schema definitions and migrations."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Callable

from endpointiq.exceptions import StorageError

LATEST_SCHEMA_VERSION = 1


def _migrate_v1(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            url TEXT NOT NULL,
            method TEXT NOT NULL,
            expected_status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS check_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint_name TEXT NOT NULL,
            url TEXT NOT NULL,
            method TEXT NOT NULL,
            expected_status_json TEXT NOT NULL,
            status_code INTEGER,
            health_status TEXT NOT NULL,
            request_duration_ms REAL NOT NULL,
            server_reported_ms REAL,
            total_observed_ms REAL NOT NULL,
            error_type TEXT,
            error_message TEXT,
            validation_errors_json TEXT NOT NULL,
            is_slow INTEGER NOT NULL DEFAULT 0,
            attempts INTEGER NOT NULL DEFAULT 1,
            redirect_count INTEGER NOT NULL DEFAULT 0,
            checked_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_check_results_endpoint_time
            ON check_results (endpoint_name, checked_at DESC);

        CREATE INDEX IF NOT EXISTS idx_check_results_time
            ON check_results (checked_at DESC);

        CREATE TABLE IF NOT EXISTS monitoring_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint_name TEXT NOT NULL,
            event_type TEXT NOT NULL,
            previous_status TEXT,
            new_status TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_monitoring_events_endpoint_time
            ON monitoring_events (endpoint_name, created_at DESC);
        """
    )


_MIGRATIONS: dict[int, Callable[[sqlite3.Connection], None]] = {
    1: _migrate_v1,
}


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Apply pending SQLite migrations and return the resulting schema version."""
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )
        row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()
        current_version = int(row[0]) if row else 0

        for target_version in sorted(_MIGRATIONS):
            if target_version > current_version:
                _MIGRATIONS[target_version](conn)
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?)",
                    (target_version,),
                )
                current_version = target_version
        conn.commit()
        return current_version
    except sqlite3.Error as exc:
        with contextlib.suppress(sqlite3.Error):
            conn.rollback()
        raise StorageError(f"Failed to apply database migrations: {exc}") from exc
