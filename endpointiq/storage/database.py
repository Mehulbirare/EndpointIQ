"""Thread-safe SQLite database connection manager for EndpointIQ."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from endpointiq.exceptions import StorageError
from endpointiq.storage.migrations import apply_migrations


class SQLiteDatabase:
    """Thread-safe wrapper around SQLite with schema migrations and clean resource disposal."""

    def __init__(self, db_path: str | Path = "./endpointiq.db") -> None:
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:"
        self._lock = threading.RLock()
        self._closed = False

        if not self._is_memory:
            path_obj = Path(self._raw_path)
            if path_obj.parent and not path_obj.parent.exists():
                path_obj.parent.mkdir(parents=True, exist_ok=True)

        self._conn = self._open_connection()
        with self._lock:
            apply_migrations(self._conn)

    def _open_connection(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(
                self._raw_path,
                timeout=30.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            if not self._is_memory:
                conn.execute("PRAGMA journal_mode = WAL")
            return conn
        except sqlite3.Error as exc:
            raise StorageError(f"Unable to open SQLite database '{self._raw_path}': {exc}") from exc

    @property
    def path(self) -> str:
        """Return configured SQLite database path."""
        return self._raw_path

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Provide a thread-safe, auto-committed/rolled-back SQLite transaction."""
        with self._lock:
            if self._closed:
                raise StorageError("Database connection is closed.")
            try:
                yield self._conn
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise StorageError(f"Database operation failed: {exc}") from exc

    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        """Execute a parameterized write statement inside a transaction."""
        with self.transaction() as conn:
            return conn.execute(sql, params)

    def executemany(self, sql: str, seq_of_params: Sequence[Sequence[Any]]) -> sqlite3.Cursor:
        """Execute a parameterized batch write inside a single transaction."""
        with self.transaction() as conn:
            return conn.executemany(sql, seq_of_params)

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        """Execute a parameterized SELECT query and return all rows."""
        with self._lock:
            if self._closed:
                raise StorageError("Database connection is closed.")
            try:
                cursor = self._conn.execute(sql, params)
                return list(cursor.fetchall())
            except sqlite3.Error as exc:
                raise StorageError(f"Database query failed: {exc}") from exc

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        """Execute a parameterized SELECT query and return a single row or None."""
        with self._lock:
            if self._closed:
                raise StorageError("Database connection is closed.")
            try:
                cursor = self._conn.execute(sql, params)
                return cursor.fetchone()
            except sqlite3.Error as exc:
                raise StorageError(f"Database query failed: {exc}") from exc

    def close(self) -> None:
        """Close the underlying SQLite connection deterministically."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> SQLiteDatabase:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()
