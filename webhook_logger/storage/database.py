"""
webhook_logger/storage/database.py
------------------------------------
SQLite-backed event storage.

Design decisions:
  - Payload and headers stored as JSON text — SQLite has no native JSON
    column type but JSON functions are available for querying.
  - All queries parameterised — no string interpolation.
  - Schema created on first connection (idempotent).
  - Context manager for connections prevents dangling transactions.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

from webhook_logger.models import (
    DashboardStats,
    EventQuery,
    ValidationStatus,
    WebhookEvent,
    WebhookSource,
)

logger = logging.getLogger("webhook_logger.storage")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id                 TEXT PRIMARY KEY,
    source             TEXT NOT NULL,
    event_type         TEXT NOT NULL,
    payload            TEXT NOT NULL,
    headers            TEXT NOT NULL,
    validation_status  TEXT NOT NULL,
    received_at        TEXT NOT NULL,
    replayed_at        TEXT,
    replay_count       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_events_source      ON events(source);
CREATE INDEX IF NOT EXISTS idx_events_event_type  ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_received_at ON events(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_type ON events(source, event_type);
"""


class EventStore:
    """SQLite-backed store for webhook events."""

    def __init__(self, db_path: Path | str = "webhooks.db") -> None:
        self._db_path = str(db_path)
        self._persistent_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._persistent_conn = self._make_connection()
        self._init_schema()

    def _make_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        if self._persistent_conn is not None:
            try:
                yield self._persistent_conn
                self._persistent_conn.commit()
            except Exception:
                self._persistent_conn.rollback()
                raise
        else:
            conn = self._make_connection()
            conn.execute("PRAGMA journal_mode=WAL")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    # ------------------------------------------------------------------
    # Write operations
    # ------------------------------------------------------------------

    def save(self, event: WebhookEvent) -> None:
        """Persist a new webhook event."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO events
                    (id, source, event_type, payload, headers,
                     validation_status, received_at, replayed_at, replay_count)
                VALUES
                    (:id, :source, :event_type, :payload, :headers,
                     :validation_status, :received_at, :replayed_at, :replay_count)
                """,
                {
                    "id":                event.id,
                    "source":            event.source.value,
                    "event_type":        event.event_type,
                    "payload":           json.dumps(event.payload),
                    "headers":           json.dumps(event.headers),
                    "validation_status": event.validation_status.value,
                    "received_at":       event.received_at.isoformat(),
                    "replayed_at":       event.replayed_at.isoformat() if event.replayed_at else None,
                    "replay_count":      event.replay_count,
                },
            )
        logger.debug(
            "Event saved",
            extra={"id": event.id, "source": event.source.value, "type": event.event_type},
        )

    def mark_replayed(self, event_id: str) -> bool:
        """Increment replay count and set replayed_at timestamp."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE events
                SET replay_count = replay_count + 1,
                    replayed_at  = :replayed_at
                WHERE id = :id
                """,
                {
                    "id":          event_id,
                    "replayed_at": datetime.now(timezone.utc).isoformat(),
                },
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Read operations
    # ------------------------------------------------------------------

    def get_by_id(self, event_id: str) -> WebhookEvent | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM events WHERE id = ?", (event_id,)
            ).fetchone()
        return self._row_to_event(row) if row else None

    def query(self, q: EventQuery) -> list[WebhookEvent]:
        """Filter events by source, type, and date range."""
        conditions: list[str]  = []
        params:     dict       = {}

        if q.source:
            conditions.append("source = :source")
            params["source"] = q.source.value

        if q.event_type:
            conditions.append("event_type = :event_type")
            params["event_type"] = q.event_type

        if q.since:
            conditions.append("received_at >= :since")
            params["since"] = q.since.isoformat()

        if q.until:
            conditions.append("received_at <= :until")
            params["until"] = q.until.isoformat()

        where  = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params["limit"]  = q.limit
        params["offset"] = q.offset

        sql = f"""
            SELECT * FROM events
            {where}
            ORDER BY received_at DESC
            LIMIT :limit OFFSET :offset
        """

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        return [self._row_to_event(r) for r in rows]

    def get_stats(self) -> DashboardStats:
        """Compute aggregated statistics for the dashboard."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

            by_source = {
                row["source"]: row["cnt"]
                for row in conn.execute(
                    "SELECT source, COUNT(*) as cnt FROM events GROUP BY source"
                ).fetchall()
            }

            by_type = {
                row["event_type"]: row["cnt"]
                for row in conn.execute(
                    "SELECT event_type, COUNT(*) as cnt FROM events GROUP BY event_type ORDER BY cnt DESC LIMIT 20"
                ).fetchall()
            }

            invalid = conn.execute(
                "SELECT COUNT(*) FROM events WHERE validation_status = 'invalid'"
            ).fetchone()[0]

            replayed = conn.execute(
                "SELECT COUNT(*) FROM events WHERE replay_count > 0"
            ).fetchone()[0]

            last_row = conn.execute(
                "SELECT received_at FROM events ORDER BY received_at DESC LIMIT 1"
            ).fetchone()

            last_received = (
                datetime.fromisoformat(last_row["received_at"]) if last_row else None
            )

            now = datetime.now(timezone.utc).isoformat()
            hour_ago = datetime.now(timezone.utc).replace(
                minute=0, second=0, microsecond=0
            ).isoformat()

            last_hour = conn.execute(
                "SELECT COUNT(*) FROM events WHERE received_at >= ?",
                (hour_ago,),
            ).fetchone()[0]

            day_ago = datetime.now(timezone.utc).replace(
                hour=0, minute=0, second=0, microsecond=0
            ).isoformat()

            last_day = conn.execute(
                "SELECT COUNT(*) FROM events WHERE received_at >= ?",
                (day_ago,),
            ).fetchone()[0]

        return DashboardStats(
            total_events=total,
            events_by_source=by_source,
            events_by_type=by_type,
            invalid_events=invalid,
            replayed_events=replayed,
            last_received_at=last_received,
            events_last_hour=last_hour,
            events_last_day=last_day,
        )

    # ------------------------------------------------------------------
    # Hydration
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> WebhookEvent:
        return WebhookEvent(
            id=row["id"],
            source=WebhookSource(row["source"]),
            event_type=row["event_type"],
            payload=json.loads(row["payload"]),
            headers=json.loads(row["headers"]),
            validation_status=ValidationStatus(row["validation_status"]),
            received_at=datetime.fromisoformat(row["received_at"]),
            replayed_at=(
                datetime.fromisoformat(row["replayed_at"])
                if row["replayed_at"] else None
            ),
            replay_count=row["replay_count"],
        )
