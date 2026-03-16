"""
webhook_logger/models.py
-------------------------
Domain models for webhook events.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class WebhookSource(str, Enum):
    GITHUB  = "github"
    STRIPE  = "stripe"
    GENERIC = "generic"


class ValidationStatus(str, Enum):
    VALID   = "valid"
    INVALID = "invalid"
    SKIPPED = "skipped"   # no secret configured — signature check skipped


@dataclass
class WebhookEvent:
    """A single received and stored webhook event."""
    id:                str
    source:            WebhookSource
    event_type:        str                   # e.g. "push", "payment_intent.succeeded"
    payload:           dict[str, Any]
    headers:           dict[str, str]
    validation_status: ValidationStatus
    received_at:       datetime
    replayed_at:       datetime | None = None
    replay_count:      int            = 0

    def to_dict(self) -> dict:
        return {
            "id":                self.id,
            "source":            self.source.value,
            "event_type":        self.event_type,
            "payload":           self.payload,
            "headers":           self.headers,
            "validation_status": self.validation_status.value,
            "received_at":       self.received_at.isoformat(),
            "replayed_at":       self.replayed_at.isoformat() if self.replayed_at else None,
            "replay_count":      self.replay_count,
        }


@dataclass
class EventQuery:
    """Parameters for filtering stored events."""
    source:     WebhookSource | None = None
    event_type: str | None           = None
    since:      datetime | None      = None
    until:      datetime | None      = None
    limit:      int                  = 50
    offset:     int                  = 0


@dataclass
class DashboardStats:
    """Aggregated stats for the dashboard endpoint."""
    total_events:      int
    events_by_source:  dict[str, int]
    events_by_type:    dict[str, int]
    invalid_events:    int
    replayed_events:   int
    last_received_at:  datetime | None
    events_last_hour:  int
    events_last_day:   int
