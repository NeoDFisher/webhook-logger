"""
webhook_logger/server/app.py
------------------------------
HTTP server using Python's built-in http.server.

Endpoints:
  POST /<source>              — receive a webhook (github, stripe, generic)
  GET  /events                — query stored events (with filters)
  GET  /events/<id>           — get a single event
  POST /events/<id>/replay    — replay a stored event
  GET  /dashboard             — aggregated statistics
  GET  /health                — liveness check
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from webhook_logger.models import (
    EventQuery,
    ValidationStatus,
    WebhookEvent,
    WebhookSource,
)
from webhook_logger.storage.database import EventStore
from webhook_logger.validators.signatures import (
    validate_generic,
    validate_github,
    validate_stripe,
)

logger = logging.getLogger("webhook_logger.server")


class WebhookConfig:
    """Secrets and settings for signature validation."""

    def __init__(
        self,
        github_secret:   str = "",
        stripe_secret:   str = "",
        generic_secret:  str = "",
        generic_header:  str = "X-Webhook-Signature",
    ) -> None:
        self.github_secret  = github_secret
        self.stripe_secret  = stripe_secret
        self.generic_secret = generic_secret
        self.generic_header = generic_header

    @classmethod
    def from_env(cls) -> "WebhookConfig":
        import os
        return cls(
            github_secret=os.getenv("GITHUB_WEBHOOK_SECRET", ""),
            stripe_secret=os.getenv("STRIPE_WEBHOOK_SECRET", ""),
            generic_secret=os.getenv("GENERIC_WEBHOOK_SECRET", ""),
            generic_header=os.getenv("GENERIC_SIGNATURE_HEADER", "X-Webhook-Signature"),
        )


def _json_response(handler: BaseHTTPRequestHandler, status: int, data: Any) -> None:
    body = json.dumps(data, default=str).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _error(handler: BaseHTTPRequestHandler, status: int, message: str) -> None:
    _json_response(handler, status, {"error": message})


def _detect_event_type(source: WebhookSource, headers: dict, payload: dict) -> str:
    """Extract the event type from the payload or headers."""
    if source == WebhookSource.GITHUB:
        return headers.get("x-github-event", "unknown")
    if source == WebhookSource.STRIPE:
        return payload.get("type", "unknown")
    return payload.get("event", payload.get("type", "generic"))


class WebhookHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the webhook server."""

    # Injected by the server factory
    store:  EventStore   = None  # type: ignore
    config: WebhookConfig = None  # type: ignore

    def log_message(self, format: str, *args) -> None:
        """Override to route access logs through our logger."""
        logger.debug(format % args)

    # ------------------------------------------------------------------
    # Routing
    # ------------------------------------------------------------------

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path   = parsed.path.rstrip("/")
        qs     = parse_qs(parsed.query)

        if path == "/health":
            _json_response(self, 200, {"status": "ok"})

        elif path == "/dashboard":
            self._handle_dashboard()

        elif path == "/events":
            self._handle_list_events(qs)

        elif path.startswith("/events/") and len(path.split("/")) == 3:
            event_id = path.split("/")[2]
            self._handle_get_event(event_id)

        else:
            _error(self, 404, "Not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path   = parsed.path.rstrip("/")

        content_length = int(self.headers.get("Content-Length", 0))
        raw_body       = self.rfile.read(content_length)

        if path in ("/github", "/stripe", "/generic"):
            source_name = path.lstrip("/")
            self._handle_receive(source_name, raw_body)

        elif path.startswith("/events/") and path.endswith("/replay"):
            event_id = path.split("/")[2]
            self._handle_replay(event_id)

        else:
            _error(self, 404, "Not found")

    # ------------------------------------------------------------------
    # Handlers
    # ------------------------------------------------------------------

    def _handle_receive(self, source_name: str, raw_body: bytes) -> None:
        """Receive, validate, and store a webhook event."""
        source  = WebhookSource(source_name)
        headers = {k.lower(): v for k, v in self.headers.items()}

        # Validate signature
        validation = self._validate_signature(source, raw_body, headers)

        # Parse payload
        try:
            payload = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            payload = {"raw": raw_body.decode("utf-8", errors="replace")}

        event_type = _detect_event_type(source, headers, payload)

        event = WebhookEvent(
            id=str(uuid.uuid4()),
            source=source,
            event_type=event_type,
            payload=payload,
            headers=dict(headers),
            validation_status=validation,
            received_at=datetime.now(timezone.utc),
        )

        self.store.save(event)

        logger.info(
            "Webhook received",
            extra={
                "id":         event.id,
                "source":     source.value,
                "event_type": event_type,
                "validation": validation.value,
            },
        )

        _json_response(self, 200, {
            "id":         event.id,
            "received":   True,
            "validation": validation.value,
            "event_type": event_type,
        })

    def _handle_list_events(self, qs: dict) -> None:
        """GET /events — query events with optional filters."""
        from webhook_logger.models import EventQuery, WebhookSource

        source_val = qs.get("source", [None])[0]
        source     = WebhookSource(source_val) if source_val else None

        since_val = qs.get("since", [None])[0]
        since     = datetime.fromisoformat(since_val) if since_val else None

        until_val = qs.get("until", [None])[0]
        until     = datetime.fromisoformat(until_val) if until_val else None

        query = EventQuery(
            source=source,
            event_type=qs.get("type", [None])[0],
            since=since,
            until=until,
            limit=int(qs.get("limit", [50])[0]),
            offset=int(qs.get("offset", [0])[0]),
        )

        events = self.store.query(query)
        _json_response(self, 200, {
            "events": [e.to_dict() for e in events],
            "count":  len(events),
        })

    def _handle_get_event(self, event_id: str) -> None:
        """GET /events/<id> — single event detail."""
        event = self.store.get_by_id(event_id)
        if not event:
            _error(self, 404, f"Event '{event_id}' not found")
            return
        _json_response(self, 200, event.to_dict())

    def _handle_replay(self, event_id: str) -> None:
        """POST /events/<id>/replay — replay a stored event."""
        event = self.store.get_by_id(event_id)
        if not event:
            _error(self, 404, f"Event '{event_id}' not found")
            return

        self.store.mark_replayed(event_id)

        logger.info(
            "Event replayed",
            extra={"id": event_id, "source": event.source.value},
        )

        _json_response(self, 200, {
            "replayed":    True,
            "event_id":    event_id,
            "replay_count": event.replay_count + 1,
            "payload":     event.payload,
        })

    def _handle_dashboard(self) -> None:
        """GET /dashboard — aggregated statistics."""
        stats = self.store.get_stats()
        _json_response(self, 200, {
            "total_events":     stats.total_events,
            "events_by_source": stats.events_by_source,
            "events_by_type":   stats.events_by_type,
            "invalid_events":   stats.invalid_events,
            "replayed_events":  stats.replayed_events,
            "last_received_at": stats.last_received_at,
            "events_last_hour": stats.events_last_hour,
            "events_last_day":  stats.events_last_day,
        })

    def _validate_signature(
        self,
        source:  WebhookSource,
        payload: bytes,
        headers: dict[str, str],
    ) -> ValidationStatus:
        if source == WebhookSource.GITHUB:
            return validate_github(payload, headers, self.config.github_secret)
        if source == WebhookSource.STRIPE:
            return validate_stripe(payload, headers, self.config.stripe_secret)
        return validate_generic(
            payload, headers,
            self.config.generic_secret,
            self.config.generic_header,
        )


def create_server(
    host:   str,
    port:   int,
    store:  EventStore,
    config: WebhookConfig,
) -> HTTPServer:
    """
    Create and configure the webhook HTTP server.

    Injects store and config into the handler class via class attributes
    (the standard pattern for Python's BaseHTTPRequestHandler).
    """
    handler          = type("Handler", (WebhookHandler,), {
        "store":  store,
        "config": config,
    })
    server = HTTPServer((host, port), handler)
    return server
