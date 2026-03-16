"""
tests/test_webhook_logger.py
------------------------------
Tests for validators, storage, and server endpoints.
All tests use in-memory SQLite (:memory:) — no files created.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from webhook_logger.models import (
    EventQuery, ValidationStatus, WebhookEvent, WebhookSource
)
from webhook_logger.storage.database import EventStore
from webhook_logger.validators.signatures import (
    validate_generic, validate_github, validate_stripe
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def store():
    return EventStore(":memory:")


def make_event(**kwargs) -> WebhookEvent:
    defaults = {
        "id":                str(uuid.uuid4()),
        "source":            WebhookSource.GITHUB,
        "event_type":        "push",
        "payload":           {"ref": "refs/heads/main"},
        "headers":           {"x-github-event": "push"},
        "validation_status": ValidationStatus.VALID,
        "received_at":       datetime.now(timezone.utc),
    }
    defaults.update(kwargs)
    return WebhookEvent(**defaults)


# ---------------------------------------------------------------------------
# Signature validator tests
# ---------------------------------------------------------------------------

class TestGitHubValidator:
    def _make_sig(self, secret: str, payload: bytes) -> str:
        digest = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    def test_valid_signature(self):
        payload = b'{"action": "opened"}'
        secret  = "my-secret"
        headers = {"x-hub-signature-256": self._make_sig(secret, payload)}
        result  = validate_github(payload, headers, secret)
        assert result == ValidationStatus.VALID

    def test_invalid_signature(self):
        payload = b'{"action": "opened"}'
        headers = {"x-hub-signature-256": "sha256=wrongsig"}
        result  = validate_github(payload, headers, "my-secret")
        assert result == ValidationStatus.INVALID

    def test_missing_header_is_invalid(self):
        result = validate_github(b"payload", {}, "my-secret")
        assert result == ValidationStatus.INVALID

    def test_no_secret_is_skipped(self):
        result = validate_github(b"payload", {}, "")
        assert result == ValidationStatus.SKIPPED


class TestStripeValidator:
    def _make_sig(self, secret: str, payload: bytes, timestamp: int) -> str:
        signed  = f"{timestamp}.".encode() + payload
        digest  = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
        return f"t={timestamp},v1={digest}"

    def test_valid_signature(self):
        payload   = b'{"type": "payment_intent.succeeded"}'
        secret    = "whsec_test"
        timestamp = int(time.time())
        headers   = {"stripe-signature": self._make_sig(secret, payload, timestamp)}
        result    = validate_stripe(payload, headers, secret)
        assert result == ValidationStatus.VALID

    def test_stale_timestamp_is_invalid(self):
        payload   = b'{"type": "charge.succeeded"}'
        secret    = "whsec_test"
        old_time  = int(time.time()) - 400  # older than 300s tolerance
        headers   = {"stripe-signature": self._make_sig(secret, payload, old_time)}
        result    = validate_stripe(payload, headers, secret, tolerance=300)
        assert result == ValidationStatus.INVALID

    def test_missing_header_is_invalid(self):
        result = validate_stripe(b"payload", {}, "whsec_test")
        assert result == ValidationStatus.INVALID

    def test_no_secret_is_skipped(self):
        result = validate_stripe(b"payload", {}, "")
        assert result == ValidationStatus.SKIPPED


class TestGenericValidator:
    def _make_sig(self, secret: str, payload: bytes) -> str:
        return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

    def test_valid_signature(self):
        payload = b'{"event": "test"}'
        secret  = "generic-secret"
        headers = {"x-webhook-signature": self._make_sig(secret, payload)}
        result  = validate_generic(payload, headers, secret)
        assert result == ValidationStatus.VALID

    def test_invalid_signature(self):
        headers = {"x-webhook-signature": "badsig"}
        result  = validate_generic(b"payload", headers, "secret")
        assert result == ValidationStatus.INVALID

    def test_no_secret_is_skipped(self):
        result = validate_generic(b"payload", {}, "")
        assert result == ValidationStatus.SKIPPED

    def test_custom_header_name(self):
        payload = b"data"
        secret  = "sec"
        sig     = self._make_sig(secret, payload)
        headers = {"x-my-sig": sig}
        result  = validate_generic(payload, headers, secret, header_name="X-My-Sig")
        assert result == ValidationStatus.VALID


# ---------------------------------------------------------------------------
# Storage tests
# ---------------------------------------------------------------------------

class TestEventStore:
    def test_save_and_retrieve_by_id(self, store):
        event = make_event()
        store.save(event)
        found = store.get_by_id(event.id)
        assert found is not None
        assert found.id         == event.id
        assert found.event_type == event.event_type

    def test_payload_roundtrip(self, store):
        event = make_event(payload={"key": "value", "nested": {"a": 1}})
        store.save(event)
        found = store.get_by_id(event.id)
        assert found.payload == {"key": "value", "nested": {"a": 1}}

    def test_query_by_source(self, store):
        store.save(make_event(source=WebhookSource.GITHUB))
        store.save(make_event(source=WebhookSource.STRIPE))
        store.save(make_event(source=WebhookSource.GITHUB))

        results = store.query(EventQuery(source=WebhookSource.GITHUB))
        assert len(results) == 2
        assert all(r.source == WebhookSource.GITHUB for r in results)

    def test_query_by_event_type(self, store):
        store.save(make_event(event_type="push"))
        store.save(make_event(event_type="push"))
        store.save(make_event(event_type="pull_request"))

        results = store.query(EventQuery(event_type="push"))
        assert len(results) == 2

    def test_query_limit(self, store):
        for _ in range(10):
            store.save(make_event())
        results = store.query(EventQuery(limit=3))
        assert len(results) == 3

    def test_mark_replayed(self, store):
        event = make_event()
        store.save(event)
        store.mark_replayed(event.id)
        found = store.get_by_id(event.id)
        assert found.replay_count == 1
        assert found.replayed_at is not None

    def test_get_stats_counts_correctly(self, store):
        store.save(make_event(source=WebhookSource.GITHUB,
                              validation_status=ValidationStatus.VALID))
        store.save(make_event(source=WebhookSource.STRIPE,
                              validation_status=ValidationStatus.INVALID))
        store.save(make_event(source=WebhookSource.GENERIC,
                              validation_status=ValidationStatus.VALID))

        stats = store.get_stats()
        assert stats.total_events  == 3
        assert stats.invalid_events == 1
        assert "github" in stats.events_by_source

    def test_missing_event_returns_none(self, store):
        assert store.get_by_id("nonexistent-id") is None


# ---------------------------------------------------------------------------
# Server endpoint tests
# ---------------------------------------------------------------------------

class TestServer:
    @pytest.fixture
    def server_store(self):
        return EventStore(":memory:")

    def _make_request(self, store, method, path, body=b"", headers=None):
        """Helper to call server handlers directly without HTTP."""
        from webhook_logger.server.app import WebhookConfig, WebhookHandler

        config  = WebhookConfig()
        handler = WebhookHandler.__new__(WebhookHandler)
        handler.store   = store
        handler.config  = config

        # Mock the HTTP plumbing
        handler.headers = headers or {}
        handler.path    = path
        handler.rfile   = MagicMock()
        handler.rfile.read.return_value = body

        responses = []
        handler.send_response = lambda code: responses.append({"code": code})
        handler.send_header   = MagicMock()
        handler.end_headers   = MagicMock()

        written = []
        handler.wfile = MagicMock()
        handler.wfile.write = lambda d: written.append(d)

        return handler, responses, written

    def test_receive_generic_webhook(self, server_store):
        payload = json.dumps({"event": "test", "data": "value"}).encode()
        handler, responses, written = self._make_request(
            server_store, "POST", "/generic",
            body=payload,
            headers={"Content-Length": str(len(payload))},
        )
        handler.do_POST()
        assert responses[0]["code"] == 200
        events = server_store.query(EventQuery())
        assert len(events) == 1
        assert events[0].source == WebhookSource.GENERIC

    def test_health_endpoint(self, server_store):
        handler, responses, written = self._make_request(
            server_store, "GET", "/health"
        )
        handler.do_GET()
        assert responses[0]["code"] == 200
        response_body = json.loads(b"".join(written))
        assert response_body["status"] == "ok"

    def test_unknown_route_returns_404(self, server_store):
        handler, responses, _ = self._make_request(
            server_store, "GET", "/nonexistent"
        )
        handler.do_GET()
        assert responses[0]["code"] == 404
