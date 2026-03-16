Webhook Logger

A Python HTTP server that receives, validates, and stores webhook events from GitHub, Stripe, and any source. Query stored events, replay them, and view a live dashboard from the command line.


Installing::

```bash
pip install -e .
```

Zero external dependencies — standard library only.

Using::

Start server::
```bash
webhook-logger serve --port 8080 \
  --github-secret  your-github-secret \
  --stripe-secret  whsec_your-stripe-secret \
  --generic-secret your-generic-secret
```

Or via environment variables:
```bash
export GITHUB_WEBHOOK_SECRET=your-secret
webhook-logger serve
```

Query stored events::
```bash
webhook-logger events
webhook-logger events --source github --type push
webhook-logger events --since 2024-11-01 --limit 20
```

View dashboard
```bash
webhook-logger dashboard
```

---
API Endpoints:
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/github` | Receive GitHub webhook |
| `POST` | `/stripe` | Receive Stripe webhook |
| `POST` | `/generic` | Receive any webhook |
| `GET` | `/events` | Query events (`?source=&type=&since=&limit=`) |
| `GET` | `/events/<id>` | Get single event detail |
| `POST` | `/events/<id>/replay` | Replay a stored event |
| `GET` | `/dashboard` | Aggregated statistics |
| `GET` | `/health` | Liveness check |

---

Signature Validations::

| Source | Header | Algorithm |
|---|---|---|
| GitHub | `X-Hub-Signature-256` | `sha256=<HMAC-SHA256>` |
| Stripe | `Stripe-Signature` | `t=<ts>,v1=<HMAC-SHA256>`, with replay protection |
| Generic | `X-Webhook-Signature` | Plain HMAC-SHA256 hex |

Events are stored with a validation status of `valid`, `invalid`, or `skipped` (no secret configured). Invalid signature events are stored but flagged — useful for debugging misconfigured webhooks.

Testing::

```bash
pytest
```