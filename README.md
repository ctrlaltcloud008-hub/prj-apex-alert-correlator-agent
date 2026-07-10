# prj-apex-alert-correlator

Deterministic correlation for the Apex Investigator. The Correlator is a private Cloud Task
handler that classifies a durable Alert Record after the Correlation Delay and produces
Investigations. It deduplicates by Failure Fingerprint, groups Alert Records only when at
least three distinct services share a Neo4j-confirmed infrastructure dependency inside the
60-second Correlation Window, and otherwise creates independent Investigations.

Classification is deterministic code — no LLM. Shared infrastructure it finds is recorded as
Correlation Candidates (possible shared causes), never diagnosed root causes.

## Behavior

`POST /v1/correlate` accepts `{"alert_record_id": "..."}` from Cloud Tasks and applies the
fixed classification order:

1. Already-classified Alert Record → idempotent no-op.
2. Monitoring Incident closed before classification → `SELF_RESOLVED`, no Investigation.
3. Failure Fingerprint matching a non-terminal Investigation → `DUPLICATE`, attach.
4. Late correlated attachment → attach to a recent `CORRELATED` Investigation sharing a
   Correlation Candidate.
5. Correlation → group when ≥3 distinct services share confirmed infrastructure inside the
   60-second window.
6. Otherwise → one independent Investigation.

Each created Investigation links its Alert Records, derives severity from the most severe
linked alert, and enqueues exactly one Orchestrator task named `investigate-{investigation_id}`.
The classification transaction is persisted before any dispatch; a dispatch failure after
commit returns `503` so Cloud Tasks retries only the missing dispatch.

`GET /healthz` reports liveness and whether local or GCP adapters are active.

## Local Development

```sh
just sync
just check
```

Tests set `ENV=local` and use injected in-memory adapters. They never contact GCP or Neo4j.

Run the API locally:

```sh
ENV=local uv run uvicorn alert_correlator.__main__:app --port 8095
```

## Schema Migrations

Correlator-owned Spanner DDL lives under `schema/migrations` and is managed with Wrench. The
Correlator owns `investigations`, `investigation_events`, and `correlator_outbox_events`; the
Alert Collector owns `alert_records` and its indexes in the same `prj-apex-investigator`
database.

```sh
just migrate-check   # validate against a disposable Dockerized emulator
just migrate-local   # apply to an emulator on localhost:9010
just migrate-up      # apply to the configured database
```

## Production Configuration

Required outside `ENV=local` or `ENV=test`:

| Variable | Purpose |
|---|---|
| `GOOGLE_CLOUD_PROJECT` / `SPANNER_PROJECT_ID` | Investigator project |
| `SPANNER_INSTANCE_ID` | Spanner instance |
| `SPANNER_DATABASE_ID` | Investigator database |
| `TASKS_PROJECT_ID` | Cloud Tasks project |
| `TASKS_LOCATION` | Cloud Tasks region |
| `CORRELATION_TASKS_QUEUE` | Inbound queue configured for one concurrent dispatch |
| `ORCHESTRATOR_TASKS_QUEUE` | Orchestrator dispatch queue |
| `ORCHESTRATOR_URL` | Private Orchestrator task endpoint |
| `ORCHESTRATOR_AUDIENCE` | Orchestrator Cloud Run URL used as OIDC audience |
| `TASKS_SERVICE_ACCOUNT` | OIDC identity used by Cloud Tasks |
| `EVENTS_PROJECT_ID` | Audit Pub/Sub project |
| `INVESTIGATION_EVENTS_TOPIC` | Audit event topic |
| `SERVICE_GRAPH_MCP_URL` | service-graph MCP endpoint for `get_shared_infrastructure` |

The inbound correlation queue runs a single concurrent dispatcher so concurrent tasks cannot
assign overlapping Alert Records to different Investigations.

## Verification

```sh
just check
just migrate-check
just build
```
