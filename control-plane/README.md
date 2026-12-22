# control-plane (minimal vertical slice)

A small Go service that ingests **data-sparse audit events** from LLM workflows
and serves an audit report as JSON or HTML. It is the first vertical slice of a
shared control plane for `llm-gateway` (runtime request auditing) and
`llm-egress-audit` (static repository assessment).

What it guarantees:

- An event never contains prompts, completions, credentials or raw PII. Only
  metadata, the redacted entity **categories** and a SHA-256 payload hash are
  stored.
- Unknown JSON fields are rejected, so a client that tries to send `prompt`,
  `messages` or similar gets `422` instead of having the text silently stored.
- Every accepted event is stored twice: in SQLite (query source for reports) and
  as one JSON line in an append-only archive file.

## Quick start

From the suite root (`llm-audit-suite/`):

```bash
docker compose up -d --build
./demo.ps1          # Windows PowerShell 5.1 / PowerShell 7+
./demo.sh           # bash + curl (Linux, macOS, Git Bash, WSL)
```

Then open <http://localhost:8090/report?format=html>.

The demo simulates an `invoice-extraction` prompt that carries the test IBAN
`DE89 3704 0044 0532 0130 00`. Redaction is simulated locally in the script; the
raw prompt never leaves the machine. The script then:

1. sends the same event with the prompt smuggled in as an extra `prompt` field
   and shows that the control plane rejects it (`422 unknown_field`) without
   storing or echoing it,
2. sends the canonical `redacted` event plus a clean `allowed` control event,
3. fetches the report as JSON and HTML into `.demo-out/`, prints how the leak
   appears (`policy_action=redacted`, `entities=[iban]`, `payload_hash=...`) and
   verifies that `DE89` occurs nowhere in either report.

Both scripts are idempotent: they compare the event count before and after and
require exactly two new events.

## API

### `POST /events`

Body: one event object or a JSON array of 1–500 event objects (the array shape
matches what `llm-gateway`'s HTTP audit sink sends). Maximum body size: 1 MiB.

```json
{
  "tenant_id": "acme-corp",
  "workflow_id": "invoice-extraction",
  "provider": "openai",
  "policy_action": "redacted",
  "redacted_entities": ["iban"],
  "payload_hash": "4b492ae8f625d885336b744d8b286f5928b4eee6ad9456c9c9cb8583022e6c3d",
  "timestamp": "2026-01-02T15:04:05Z"
}
```

| Status | Meaning |
| --- | --- |
| `201 {"accepted": N}` | all events stored (atomic: a bad event rejects the whole batch) |
| `400 invalid_body` | not JSON, not an object/array of objects, empty array, trailing data |
| `413 payload_too_large` | body exceeds 1 MiB |
| `422 invalid_event` | schema violation; body names `code`, `field`, `index`, `detail` (`unknown_field`, `missing_field`, `invalid_field`, `too_many_events`) |
| `500 storage_error` | SQLite write failed; nothing was accepted |

Error body example:

```json
{"error":"invalid_event","code":"unknown_field","field":"prompt","index":0,
 "detail":"field \"prompt\" is not part of the event schema; prompts, completions and other free-form data are never accepted"}
```

### `GET /report`

Query parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `format` | `json`, or `html` when `Accept` contains `text/html` | `json` or `html` |
| `tenant_id` | – | only events of this tenant |
| `workflow_id` | – | only events of this workflow |

JSON shape (`schema_version` 1.0):

```json
{
  "report": "llm-control-plane.audit_report",
  "schema_version": "1.0",
  "generated_at": "2026-01-02T15:05:00Z",
  "filters": {"tenant_id": "acme-corp"},
  "summary": {
    "events": 1,
    "events_by_action": {"allowed": 0, "blocked": 0, "flagged": 0, "redacted": 1},
    "redactions_by_entity": {"iban": 1},
    "redacted_events": 1,
    "distinct_tenants": 1,
    "distinct_workflows": 1,
    "first_event_at": "2026-01-02T15:04:05Z",
    "last_event_at": "2026-01-02T15:04:05Z"
  },
  "events": [
    {
      "id": 1,
      "tenant_id": "acme-corp",
      "workflow_id": "invoice-extraction",
      "provider": "openai",
      "policy_action": "redacted",
      "redacted_entities": ["iban"],
      "payload_hash": "4b492ae8f625d885336b744d8b286f5928b4eee6ad9456c9c9cb8583022e6c3d",
      "timestamp": "2026-01-02T15:04:05Z",
      "received_at": "2026-01-02T15:04:05.1234567Z"
    }
  ],
  "disclaimer": "Technical assessment only. Not legal advice or a GDPR certification. …"
}
```

The summary is computed over all filtered events. `events` is `[]` (never
`null`) when nothing matches. The HTML view is a single self-contained page (no
scripts, no external assets, inline print-friendly CSS, strict CSP header). It
shows the shortened payload hash with the full hash as tooltip. There is no PDF
output; use the browser's print dialog on the HTML report.

### `GET /healthz`

Returns `200 {"status":"ok"}`. Used by the container healthcheck.

## Event schema

Seven fields, all required, no others allowed:

| Field | Type | Rules |
| --- | --- | --- |
| `tenant_id` | string | 1–64 chars, `[A-Za-z0-9._-]`, starts alphanumeric |
| `workflow_id` | string | 1–128 chars, `[A-Za-z0-9._:/-]`, starts alphanumeric |
| `provider` | string | 1–32 chars, lowercase `[a-z0-9._-]`, starts alphanumeric; use `"none"` if no provider was selected |
| `policy_action` | enum | `allowed`, `redacted`, `blocked`, `flagged` |
| `redacted_entities` | string[] | 0–32 entries, each one of `credit_card`, `email`, `iban`, `ipv4`, `phone`, `secret`, `ssn`; deduplicated and sorted on ingestion; categories only, never matched values |
| `payload_hash` | string | 64 lowercase hex chars (SHA-256) |
| `timestamp` | string | RFC 3339 with timezone; normalized to UTC |

Invariants enforced on ingestion:

- `allowed` requires an empty `redacted_entities`.
- `redacted` requires at least one entity.
- `blocked` (guardrail or block-instead-of-redact) and `flagged` may carry zero
  or more entities.

Semantics: `allowed` = forwarded unchanged; `redacted` = forwarded after PII
removal; `blocked` = rejected by policy; `flagged` = recorded by an assessment.
`payload_hash` should be computed over the payload **after** redaction, i.e. the
form that leaves the gateway, so the hash cannot be used to brute-force
low-entropy prompts.

## Storage

- **SQLite** (`CONTROL_PLANE_DB`, default `data/control-plane.db`): table
  `events` with the seven fields plus `id`, `received_at`; `policy_action` has a
  `CHECK` constraint; indexes on `(tenant_id, timestamp)` and `workflow_id`.
  One connection (single writer), WAL mode. Driver: `modernc.org/sqlite`
  (pure Go, no CGO).
- **JSONL archive** (`CONTROL_PLANE_JSONL`, default `data/events.jsonl`): one
  line per accepted event with the schema fields plus `id` and `received_at`,
  appended after the SQLite commit and fsynced. If the archive append fails, the
  error is logged and the request still succeeds because SQLite already has the
  events. Set the variable/flag to an empty value to disable the mirror.

## Configuration

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `-addr` | `CONTROL_PLANE_ADDR` | `:8090` | listen address |
| `-db` | `CONTROL_PLANE_DB` | `data/control-plane.db` | SQLite database path |
| `-jsonl` | `CONTROL_PLANE_JSONL` | `data/events.jsonl` | JSONL archive path; empty disables it |
| `-version` | – | – | print version and exit |

Flags take precedence over environment variables.

Running without Docker:

```bash
cd control-plane
go run ./cmd/control-plane -addr 127.0.0.1:8090 -db data/control-plane.db -jsonl data/events.jsonl
# other terminal, from the suite root:
CONTROL_PLANE_URL=http://127.0.0.1:8090 ./demo.sh      # or: $env:CONTROL_PLANE_URL='http://127.0.0.1:8090'; ./demo.ps1
```

Container: multi-stage `Dockerfile` (`golang:1.26-alpine` → `alpine:3.22`),
static binary, non-root uid 10001, `/data` as the only writable directory
(named volume), read-only root filesystem and dropped capabilities in the root
`docker-compose.yml`.

## Development

```bash
cd control-plane
gofmt -l .          # must print nothing
go vet ./...
go test ./...
```

Layout:

- `cmd/control-plane` – flags, wiring, graceful shutdown
- `internal/event` – schema, strict decoding, validation, canonicalization
- `internal/store` – SQLite + JSONL persistence, filtered queries
- `internal/server` – HTTP handlers, report model, embedded HTML template

## Field mapping: what the existing repositories deliver today

### `llm-gateway` (runtime audit record, `schema_version: 2.0`, `event_type: llm_gateway.audit`)

Emitted per request to stdout as a JSON log line and, when configured, exported
in batches via `GATEWAY_SIEM_SINK=http|file|s3` to a JSON array (or a Splunk HEC
envelope when `GATEWAY_SIEM_SPLUNK_HEC=true`). Audit records carry metadata
only; prompts and completions are never included.

Audit fields today: `timestamp`, `event_type`, `schema_version`, `tenant_id`,
`request_id`, `trace_id`, `model`, `provider`, `status_code`, `latency_ms`,
`prompt_tokens`, `completion_tokens`, `total_tokens`, `cost_usd`, `streaming`,
`route`, `outcome`, `pii_redactions`, `guardrail_blocks`, `cache_hit`, plus
optional `extra` (tenant `audit_labels` and `labels`, `labels_tenant`).

| Common field | Today in llm-gateway | Mapping needed |
| --- | --- | --- |
| `tenant_id` | `tenant_id` (tenant catalogue id, e.g. `acme-corp`) | none, 1:1 |
| `workflow_id` | **not present**. Closest: labels in `extra` (from tenant `audit_labels`/`labels`) or `route` | Gateway must add a workflow id (e.g. tenant label `workflow_id` or a forwarded `X-Workflow-Id` header) and write it to the audit record. Until then an adapter can only use `extra.workflow_id` and fall back to `request_id` |
| `provider` | `provider`; empty string when the request was rejected before a provider was selected | map `""` → `"none"` |
| `policy_action` | **not present**. Derivable from `guardrail_blocks > 0`, a rejected `status_code` (403 guardrail, 422 in block-instead-of-redact mode) and `pii_redactions > 0` | derive in an adapter for now; better: emit an explicit enum so `allowed`/`redacted`/`blocked` is not inferred |
| `redacted_entities` | **not in the audit record**. Only the total `pii_redactions` is. The category names (`RedactionReport.counts`) exist in-process and are already returned in the response `meta.pii_categories` for successful responses, but the audit record drops them | Gateway must add the sorted category names (e.g. `pii_categories`) to `AuditRecord::as_dict`. They already use the same vocabulary as `AllowedEntities`. An adapter cannot reconstruct them from today's audit line |
| `payload_hash` | **not present** | Gateway must compute SHA-256 (lowercase hex) over the redacted payload before it leaves the gateway |
| `timestamp` | `timestamp`, RFC 3339 with microseconds, UTC | none (normalized to UTC here) |

Transport: `GATEWAY_SIEM_SINK=http` + `GATEWAY_SIEM_URL=http://control-plane:8090/events`
would post gateway-native records, which this strict schema rejects
(`unknown_field`) until a translator exists. Disable `GATEWAY_SIEM_SPLUNK_HEC`
for the control plane; the HEC envelope `{"event":[...]}` is not accepted.
Gateway fields not listed above (`request_id`, `trace_id`, `model`,
`status_code`, `latency_ms`, token counts, `cost_usd`, `streaming`, `route`,
`outcome`, `guardrail_blocks`, `cache_hit`, `extra`) are intentionally not part
of the slice schema and would be dropped or added later as optional fields.

### `llm-egress-audit` (static repository scan, `report.json` v0.1)

CLI: `llm-egress-audit scan <PATH> [--format json|md|both] [--out <DIR>] [--fail-on low|medium|high|critical]`,
exit codes 0/1/2. Report shape: `tool_version`, `scanned_path`, `timestamp`,
`summary` (`files_scanned`, `critical`, `high`, `medium`, `low`,
`total_findings`), `findings[]` (`rule_id`, `severity`, `category`,
`file_path`, `line`, `redacted_snippet`, `description`, `remediation`) and
`disclaimer`. This is an assessment artifact, not a request event stream.

| Common field | Today in llm-egress-audit | Mapping needed |
| --- | --- | --- |
| `tenant_id` | **not present** | must come from the caller/CI context |
| `workflow_id` | **not present**; per finding there is `file_path` + `line` + `rule_id` | would need a scan run id and a locator, e.g. `<scan-id>:<file_path>:<line>` |
| `provider` | **not derivable** | `"none"` |
| `policy_action` | per finding `severity` against `--fail-on` | `flagged` (or `blocked` for findings at/above the threshold) |
| `redacted_entities` | finding `category` (`Secrets`, `Data Egress`, `Logging & Observability`, `Configuration`, `MCP Governance`) | not PII categories. `Secrets` could map to `secret`; the other categories have no counterpart → `[]`. `redacted_snippet` holds credential fingerprints, not entity categories |
| `payload_hash` | **not present** (`redacted_snippet` is source text, not an LLM payload) | at most a hash over the canonical finding; not comparable to gateway payload hashes |
| `timestamp` | report-level `timestamp` | 1:1; all findings of a scan share it |

Because `tenant_id`, `workflow_id`, `provider` and a meaningful `payload_hash`
are missing, `llm-egress-audit` is **not ingested in this slice**. Its
`report.json` stays a separate repository assessment until a findings model
(or a dedicated findings endpoint) exists.

## Limits of this slice

- No authentication or authorisation on any endpoint. The root Compose file
  therefore publishes the port on loopback only
  (`127.0.0.1:${CONTROL_PLANE_PORT:-8090}:8090`). If you change that, put the
  service behind an authenticating proxy or a private network first.
- No pagination or time-range filter; a report loads all matching events.
- No deduplication/idempotency key: a retried batch is stored twice.
- SQLite single writer and a per-process JSONL append: one replica.
  Multi-replica operation would need a shared database and a shared archive.
- No retention/expiry job, no PDF export, no gateway/egress-audit adapters yet
  (see the mapping section).
