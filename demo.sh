#!/usr/bin/env bash
# End-to-end demo for the minimal control-plane vertical slice (mirror of demo.ps1).
#
# Simulates an LLM workflow ("invoice-extraction") whose prompt carries a
# fake-but-checksum-valid IBAN. Redaction happens locally in this script: the
# raw prompt never leaves the machine. Only the data-sparse audit event is sent
# to the control plane, plus a deliberately invalid probe that tries to smuggle
# the prompt along and is rejected. Finally the audit report is fetched as JSON
# and HTML, stored under .demo-out/ and checked for plaintext leftovers.
#
# Usage: docker compose up -d --build && ./demo.sh
# Needs: bash, curl, and one of sha256sum / shasum / openssl. No jq required.

set -euo pipefail

BASE_URL="${CONTROL_PLANE_URL:-http://localhost:8090}"
BASE_URL="${BASE_URL%/}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${DEMO_OUT_DIR:-$SCRIPT_DIR/.demo-out}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    printf '%s' "$1" | openssl dgst -sha256 -r | awk '{print $1}'
  else
    fail 'need sha256sum, shasum or openssl to compute payload_hash'
  fi
}

# request METHOD PATH [BODY_FILE] [ACCEPT] -> prints HTTP status, body in $TMP_DIR/resp.body
request() {
  local method="$1" path="$2" body_file="${3:-}" accept="${4:-application/json}"
  local args=(-sS -o "$TMP_DIR/resp.body" -w '%{http_code}' -X "$method" -H "Accept: $accept" --max-time 15)
  if [ -n "$body_file" ]; then
    args+=(-H 'Content-Type: application/json' --data-binary "@$body_file")
  fi
  curl "${args[@]}" "$BASE_URL$path"
}

# ---------------------------------------------------------------- 1/5 health
say "== 1/5  Control plane reachable at $BASE_URL"
status="$(request GET /healthz)" || fail "Cannot reach $BASE_URL/healthz. Start the stack first: docker compose up -d --build"
if [ "$status" != "200" ]; then
  fail "Health check returned HTTP $status. Start the stack first: docker compose up -d --build"
fi
say "         GET /healthz -> 200 ok"

# ------------------------------------------- 2/5 simulated gateway redaction
say ""
say "== 2/5  Simulated gateway-side redaction (happens locally; nothing raw is sent)"
RAW_PROMPT='Please transfer the outstanding invoice to IBAN DE89 3704 0044 0532 0130 00 and confirm by email.'
IBAN='DE89 3704 0044 0532 0130 00'
REDACTED_PROMPT="${RAW_PROMPT//$IBAN/[IBAN_1]}"
case "$REDACTED_PROMPT" in
  *DE89*) fail 'Simulated redaction did not remove the IBAN from the payload.' ;;
esac
PAYLOAD_HASH="$(sha256_hex "$REDACTED_PROMPT")"
TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

say "         raw prompt (never sent) : $RAW_PROMPT"
say "         redacted payload         : $REDACTED_PROMPT"
say "         entity category          : iban"
say "         payload_hash             : $PAYLOAD_HASH"

REDACTED_EVENT="{\"tenant_id\":\"acme-corp\",\"workflow_id\":\"invoice-extraction\",\"provider\":\"openai\",\"policy_action\":\"redacted\",\"redacted_entities\":[\"iban\"],\"payload_hash\":\"$PAYLOAD_HASH\",\"timestamp\":\"$TIMESTAMP\"}"

# ---------------------------------------------------------- 3/5 guardrail probe
say ""
say "== 3/5  Guardrail probe: same event, but with the prompt smuggled in as an extra field"
PROBE_EVENT="${REDACTED_EVENT%\}},\"prompt\":\"$RAW_PROMPT\"}"
printf '%s' "[$PROBE_EVENT]" > "$TMP_DIR/probe.json"
status="$(request POST /events "$TMP_DIR/probe.json")" || fail 'POST /events (probe) failed at the transport level'
if [ "$status" != "422" ]; then
  fail "Expected HTTP 422 for the probe, got $status: $(cat "$TMP_DIR/resp.body")"
fi
if grep -q 'DE89' "$TMP_DIR/resp.body"; then
  fail 'The rejection response echoed the plaintext prompt.'
fi
grep -q '"code":"unknown_field"' "$TMP_DIR/resp.body" || fail "Probe was not rejected as unknown_field: $(cat "$TMP_DIR/resp.body")"
grep -q '"field":"prompt"' "$TMP_DIR/resp.body" || fail "Probe rejection did not name the prompt field: $(cat "$TMP_DIR/resp.body")"
say "         POST /events -> $status unknown_field on field 'prompt' - plaintext rejected, nothing stored"

# ------------------------------------------------------- 4/5 canonical events
say ""
say "== 4/5  Send canonical events (no prompt field, categories + hash only)"
status="$(request GET '/report?format=json')" || fail 'GET /report before ingestion failed at the transport level'
[ "$status" = "200" ] || fail "GET /report before ingestion returned HTTP $status"
events_before="$(tr -d ' \t\r\n' < "$TMP_DIR/resp.body" | grep -o '"events":[0-9]*' | head -n 1 | cut -d: -f2)"

ALLOWED_HASH="$(sha256_hex 'Summarise the payment terms of this contract.')"
ALLOWED_EVENT="{\"tenant_id\":\"globex-eu\",\"workflow_id\":\"contract-summary\",\"provider\":\"anthropic\",\"policy_action\":\"allowed\",\"redacted_entities\":[],\"payload_hash\":\"$ALLOWED_HASH\",\"timestamp\":\"$TIMESTAMP\"}"
printf '%s' "[$REDACTED_EVENT,$ALLOWED_EVENT]" > "$TMP_DIR/events.json"
status="$(request POST /events "$TMP_DIR/events.json")" || fail 'POST /events failed at the transport level'
if [ "$status" != "201" ]; then
  fail "Ingestion failed with HTTP $status: $(cat "$TMP_DIR/resp.body")"
fi
say "         POST /events -> $status $(cat "$TMP_DIR/resp.body")"

# ------------------------------------------------------------- 5/5 report
say ""
say "== 5/5  Audit report"
mkdir -p "$OUT_DIR"
JSON_PATH="$OUT_DIR/report.json"
HTML_PATH="$OUT_DIR/report.html"

status="$(request GET '/report?format=json')" || fail 'GET /report?format=json failed at the transport level'
[ "$status" = "200" ] || fail "GET /report?format=json returned HTTP $status"
cp "$TMP_DIR/resp.body" "$JSON_PATH"

status="$(request GET '/report?format=html' '' 'text/html')" || fail 'GET /report?format=html failed at the transport level'
[ "$status" = "200" ] || fail "GET /report?format=html returned HTTP $status"
cp "$TMP_DIR/resp.body" "$HTML_PATH"

if grep -q 'DE89' "$JSON_PATH" || grep -q 'DE89' "$HTML_PATH"; then
  fail 'Plaintext IBAN prefix "DE89" leaked into the report.'
fi

# Compact copy: MarshalIndent puts a space after each colon, the checks below do not.
tr -d ' \t\r\n' < "$JSON_PATH" > "$TMP_DIR/report.compact.json"
compact="$(cat "$TMP_DIR/report.compact.json")"

grep -q '"policy_action":"redacted","redacted_entities":\["iban"\],"payload_hash":"'"$PAYLOAD_HASH"'"' "$TMP_DIR/report.compact.json" \
  || fail 'The simulated leak is missing from the report or has unexpected values.'
grep -q '"policy_action":"allowed","redacted_entities":\[\]' "$TMP_DIR/report.compact.json" \
  || fail 'The clean control event is missing from the report.'

events_count="$(printf '%s' "$compact" | grep -o '"events":[0-9]*' | head -n 1 | cut -d: -f2)"
redacted_count="$(printf '%s' "$compact" | grep -o '"redacted_events":[0-9]*' | head -n 1 | cut -d: -f2)"
iban_count="$(printf '%s' "$compact" | grep -o '"redactions_by_entity":{"iban":[0-9]*' | head -n 1 | cut -d: -f3)"
[ "$events_count" = "$((events_before + 2))" ] || fail "Expected exactly 2 new events (the rejected probe must not be stored): before=$events_before after=$events_count"
[ "$redacted_count" -ge 1 ] || fail 'Expected at least one event with redactions in the summary.'
[ "$iban_count" -ge 1 ] || fail 'Expected iban to appear in redactions_by_entity.'

say "         GET /report -> saved $JSON_PATH"
say "         GET /report -> saved $HTML_PATH"
say "         summary: events=$events_count redacted_events=$redacted_count redactions_by_entity={iban:$iban_count}"
say ""
say "         How the fake leak appears in the report:"
while IFS= read -r line; do
  [ -n "$line" ] && say "           $line"
done < <(printf '%s\n' "$compact" | grep -o '{"id":[0-9]*,"tenant_id"[^}]*}' | sed \
  -e 's/^{"id":\([0-9]*\),"tenant_id":"\([^"]*\)","workflow_id":"\([^"]*\)","provider":"\([^"]*\)","policy_action":"\([^"]*\)","redacted_entities":\(\[[^]]*\]\),"payload_hash":"\([^"]*\)".*/#\1  \5  tenant=\2  workflow=\3  provider=\4  entities=\6  payload_hash=\7/' \
  -e 's/"//g')

say ""
say "         Plaintext IBAN anywhere in the reports: no"
say "         Stored events: $events_count  (exactly 2 added by this run; the rejected probe added nothing)"
say ""
say 'Done. The IBAN leak is visible only as policy_action=redacted with entity category "iban" and a payload hash.'
say "Open the HTML report: $HTML_PATH"
say "Or browse the live HTML view: $BASE_URL/report?format=html"
