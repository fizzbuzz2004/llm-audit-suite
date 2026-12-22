package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"llm-audit-suite/control-plane/internal/store"
)

const (
	testHash   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testHash2  = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	fakeIBAN   = "DE89370400440532013000"
	redactedOK = `{"tenant_id":"acme-corp","workflow_id":"invoice-extraction","provider":"openai",` +
		`"policy_action":"redacted","redacted_entities":["iban"],"payload_hash":"` + testHash + `",` +
		`"timestamp":"2026-01-02T15:04:05Z"}`
	allowedOK = `{"tenant_id":"globex-eu","workflow_id":"support-chat","provider":"anthropic",` +
		`"policy_action":"allowed","redacted_entities":[],"payload_hash":"` + testHash2 + `",` +
		`"timestamp":"2026-01-02T15:04:06Z"}`
)

type testEnv struct {
	server *Server
	http   *httptest.Server
	store  *store.Store
	dbPath string
	jsonl  string
}

func newTestEnv(t *testing.T, dbPath, jsonlPath string) *testEnv {
	t.Helper()
	if dbPath == "" {
		dir := t.TempDir()
		dbPath = filepath.Join(dir, "control-plane.db")
		jsonlPath = filepath.Join(dir, "events.jsonl")
	}
	st, err := store.Open(dbPath, jsonlPath, nil)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	srv := New(st, nil)
	srv.now = func() time.Time { return time.Date(2026, 1, 2, 15, 5, 0, 0, time.UTC) }
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = st.Close()
	})
	return &testEnv{server: srv, http: ts, store: st, dbPath: dbPath, jsonl: jsonlPath}
}

func (e *testEnv) post(t *testing.T, body string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Post(e.http.URL+"/events", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST /events: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, raw
}

func (e *testEnv) get(t *testing.T, path string, accept string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.http.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, raw
}

func decodeJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, raw)
	}
	return out
}

func TestIngestSingleEventThenReportJSON(t *testing.T) {
	env := newTestEnv(t, "", "")

	resp, raw := env.post(t, redactedOK)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, raw)
	}
	if got := decodeJSON(t, raw)["accepted"]; got != float64(1) {
		t.Fatalf("accepted = %v", got)
	}

	resp, raw = env.get(t, "/report", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}

	report := decodeJSON(t, raw)
	if report["report"] != "llm-control-plane.audit_report" || report["schema_version"] != "1.0" {
		t.Errorf("unexpected report header: %v / %v", report["report"], report["schema_version"])
	}
	if report["generated_at"] != "2026-01-02T15:05:00Z" {
		t.Errorf("generated_at = %v", report["generated_at"])
	}
	if !strings.Contains(report["disclaimer"].(string), "Not legal advice") {
		t.Errorf("disclaimer missing: %v", report["disclaimer"])
	}

	events := report["events"].([]any)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ev := events[0].(map[string]any)
	for _, key := range []string{"id", "tenant_id", "workflow_id", "provider", "policy_action", "redacted_entities", "payload_hash", "timestamp", "received_at"} {
		if _, ok := ev[key]; !ok {
			t.Errorf("report event missing %q", key)
		}
	}
	if len(ev) != 9 {
		t.Errorf("report event has %d fields, want exactly the 9 schema/bookkeeping fields: %v", len(ev), ev)
	}
	if ev["policy_action"] != "redacted" || ev["provider"] != "openai" || ev["tenant_id"] != "acme-corp" {
		t.Errorf("unexpected event values: %v", ev)
	}
	entities := ev["redacted_entities"].([]any)
	if len(entities) != 1 || entities[0] != "iban" {
		t.Errorf("redacted_entities = %v", entities)
	}

	summary := report["summary"].(map[string]any)
	if summary["events"] != float64(1) || summary["redacted_events"] != float64(1) {
		t.Errorf("summary = %v", summary)
	}
	byAction := summary["events_by_action"].(map[string]any)
	for _, action := range []string{"allowed", "redacted", "blocked", "flagged"} {
		if _, ok := byAction[action]; !ok {
			t.Errorf("events_by_action missing key %q", action)
		}
	}
	if byAction["redacted"] != float64(1) || byAction["allowed"] != float64(0) {
		t.Errorf("events_by_action = %v", byAction)
	}
	if summary["redactions_by_entity"].(map[string]any)["iban"] != float64(1) {
		t.Errorf("redactions_by_entity = %v", summary["redactions_by_entity"])
	}
	if summary["distinct_tenants"] != float64(1) || summary["distinct_workflows"] != float64(1) {
		t.Errorf("distinct counts = %v / %v", summary["distinct_tenants"], summary["distinct_workflows"])
	}
	if summary["first_event_at"] != "2026-01-02T15:04:05Z" || summary["last_event_at"] != "2026-01-02T15:04:05Z" {
		t.Errorf("time range = %v .. %v", summary["first_event_at"], summary["last_event_at"])
	}
}

func TestIngestBatchAndFilters(t *testing.T) {
	env := newTestEnv(t, "", "")
	resp, raw := env.post(t, "["+redactedOK+","+allowedOK+"]")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, raw)
	}
	if got := decodeJSON(t, raw)["accepted"]; got != float64(2) {
		t.Fatalf("accepted = %v", got)
	}

	_, raw = env.get(t, "/report", "")
	report := decodeJSON(t, raw)
	if len(report["events"].([]any)) != 2 {
		t.Fatalf("expected 2 events in full report")
	}
	summary := report["summary"].(map[string]any)
	if summary["events_by_action"].(map[string]any)["allowed"] != float64(1) ||
		summary["events_by_action"].(map[string]any)["redacted"] != float64(1) {
		t.Errorf("events_by_action = %v", summary["events_by_action"])
	}
	if summary["distinct_tenants"] != float64(2) || summary["distinct_workflows"] != float64(2) {
		t.Errorf("distinct counts = %v / %v", summary["distinct_tenants"], summary["distinct_workflows"])
	}

	_, raw = env.get(t, "/report?tenant_id=globex-eu", "")
	report = decodeJSON(t, raw)
	events := report["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["workflow_id"] != "support-chat" {
		t.Fatalf("tenant filter failed: %s", raw)
	}
	if filters := report["filters"].(map[string]any); filters["tenant_id"] != "globex-eu" {
		t.Errorf("filters not echoed: %v", filters)
	}
	summary = report["summary"].(map[string]any)
	if summary["redacted_events"] != float64(0) {
		t.Errorf("filtered summary should count only filtered events: %v", summary)
	}
	if _, ok := summary["redactions_by_entity"].(map[string]any)["iban"]; ok {
		t.Errorf("filtered summary leaked unfiltered entity counts: %v", summary["redactions_by_entity"])
	}

	_, raw = env.get(t, "/report?workflow_id=invoice-extraction", "")
	report = decodeJSON(t, raw)
	events = report["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["tenant_id"] != "acme-corp" {
		t.Fatalf("workflow filter failed: %s", raw)
	}

	_, raw = env.get(t, "/report?tenant_id=acme-corp&workflow_id=support-chat", "")
	report = decodeJSON(t, raw)
	if events, ok := report["events"].([]any); !ok || len(events) != 0 {
		t.Fatalf("combined filter should yield an empty array, got: %s", raw)
	}
}

func TestIngestRejectsPlaintextFields(t *testing.T) {
	env := newTestEnv(t, "", "")
	body := `{"tenant_id":"acme-corp","workflow_id":"invoice-extraction","provider":"openai",` +
		`"policy_action":"redacted","redacted_entities":["iban"],"payload_hash":"` + testHash + `",` +
		`"timestamp":"2026-01-02T15:04:05Z","prompt":"IBAN ` + fakeIBAN + `"}`

	resp, raw := env.post(t, body)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body = %s", resp.StatusCode, raw)
	}
	errBody := decodeJSON(t, raw)
	if errBody["error"] != "invalid_event" || errBody["code"] != "unknown_field" || errBody["field"] != "prompt" {
		t.Fatalf("unexpected error body: %v", errBody)
	}
	if errBody["index"] != float64(0) {
		t.Errorf("index = %v, want 0", errBody["index"])
	}

	// Nothing was stored, and the plaintext never reached report or archive.
	_, raw = env.get(t, "/report", "")
	if strings.Contains(string(raw), fakeIBAN) || strings.Contains(string(raw), "IBAN ") {
		t.Fatalf("report contains plaintext from a rejected request: %s", raw)
	}
	report := decodeJSON(t, raw)
	if events := report["events"].([]any); len(events) != 0 {
		t.Fatalf("rejected event was stored: %v", events)
	}
	archive, err := os.ReadFile(env.jsonl)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	if strings.Contains(string(archive), fakeIBAN) {
		t.Fatalf("archive contains plaintext from a rejected request")
	}
}

func TestIngestValidationErrorNamesFieldAndIndex(t *testing.T) {
	env := newTestEnv(t, "", "")
	badHash := strings.Replace(redactedOK, testHash, "not-a-sha256", 1)

	resp, raw := env.post(t, "["+allowedOK+","+badHash+"]")
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body = %s", resp.StatusCode, raw)
	}
	errBody := decodeJSON(t, raw)
	if errBody["error"] != "invalid_event" || errBody["code"] != "invalid_field" {
		t.Fatalf("unexpected error body: %v", errBody)
	}
	if errBody["field"] != "payload_hash" || errBody["index"] != float64(1) {
		t.Fatalf("expected payload_hash at index 1, got %v", errBody)
	}

	// The whole batch is rejected atomically: the valid first event is not stored.
	_, raw = env.get(t, "/report", "")
	if events := decodeJSON(t, raw)["events"].([]any); len(events) != 0 {
		t.Fatalf("partial batch was stored: %v", events)
	}
}

func TestIngestCrossFieldRuleAndUnknownEntity(t *testing.T) {
	env := newTestEnv(t, "", "")
	cases := []struct{ name, body, field string }{
		{
			"allowed with entities",
			strings.Replace(allowedOK, `"redacted_entities":[]`, `"redacted_entities":["iban"]`, 1),
			"redacted_entities",
		},
		{
			"redacted without entities",
			strings.Replace(redactedOK, `"redacted_entities":["iban"]`, `"redacted_entities":[]`, 1),
			"redacted_entities",
		},
		{
			"entity is not a category",
			strings.Replace(redactedOK, `["iban"]`, `["`+fakeIBAN+`"]`, 1),
			"redacted_entities",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, raw := env.post(t, tc.body)
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422; body = %s", resp.StatusCode, raw)
			}
			errBody := decodeJSON(t, raw)
			if errBody["field"] != tc.field || errBody["code"] != "invalid_field" {
				t.Fatalf("unexpected error body: %v", errBody)
			}
		})
	}
}

func TestIngestBodyErrors(t *testing.T) {
	env := newTestEnv(t, "", "")

	cases := []struct {
		name   string
		body   string
		status int
	}{
		{"malformed json", `{"tenant_id":`, http.StatusBadRequest},
		{"wrong top-level type", `"just a string"`, http.StatusBadRequest},
		{"empty array", `[]`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, raw := env.post(t, tc.body)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d; body = %s", resp.StatusCode, tc.status, raw)
			}
			if decodeJSON(t, raw)["error"] != "invalid_body" {
				t.Fatalf("unexpected error body: %s", raw)
			}
		})
	}

	t.Run("missing field", func(t *testing.T) {
		body := strings.Replace(redactedOK, `"provider":"openai",`, ``, 1)
		resp, raw := env.post(t, body)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body = %s", resp.StatusCode, raw)
		}
		errBody := decodeJSON(t, raw)
		if errBody["code"] != "missing_field" || errBody["field"] != "provider" {
			t.Fatalf("unexpected error body: %v", errBody)
		}
	})

	t.Run("oversized body", func(t *testing.T) {
		big := `{"tenant_id":"acme-corp","workflow_id":"` + strings.Repeat("a", 1<<20) + `"}`
		resp, raw := env.post(t, big)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body = %.200s", resp.StatusCode, raw)
		}
		if decodeJSON(t, raw)["code"] != "payload_too_large" {
			t.Fatalf("unexpected error body: %.200s", raw)
		}
	})
}

func TestReportHTMLView(t *testing.T) {
	env := newTestEnv(t, "", "")
	if resp, raw := env.post(t, "["+redactedOK+","+allowedOK+"]"); resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest failed: %s", raw)
	}

	// Explicit format parameter.
	resp, raw := env.get(t, "/report?format=html", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP header missing or weak: %q", csp)
	}
	html := string(raw)
	for _, want := range []string{
		"LLM Control Plane — Audit Report",
		"action-redacted", "action-allowed",
		"chip-redacted-entity\">iban<",
		"acme-corp", "invoice-extraction", "globex-eu", "openai", "anthropic",
		testHash[:12] + "…",
		"Not legal advice",
		"Redaction events by entity",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
	if strings.Contains(html, "<script") {
		t.Error("HTML report must not contain scripts")
	}
	// The table cell shows the shortened hash; the full hash is only in the
	// title attribute (tooltip) of that cell.
	if !strings.Contains(html, `title="`+testHash+`">`+testHash[:12]+`…`) {
		t.Error("HTML report should show the shortened hash with the full hash as tooltip")
	}
	if strings.Count(html, testHash) != 1 {
		t.Errorf("full payload hash should appear exactly once (tooltip), found %d times", strings.Count(html, testHash))
	}

	// Browser-style content negotiation picks HTML without ?format=.
	resp, raw = env.get(t, "/report", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("Accept negotiation failed: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Empty result still renders a valid page.
	_, raw = env.get(t, "/report?format=html&tenant_id=tiny-co", "")
	if !strings.Contains(string(raw), "No events match this filter yet.") {
		t.Error("empty HTML report should show an empty state")
	}
	if !strings.Contains(string(raw), "No redacted entities recorded for this filter.") {
		t.Error("empty HTML report should show an empty entity summary")
	}
}

func TestReportQueryValidation(t *testing.T) {
	env := newTestEnv(t, "", "")
	cases := []string{
		"/report?format=xml",
		"/report?tenant_id=bad%20tenant",
		"/report?workflow_id=" + strings.Repeat("w", 129),
	}
	for _, path := range cases {
		resp, raw := env.get(t, path, "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400; body = %s", path, resp.StatusCode, raw)
			continue
		}
		if decodeJSON(t, raw)["error"] != "invalid_query" {
			t.Errorf("%s: unexpected error body: %s", path, raw)
		}
	}
}

func TestRoutingAndHealth(t *testing.T) {
	env := newTestEnv(t, "", "")

	resp, raw := env.get(t, "/healthz", "")
	if resp.StatusCode != http.StatusOK || decodeJSON(t, raw)["status"] != "ok" {
		t.Fatalf("healthz failed: %d %s", resp.StatusCode, raw)
	}

	resp, err := http.Get(env.http.URL + "/events")
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /events status = %d, want 405", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); !strings.Contains(allow, "POST") {
		t.Errorf("Allow header = %q", allow)
	}

	resp, err = http.Post(env.http.URL+"/report", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST /report: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /report status = %d, want 405", resp.StatusCode)
	}

	resp, err = http.Get(env.http.URL + "/nope")
	if err != nil {
		t.Fatalf("GET /nope: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /nope status = %d, want 404", resp.StatusCode)
	}
}

func TestEventsSurviveRestartAndAreArchived(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "control-plane.db")
	jsonlPath := filepath.Join(dir, "events.jsonl")

	first := newTestEnv(t, dbPath, jsonlPath)
	if resp, raw := first.post(t, redactedOK); resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest failed: %s", raw)
	}
	first.http.Close()
	if err := first.store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	second := newTestEnv(t, dbPath, jsonlPath)
	_, raw := second.get(t, "/report", "")
	report := decodeJSON(t, raw)
	events := report["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["tenant_id"] != "acme-corp" {
		t.Fatalf("event did not survive restart: %s", raw)
	}

	archive, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(archive)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 archived line, got %d", len(lines))
	}
	var archived map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &archived); err != nil {
		t.Fatalf("archive line is not JSON: %v", err)
	}
	if archived["redacted_entities"].([]any)[0] != "iban" || archived["payload_hash"] != testHash {
		t.Errorf("unexpected archived event: %v", archived)
	}
}
