package store

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"llm-audit-suite/control-plane/internal/event"
)

const testHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func sampleEvents() []event.Event {
	return []event.Event{
		{
			TenantID: "acme-corp", WorkflowID: "invoice-extraction", Provider: "openai",
			PolicyAction: event.ActionRedacted, RedactedEntities: []string{"iban"},
			PayloadHash: testHash, Timestamp: "2026-01-02T15:04:05Z",
		},
		{
			TenantID: "globex-eu", WorkflowID: "support-chat", Provider: "anthropic",
			PolicyAction: event.ActionAllowed, RedactedEntities: []string{},
			PayloadHash: testHash, Timestamp: "2026-01-02T15:04:06Z",
		},
	}
}

func newTestStore(t *testing.T) (*Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nested", "control-plane.db")
	jsonlPath := filepath.Join(dir, "nested", "events.jsonl")
	st, err := Open(dbPath, jsonlPath, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath, jsonlPath
}

func TestInsertAndListRoundTrip(t *testing.T) {
	st, _, _ := newTestStore(t)
	ctx := context.Background()

	if err := st.Insert(ctx, sampleEvents()); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	all, err := st.List(ctx, Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 events, got %d", len(all))
	}
	if all[0].TenantID != "acme-corp" || all[0].PolicyAction != event.ActionRedacted {
		t.Fatalf("unexpected first event: %+v", all[0])
	}
	if strings.Join(all[0].RedactedEntities, ",") != "iban" {
		t.Fatalf("entities not persisted: %v", all[0].RedactedEntities)
	}
	if all[1].RedactedEntities == nil || len(all[1].RedactedEntities) != 0 {
		t.Fatalf("empty entities must round-trip as []: %#v", all[1].RedactedEntities)
	}
	if all[0].ID == 0 || all[0].ID >= all[1].ID {
		t.Fatalf("ids must increase with insertion order: %d, %d", all[0].ID, all[1].ID)
	}
	if all[0].ReceivedAt == "" {
		t.Fatal("received_at must be stamped")
	}
}

func TestListFiltersByTenantAndWorkflow(t *testing.T) {
	st, _, _ := newTestStore(t)
	ctx := context.Background()
	if err := st.Insert(ctx, sampleEvents()); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	byTenant, err := st.List(ctx, Filter{TenantID: "globex-eu"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(byTenant) != 1 || byTenant[0].WorkflowID != "support-chat" {
		t.Fatalf("tenant filter returned %+v", byTenant)
	}

	byWorkflow, err := st.List(ctx, Filter{WorkflowID: "invoice-extraction"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(byWorkflow) != 1 || byWorkflow[0].TenantID != "acme-corp" {
		t.Fatalf("workflow filter returned %+v", byWorkflow)
	}

	none, err := st.List(ctx, Filter{TenantID: "acme-corp", WorkflowID: "support-chat"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("expected no events, got %d", len(none))
	}
}

func TestJSONLArchiveIsAppendOnlyAndSparse(t *testing.T) {
	st, _, jsonlPath := newTestStore(t)
	ctx := context.Background()
	if err := st.Insert(ctx, sampleEvents()); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if err := st.Insert(ctx, sampleEvents()[:1]); err != nil {
		t.Fatalf("second Insert: %v", err)
	}

	raw, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 archived lines, got %d", len(lines))
	}

	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("archive line is not JSON: %v", err)
	}
	for _, key := range []string{"tenant_id", "workflow_id", "provider", "policy_action", "redacted_entities", "payload_hash", "timestamp", "id", "received_at"} {
		if _, ok := first[key]; !ok {
			t.Errorf("archive line missing %q", key)
		}
	}
	// Exactly the sparse schema plus bookkeeping — nothing free-form.
	if len(first) != 9 {
		t.Errorf("archive line has %d fields, want 9: %v", len(first), first)
	}
}

func TestOpenReusesExistingDatabase(t *testing.T) {
	st, dbPath, jsonlPath := newTestStore(t)
	ctx := context.Background()
	if err := st.Insert(ctx, sampleEvents()); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(dbPath, jsonlPath, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	events, err := reopened.List(ctx, Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected persisted events after reopen, got %d", len(events))
	}
}

func TestStoreSurvivesArchiveFailure(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "events.jsonl"), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Simulate an unwritable archive after startup: the SQLite commit must
	// still succeed and the events must remain queryable.
	if err := st.jsonl.Close(); err != nil {
		t.Fatalf("close archive handle: %v", err)
	}
	if err := st.Insert(context.Background(), sampleEvents()); err != nil {
		t.Fatalf("Insert must not fail because of the archive: %v", err)
	}
	events, err := st.List(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
}
