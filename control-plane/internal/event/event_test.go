package event

import (
	"encoding/json"
	"strings"
	"testing"
)

const validHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validEvent() Event {
	return Event{
		TenantID:         "acme-corp",
		WorkflowID:       "invoice-extraction",
		Provider:         "openai",
		PolicyAction:     ActionRedacted,
		RedactedEntities: []string{"iban"},
		PayloadHash:      validHash,
		Timestamp:        "2026-01-02T15:04:05Z",
	}
}

func asJSON(t *testing.T, ev Event) string {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}

func TestDecodeBatchAcceptsSingleObjectAndArray(t *testing.T) {
	single, ferr := DecodeBatch([]byte(asJSON(t, validEvent())))
	if ferr != nil {
		t.Fatalf("single object rejected: %v", ferr)
	}
	if len(single) != 1 || single[0].TenantID != "acme-corp" {
		t.Fatalf("unexpected single decode: %+v", single)
	}

	array, ferr := DecodeBatch([]byte("[" + asJSON(t, validEvent()) + "," + asJSON(t, validEvent()) + "]"))
	if ferr != nil {
		t.Fatalf("array rejected: %v", ferr)
	}
	if len(array) != 2 {
		t.Fatalf("expected 2 events, got %d", len(array))
	}
}

func TestDecodeBatchRejectsUnknownFieldsSuchAsPrompt(t *testing.T) {
	body := `{"tenant_id":"acme-corp","workflow_id":"wf","provider":"openai","policy_action":"redacted",` +
		`"redacted_entities":["iban"],"payload_hash":"` + validHash + `","timestamp":"2026-01-02T15:04:05Z",` +
		`"prompt":"IBAN DE89 3704 0044 0532 0130 00"}`

	_, ferr := DecodeBatch([]byte(body))
	if ferr == nil {
		t.Fatal("expected unknown field \"prompt\" to be rejected")
	}
	if ferr.Code != "unknown_field" || ferr.Field != "prompt" {
		t.Fatalf("unexpected error: %+v", ferr)
	}
	if !strings.Contains(ferr.Detail, "prompt") {
		t.Fatalf("detail should name the field: %q", ferr.Detail)
	}
}

func TestDecodeBatchReportsMissingAndNullFields(t *testing.T) {
	raw := asJSON(t, validEvent())
	withoutHash := strings.Replace(raw, `"payload_hash":"`+validHash+`",`, "", 1)
	_, ferr := DecodeBatch([]byte(withoutHash))
	if ferr == nil || ferr.Code != "missing_field" || ferr.Field != "payload_hash" {
		t.Fatalf("expected missing payload_hash, got %+v", ferr)
	}

	withNull := strings.Replace(raw, `"redacted_entities":["iban"]`, `"redacted_entities":null`, 1)
	_, ferr = DecodeBatch([]byte(withNull))
	if ferr == nil || ferr.Field != "redacted_entities" || ferr.Code != "invalid_field" {
		t.Fatalf("expected null redacted_entities to be rejected, got %+v", ferr)
	}
}

func TestDecodeBatchRejectsBadJSONAndNonObjectBodies(t *testing.T) {
	cases := map[string]string{
		"empty":         "   ",
		"not json":      "tenant_id=acme",
		"empty array":   "[]",
		"trailing data": `[` + asJSON(t, validEvent()) + `] {}`,
	}
	for name, body := range cases {
		if _, ferr := DecodeBatch([]byte(body)); ferr == nil || ferr.Index != -1 {
			t.Errorf("%s: expected body-level error, got %+v", name, ferr)
		}
	}

	// A non-object element is reported at its index.
	_, ferr := DecodeBatch([]byte(`["x"]`))
	if ferr == nil || ferr.Index != 0 || ferr.Code != "invalid_body" {
		t.Errorf("array element that is not an object: got %+v", ferr)
	}
}

func TestDecodeBatchCapsBatchSize(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("[")
	one := asJSON(t, validEvent())
	for i := 0; i < MaxBatchEvents+1; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(one)
	}
	sb.WriteString("]")
	_, ferr := DecodeBatch([]byte(sb.String()))
	if ferr == nil || ferr.Code != "too_many_events" {
		t.Fatalf("expected too_many_events, got %+v", ferr)
	}
}

func TestValidationRules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Event)
		field  string
	}{
		{"tenant with space", func(e *Event) { e.TenantID = "acme corp" }, "tenant_id"},
		{"tenant too long", func(e *Event) { e.TenantID = strings.Repeat("a", 65) }, "tenant_id"},
		{"workflow with newline", func(e *Event) { e.WorkflowID = "wf\nnext" }, "workflow_id"},
		{"provider uppercase", func(e *Event) { e.Provider = "OpenAI" }, "provider"},
		{"provider empty", func(e *Event) { e.Provider = "" }, "provider"},
		{"unknown action", func(e *Event) { e.PolicyAction = "logged" }, "policy_action"},
		{"unknown entity", func(e *Event) { e.RedactedEntities = []string{"prompt"} }, "redacted_entities"},
		{"entity with value", func(e *Event) { e.RedactedEntities = []string{"DE89370400440532013000"} }, "redacted_entities"},
		{"too many entities", func(e *Event) { e.RedactedEntities = make([]string, 33) }, "redacted_entities"},
		{"hash too short", func(e *Event) { e.PayloadHash = "abc123" }, "payload_hash"},
		{"hash uppercase", func(e *Event) { e.PayloadHash = strings.ToUpper(validHash) }, "payload_hash"},
		{"timestamp without zone", func(e *Event) { e.Timestamp = "2026-01-02T15:04:05" }, "timestamp"},
		{"timestamp not a date", func(e *Event) { e.Timestamp = "yesterday" }, "timestamp"},
		{"allowed with entities", func(e *Event) {
			e.PolicyAction = ActionAllowed
			e.RedactedEntities = []string{"iban"}
		}, "redacted_entities"},
		{"redacted without entities", func(e *Event) { e.RedactedEntities = []string{} }, "redacted_entities"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := validEvent()
			tc.mutate(&ev)
			ferr := ev.Validate()
			if ferr == nil {
				t.Fatalf("expected validation error on %s", tc.field)
			}
			if ferr.Field != tc.field {
				t.Fatalf("expected field %s, got %s (%s)", tc.field, ferr.Field, ferr.Detail)
			}
		})
	}
}

func TestBlockedAndFlaggedMayCarryOrOmitEntities(t *testing.T) {
	for _, action := range []PolicyAction{ActionBlocked, ActionFlagged} {
		for _, entities := range [][]string{{}, {"secret"}} {
			ev := validEvent()
			ev.PolicyAction = action
			ev.RedactedEntities = entities
			if ferr := ev.Validate(); ferr != nil {
				t.Errorf("action %s with %v rejected: %v", action, entities, ferr)
			}
		}
	}
	ev := validEvent()
	ev.PolicyAction = ActionAllowed
	ev.RedactedEntities = []string{}
	if ferr := ev.Validate(); ferr != nil {
		t.Errorf("allowed with empty entities rejected: %v", ferr)
	}
}

func TestCanonicalizeDedupesSortsAndNormalizesTime(t *testing.T) {
	ev := validEvent()
	ev.RedactedEntities = []string{"phone", "iban", "phone", "email"}
	ev.Timestamp = "2026-01-02T16:04:05.123+01:00"
	if ferr := ev.Validate(); ferr != nil {
		t.Fatalf("unexpected validation error: %v", ferr)
	}
	ev.Canonicalize()

	want := []string{"email", "iban", "phone"}
	if strings.Join(ev.RedactedEntities, ",") != strings.Join(want, ",") {
		t.Fatalf("entities = %v, want %v", ev.RedactedEntities, want)
	}
	if ev.Timestamp != "2026-01-02T15:04:05.123Z" {
		t.Fatalf("timestamp = %q", ev.Timestamp)
	}
}

func TestCanonicalizeLeavesEmptySliceNonNull(t *testing.T) {
	ev := validEvent()
	ev.PolicyAction = ActionAllowed
	ev.RedactedEntities = nil
	ev.Canonicalize()
	if ev.RedactedEntities == nil {
		t.Fatal("redacted_entities must serialize as [] rather than null")
	}
}

func TestDecodeBatchIndexesTheFailingEvent(t *testing.T) {
	bad := validEvent()
	bad.PayloadHash = "not-a-hash"
	body := "[" + asJSON(t, validEvent()) + "," + asJSON(t, bad) + "]"
	_, ferr := DecodeBatch([]byte(body))
	if ferr == nil || ferr.Index != 1 || ferr.Field != "payload_hash" {
		t.Fatalf("expected error at index 1 on payload_hash, got %+v", ferr)
	}
}
