// Package event defines the common, data-sparse audit event schema shared by
// the control plane and its producers (llm-gateway, demo scripts, adapters).
//
// An event never carries prompts, completions, credentials or raw PII. It only
// carries routing metadata, a policy verdict, the *categories* of redacted
// entities and a SHA-256 hash of the payload. Unknown JSON fields are rejected
// on purpose: a leaked "prompt" or "messages" field fails ingestion instead of
// being silently stored.
package event

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

// PolicyAction is the verdict the producer applied to the request.
type PolicyAction string

const (
	// ActionAllowed: forwarded unchanged, nothing redacted, nothing blocked.
	ActionAllowed PolicyAction = "allowed"
	// ActionRedacted: forwarded after PII was removed; at least one entity named.
	ActionRedacted PolicyAction = "redacted"
	// ActionBlocked: rejected by policy (guardrail or block-instead-of-redact).
	ActionBlocked PolicyAction = "blocked"
	// ActionFlagged: recorded by an assessment (e.g. llm-egress-audit finding).
	ActionFlagged PolicyAction = "flagged"
)

// Limits for one ingestion request.
const (
	MaxBatchEvents = 500
	MaxBodyBytes   = 1 << 20 // 1 MiB
	maxEntities    = 32
)

// AllowedEntities is the closed vocabulary for redacted_entities. The names
// match the PII detector categories already emitted by llm-gateway
// (set: "pii_categories" in the gateway metadata block). Values are categories
// only, never matched text.
var AllowedEntities = []string{
	"credit_card",
	"email",
	"iban",
	"ipv4",
	"phone",
	"secret",
	"ssn",
}

var entitySet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(AllowedEntities))
	for _, name := range AllowedEntities {
		set[name] = struct{}{}
	}
	return set
}()

// ActionValues lists every valid policy_action in a stable order.
var ActionValues = []PolicyAction{ActionAllowed, ActionRedacted, ActionBlocked, ActionFlagged}

var (
	tenantIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	workflowIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	providerRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	payloadHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// requiredFields is also the wire order documented in the schema.
var requiredFields = []string{
	"tenant_id",
	"workflow_id",
	"provider",
	"policy_action",
	"redacted_entities",
	"payload_hash",
	"timestamp",
}

var knownFields = func() map[string]struct{} {
	set := make(map[string]struct{}, len(requiredFields))
	for _, name := range requiredFields {
		set[name] = struct{}{}
	}
	return set
}()

// Event is one audit event. JSON tags define the complete wire schema; there
// are deliberately no free-form or extra fields.
type Event struct {
	TenantID         string       `json:"tenant_id"`
	WorkflowID       string       `json:"workflow_id"`
	Provider         string       `json:"provider"`
	PolicyAction     PolicyAction `json:"policy_action"`
	RedactedEntities []string     `json:"redacted_entities"`
	PayloadHash      string       `json:"payload_hash"`
	Timestamp        string       `json:"timestamp"`
}

// Canonicalize puts an event into its single stored form: deduplicated, sorted
// entity names, a non-nil entities slice and a UTC RFC 3339 timestamp. It does
// not validate; call Validate first.
func (e *Event) Canonicalize() {
	seen := make(map[string]struct{}, len(e.RedactedEntities))
	entities := make([]string, 0, len(e.RedactedEntities))
	for _, name := range e.RedactedEntities {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		entities = append(entities, name)
	}
	sort.Strings(entities)
	e.RedactedEntities = entities

	if parsed, err := time.Parse(time.RFC3339Nano, e.Timestamp); err == nil {
		e.Timestamp = parsed.UTC().Format(time.RFC3339Nano)
	}
}

// Validate checks every field and the cross-field rules. The returned error is
// always a *FieldError naming the offending field.
func (e *Event) Validate() *FieldError {
	if !ValidTenantID(e.TenantID) {
		return fieldErr("tenant_id", "must be 1-64 characters of [A-Za-z0-9._-], starting alphanumeric")
	}
	if !ValidWorkflowID(e.WorkflowID) {
		return fieldErr("workflow_id", "must be 1-128 characters of [A-Za-z0-9._:/-], starting alphanumeric")
	}
	if !providerRe.MatchString(e.Provider) {
		return fieldErr("provider", `must be 1-32 characters of lowercase [a-z0-9._-], starting alphanumeric (use "none" when no provider was selected)`)
	}
	if !validAction(e.PolicyAction) {
		return fieldErr("policy_action", `must be one of "allowed", "redacted", "blocked", "flagged"`)
	}
	if len(e.RedactedEntities) > maxEntities {
		return fieldErr("redacted_entities", fmt.Sprintf("at most %d entries are allowed", maxEntities))
	}
	for _, name := range e.RedactedEntities {
		if _, ok := entitySet[name]; !ok {
			return fieldErr("redacted_entities", fmt.Sprintf("unknown entity type %q; allowed: %s", name, strings.Join(AllowedEntities, ", ")))
		}
	}
	if !payloadHashRe.MatchString(e.PayloadHash) {
		return fieldErr("payload_hash", "must be 64 lowercase hex characters (SHA-256 of the payload)")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Timestamp); err != nil {
		return fieldErr("timestamp", "must be an RFC 3339 timestamp with timezone, e.g. 2026-01-02T15:04:05Z")
	}

	switch e.PolicyAction {
	case ActionAllowed:
		if len(e.RedactedEntities) > 0 {
			return fieldErr("redacted_entities", `must be empty when policy_action is "allowed"`)
		}
	case ActionRedacted:
		if len(e.RedactedEntities) == 0 {
			return fieldErr("redacted_entities", `must name at least one entity when policy_action is "redacted"`)
		}
	}
	return nil
}

func validAction(action PolicyAction) bool {
	for _, candidate := range ActionValues {
		if action == candidate {
			return true
		}
	}
	return false
}

// ValidTenantID reports whether value is an acceptable tenant_id.
func ValidTenantID(value string) bool { return tenantIDRe.MatchString(value) }

// ValidWorkflowID reports whether value is an acceptable workflow_id.
func ValidWorkflowID(value string) bool { return workflowIDRe.MatchString(value) }

// FieldError describes why a single event field was rejected.
type FieldError struct {
	Index  int
	Field  string
	Code   string
	Detail string
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("event %d: field %s: %s", e.Index, e.Field, e.Detail)
}

func fieldErr(field, detail string) *FieldError {
	return &FieldError{Field: field, Code: "invalid_field", Detail: detail}
}

// DecodeBatch parses and validates a request body. It accepts either one event
// object or a JSON array of event objects (the shape llm-gateway's HTTP audit
// sink sends). The first problem encountered is returned as a *FieldError;
// Index is -1 when the error is about the body as a whole.
func DecodeBatch(body []byte) ([]Event, *FieldError) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, bodyErr("invalid_body", "request body is empty; send one event object or an array of events")
	}

	var items []json.RawMessage
	switch trimmed[0] {
	case '[':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&items); err != nil {
			return nil, bodyErr("invalid_body", "request body is not valid JSON: "+err.Error())
		}
		if err := expectEOF(dec); err != nil {
			return nil, bodyErr("invalid_body", err.Error())
		}
	case '{':
		items = []json.RawMessage{json.RawMessage(trimmed)}
	default:
		return nil, bodyErr("invalid_body", "request body must be a JSON object or an array of objects")
	}

	if len(items) == 0 {
		return nil, bodyErr("invalid_body", "event array is empty")
	}
	if len(items) > MaxBatchEvents {
		return nil, bodyErr("too_many_events", fmt.Sprintf("at most %d events per request, got %d", MaxBatchEvents, len(items)))
	}

	events := make([]Event, 0, len(items))
	for index, raw := range items {
		parsed, ferr := parseOne(index, raw)
		if ferr != nil {
			return nil, ferr
		}
		events = append(events, parsed)
	}
	return events, nil
}

func parseOne(index int, raw json.RawMessage) (Event, *FieldError) {
	var zero Event

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return zero, &FieldError{Index: index, Code: "invalid_body", Detail: "each event must be a JSON object"}
	}

	var unknown []string
	for key := range fields {
		if _, ok := knownFields[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return zero, &FieldError{
			Index:  index,
			Field:  unknown[0],
			Code:   "unknown_field",
			Detail: fmt.Sprintf("field %q is not part of the event schema; prompts, completions and other free-form data are never accepted", unknown[0]),
		}
	}
	for _, key := range requiredFields {
		if _, ok := fields[key]; !ok {
			return zero, &FieldError{Index: index, Field: key, Code: "missing_field", Detail: "field is required"}
		}
	}

	if isJSONNull(fields["redacted_entities"]) {
		return zero, &FieldError{Index: index, Field: "redacted_entities", Code: "invalid_field", Detail: "must be an array of entity names (may be empty)"}
	}
	for _, key := range requiredFields {
		if key != "redacted_entities" && isJSONNull(fields[key]) {
			return zero, &FieldError{Index: index, Field: key, Code: "invalid_field", Detail: "must be a string, not null"}
		}
	}

	var ev Event
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		// Type mismatches, e.g. a number where a string is required.
		return zero, &FieldError{Index: index, Code: "invalid_body", Detail: "event does not match the schema: " + err.Error()}
	}

	if ferr := ev.Validate(); ferr != nil {
		ferr.Index = index
		return zero, ferr
	}
	ev.Canonicalize()
	return ev, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func expectEOF(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("unexpected data after the JSON value")
	}
	return nil
}

func bodyErr(code, detail string) *FieldError {
	return &FieldError{Index: -1, Code: code, Detail: detail}
}
