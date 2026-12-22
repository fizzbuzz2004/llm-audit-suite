package server

import (
	"embed"
	"html/template"
	"time"

	"llm-audit-suite/control-plane/internal/event"
	"llm-audit-suite/control-plane/internal/store"
)

//go:embed report.html
var reportFS embed.FS

var reportTemplate = template.Must(template.ParseFS(reportFS, "report.html"))

// ReportDisclaimer mirrors the wording used by llm-egress-audit reports.
const ReportDisclaimer = "Technical assessment only. Not legal advice or a GDPR certification. " +
	"This report contains audit metadata only: no prompts, completions, credentials or raw personal data are stored or shown."

// Report is the audit report returned by GET /report as JSON and rendered by
// the HTML view.
type Report struct {
	Report        string              `json:"report"`
	SchemaVersion string              `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	Filters       ReportFilters       `json:"filters"`
	Summary       Summary             `json:"summary"`
	Events        []store.StoredEvent `json:"events"`
	Disclaimer    string              `json:"disclaimer"`
}

// ReportFilters echoes the filters that were applied.
type ReportFilters struct {
	TenantID   string `json:"tenant_id,omitempty"`
	WorkflowID string `json:"workflow_id,omitempty"`
}

// Summary aggregates the events in a report. Maps in JSON; ActionRows and
// EntityRows give templates a stable, ordered view.
type Summary struct {
	Events             int            `json:"events"`
	EventsByAction     map[string]int `json:"events_by_action"`
	RedactionsByEntity map[string]int `json:"redactions_by_entity"`
	RedactedEvents     int            `json:"redacted_events"`
	DistinctTenants    int            `json:"distinct_tenants"`
	DistinctWorkflows  int            `json:"distinct_workflows"`
	FirstEventAt       string         `json:"first_event_at,omitempty"`
	LastEventAt        string         `json:"last_event_at,omitempty"`
}

// ActionCount is one row of the "events by policy action" breakdown.
type ActionCount struct {
	Action string
	Count  int
}

// EntityCount is one row of the "redactions by entity" breakdown.
type EntityCount struct {
	Entity string
	Count  int
}

// ActionRows returns every policy action in schema order, including zero
// counts, so the HTML summary always shows the full vocabulary.
func (s Summary) ActionRows() []ActionCount {
	rows := make([]ActionCount, 0, len(event.ActionValues))
	for _, action := range event.ActionValues {
		rows = append(rows, ActionCount{Action: string(action), Count: s.EventsByAction[string(action)]})
	}
	return rows
}

// EntityRows returns the allowed entity types that were redacted at least
// once, in schema order.
func (s Summary) EntityRows() []EntityCount {
	rows := make([]EntityCount, 0, len(event.AllowedEntities))
	for _, entity := range event.AllowedEntities {
		if count := s.RedactionsByEntity[entity]; count > 0 {
			rows = append(rows, EntityCount{Entity: entity, Count: count})
		}
	}
	return rows
}

func buildReport(events []store.StoredEvent, filter store.Filter, now time.Time) Report {
	summary := Summary{
		Events:             len(events),
		EventsByAction:     make(map[string]int, len(event.ActionValues)),
		RedactionsByEntity: make(map[string]int),
	}
	for _, action := range event.ActionValues {
		summary.EventsByAction[string(action)] = 0
	}

	tenants := make(map[string]struct{})
	workflows := make(map[string]struct{})
	for _, ev := range events {
		summary.EventsByAction[string(ev.PolicyAction)]++
		tenants[ev.TenantID] = struct{}{}
		workflows[ev.WorkflowID] = struct{}{}
		if len(ev.RedactedEntities) > 0 {
			summary.RedactedEvents++
		}
		for _, entity := range ev.RedactedEntities {
			summary.RedactionsByEntity[entity]++
		}
		// Stored timestamps are canonical UTC RFC 3339, so lexical comparison
		// is chronological.
		if summary.FirstEventAt == "" || ev.Timestamp < summary.FirstEventAt {
			summary.FirstEventAt = ev.Timestamp
		}
		if summary.LastEventAt == "" || ev.Timestamp > summary.LastEventAt {
			summary.LastEventAt = ev.Timestamp
		}
	}
	summary.DistinctTenants = len(tenants)
	summary.DistinctWorkflows = len(workflows)

	if events == nil {
		events = []store.StoredEvent{}
	}

	return Report{
		Report:        "llm-control-plane.audit_report",
		SchemaVersion: "1.0",
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		Filters:       ReportFilters{TenantID: filter.TenantID, WorkflowID: filter.WorkflowID},
		Summary:       summary,
		Events:        events,
		Disclaimer:    ReportDisclaimer,
	}
}
