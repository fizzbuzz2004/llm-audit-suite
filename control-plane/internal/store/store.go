// Package store persists validated audit events twice: in SQLite (the query
// source for reports) and as one JSON line per event in an append-only JSONL
// file (the archive / hand-off format). Both hold exactly the same sparse event
// fields; no prompt or payload ever reaches this layer.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, no CGO needed

	"llm-audit-suite/control-plane/internal/event"
)

const schema = `
CREATE TABLE IF NOT EXISTS events (
	id                INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id         TEXT NOT NULL,
	workflow_id       TEXT NOT NULL,
	provider          TEXT NOT NULL,
	policy_action     TEXT NOT NULL CHECK (policy_action IN ('allowed', 'redacted', 'blocked', 'flagged')),
	redacted_entities TEXT NOT NULL, -- JSON array of entity categories
	payload_hash      TEXT NOT NULL,
	timestamp         TEXT NOT NULL, -- RFC 3339, UTC
	received_at       TEXT NOT NULL  -- RFC 3339, UTC
);
CREATE INDEX IF NOT EXISTS idx_events_tenant_timestamp ON events (tenant_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_workflow ON events (workflow_id);
`

// StoredEvent is an event as it is returned in reports and in the JSONL
// archive: the wire schema plus the ingestion bookkeeping fields.
type StoredEvent struct {
	ID               int64              `json:"id"`
	TenantID         string             `json:"tenant_id"`
	WorkflowID       string             `json:"workflow_id"`
	Provider         string             `json:"provider"`
	PolicyAction     event.PolicyAction `json:"policy_action"`
	RedactedEntities []string           `json:"redacted_entities"`
	PayloadHash      string             `json:"payload_hash"`
	Timestamp        string             `json:"timestamp"`
	ReceivedAt       string             `json:"received_at"`
}

// ShortHash returns the first 12 hex characters for compact display.
func (e StoredEvent) ShortHash() string {
	if len(e.PayloadHash) <= 12 {
		return e.PayloadHash
	}
	return e.PayloadHash[:12]
}

// Filter narrows a report query. Empty fields match everything.
type Filter struct {
	TenantID   string
	WorkflowID string
}

// Store owns the SQLite handle and the JSONL archive file.
type Store struct {
	db    *sql.DB
	jsonl *os.File
	log   *slog.Logger
	now   func() time.Time

	// mu serialises JSONL appends; SQLite writes are serialised by the
	// single-connection pool configured in Open.
	mu sync.Mutex
}

// Open creates or opens the SQLite database at dbPath and, unless jsonlPath is
// empty, the append-only JSONL archive at jsonlPath. Missing parent
// directories are created.
func Open(dbPath, jsonlPath string, log *slog.Logger) (*Store, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if dbPath == "" {
		return nil, errors.New("store: database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("store: create database directory: %w", err)
	}

	// modernc.org/sqlite applies query parameters itself (the DSN is not a
	// file: URI), so this works for Windows drive paths as well.
	dsn := dbPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open database: %w", err)
	}
	// One connection keeps writers from contending for the SQLite write lock
	// and keeps the per-connection PRAGMAs above in force. It also makes
	// ":memory:" databases behave predictably in tests.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: apply schema: %w", err)
	}

	s := &Store{db: db, log: log, now: func() time.Time { return time.Now().UTC() }}

	if jsonlPath != "" {
		if err := os.MkdirAll(filepath.Dir(jsonlPath), 0o750); err != nil {
			s.Close()
			return nil, fmt.Errorf("store: create archive directory: %w", err)
		}
		file, err := os.OpenFile(jsonlPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("store: open JSONL archive: %w", err)
		}
		s.jsonl = file
	}
	return s, nil
}

// Insert stores validated events in one SQLite transaction and then appends
// them to the JSONL archive. A failed archive append is logged and does not
// fail the request: SQLite has already committed, so the events are not lost.
func (s *Store) Insert(ctx context.Context, events []event.Event) error {
	if len(events) == 0 {
		return nil
	}
	receivedAt := s.now().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO events
			(tenant_id, workflow_id, provider, policy_action, redacted_entities, payload_hash, timestamp, received_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare insert: %w", err)
	}
	defer stmt.Close()

	archive := make([]StoredEvent, 0, len(events))
	for _, ev := range events {
		entities := ev.RedactedEntities
		if entities == nil {
			entities = []string{}
		}
		encoded, err := json.Marshal(entities)
		if err != nil {
			return fmt.Errorf("encode redacted_entities: %w", err)
		}
		result, err := stmt.ExecContext(ctx,
			ev.TenantID, ev.WorkflowID, ev.Provider, string(ev.PolicyAction),
			string(encoded), ev.PayloadHash, ev.Timestamp, receivedAt)
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		id, _ := result.LastInsertId()
		archive = append(archive, StoredEvent{
			ID:               id,
			TenantID:         ev.TenantID,
			WorkflowID:       ev.WorkflowID,
			Provider:         ev.Provider,
			PolicyAction:     ev.PolicyAction,
			RedactedEntities: entities,
			PayloadHash:      ev.PayloadHash,
			Timestamp:        ev.Timestamp,
			ReceivedAt:       receivedAt,
		})
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	s.appendArchive(archive)
	return nil
}

func (s *Store) appendArchive(events []StoredEvent) {
	if s.jsonl == nil {
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			s.log.Error("jsonl archive encode failed", "error", err)
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.jsonl.Write(buf.Bytes()); err != nil {
		s.log.Error("jsonl archive append failed", "path", s.jsonl.Name(), "error", err)
		return
	}
	if err := s.jsonl.Sync(); err != nil {
		s.log.Error("jsonl archive sync failed", "path", s.jsonl.Name(), "error", err)
	}
}

// List returns the stored events matching filter, oldest first (by event
// timestamp, then insertion order).
func (s *Store) List(ctx context.Context, filter Filter) ([]StoredEvent, error) {
	var query strings.Builder
	query.WriteString(`SELECT id, tenant_id, workflow_id, provider, policy_action, redacted_entities, payload_hash, timestamp, received_at FROM events`)

	var conditions []string
	var args []any
	if filter.TenantID != "" {
		conditions = append(conditions, "tenant_id = ?")
		args = append(args, filter.TenantID)
	}
	if filter.WorkflowID != "" {
		conditions = append(conditions, "workflow_id = ?")
		args = append(args, filter.WorkflowID)
	}
	if len(conditions) > 0 {
		query.WriteString(" WHERE ")
		query.WriteString(strings.Join(conditions, " AND "))
	}
	query.WriteString(" ORDER BY timestamp ASC, id ASC")

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("query events: %w", err)
	}
	defer rows.Close()

	events := make([]StoredEvent, 0)
	for rows.Next() {
		var (
			ev       StoredEvent
			action   string
			entities string
		)
		if err := rows.Scan(&ev.ID, &ev.TenantID, &ev.WorkflowID, &ev.Provider, &action,
			&entities, &ev.PayloadHash, &ev.Timestamp, &ev.ReceivedAt); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		ev.PolicyAction = event.PolicyAction(action)
		if err := json.Unmarshal([]byte(entities), &ev.RedactedEntities); err != nil {
			return nil, fmt.Errorf("decode redacted_entities of event %d: %w", ev.ID, err)
		}
		if ev.RedactedEntities == nil {
			ev.RedactedEntities = []string{}
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate events: %w", err)
	}
	return events, nil
}

// Close closes the archive file and the database.
func (s *Store) Close() error {
	var errs []error
	if s.jsonl != nil {
		if err := s.jsonl.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
