// Package server exposes the control plane HTTP surface:
//
//	POST /events   ingest one event object or an array of events
//	GET  /report   audit report as JSON (default) or HTML (?format=json|html)
//	GET  /healthz  liveness probe
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"llm-audit-suite/control-plane/internal/event"
	"llm-audit-suite/control-plane/internal/store"
)

// Server wires the HTTP handlers to a store.
type Server struct {
	store *store.Store
	log   *slog.Logger
	now   func() time.Time
}

// New returns a Server. A nil logger discards logs.
func New(st *store.Store, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Server{store: st, log: log, now: func() time.Time { return time.Now().UTC() }}
}

// Handler returns the HTTP handler with all routes registered. Method
// mismatches on known paths are answered with 405 by the ServeMux patterns.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /events", s.handleIngest)
	mux.HandleFunc("GET /report", s.handleReport)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return mux
}

type ingestResponse struct {
	Accepted int `json:"accepted"`
}

type errorResponse struct {
	Error  string `json:"error"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail"`
	Field  string `json:"field,omitempty"`
	Index  *int   `json:"index,omitempty"`
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	setCommonHeaders(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)

	body, err := readLimited(w, r, event.MaxBodyBytes)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_body", "payload_too_large",
				fmt.Sprintf("request body exceeds the %d byte limit", event.MaxBodyBytes), "", nil)
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "unreadable_body", "request body could not be read", "", nil)
		return
	}

	events, ferr := event.DecodeBatch(body)
	if ferr != nil {
		status := http.StatusUnprocessableEntity
		category := "invalid_event"
		if ferr.Code == "invalid_body" {
			status = http.StatusBadRequest
			category = "invalid_body"
		}
		var index *int
		if ferr.Index >= 0 {
			i := ferr.Index
			index = &i
		}
		s.log.Warn("event rejected",
			"status", status, "code", ferr.Code, "field", ferr.Field, "index", ferr.Index)
		writeError(w, status, category, ferr.Code, ferr.Detail, ferr.Field, index)
		return
	}

	if err := s.store.Insert(r.Context(), events); err != nil {
		s.log.Error("event ingestion failed", "error", err, "count", len(events))
		writeError(w, http.StatusInternalServerError, "storage_error", "storage_error",
			"events could not be stored", "", nil)
		return
	}

	s.log.Info("events ingested", "count", len(events))
	writeJSON(w, http.StatusCreated, ingestResponse{Accepted: len(events)})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w)

	query := r.URL.Query()
	filter := store.Filter{TenantID: query.Get("tenant_id"), WorkflowID: query.Get("workflow_id")}
	if filter.TenantID != "" && !event.ValidTenantID(filter.TenantID) {
		writeError(w, http.StatusBadRequest, "invalid_query", "invalid_query",
			"tenant_id filter is not a valid tenant id", "tenant_id", nil)
		return
	}
	if filter.WorkflowID != "" && !event.ValidWorkflowID(filter.WorkflowID) {
		writeError(w, http.StatusBadRequest, "invalid_query", "invalid_query",
			"workflow_id filter is not a valid workflow id", "workflow_id", nil)
		return
	}

	format := strings.ToLower(query.Get("format"))
	if format == "" {
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			format = "html"
		} else {
			format = "json"
		}
	}
	if format != "json" && format != "html" {
		writeError(w, http.StatusBadRequest, "invalid_query", "invalid_query",
			`format must be "json" or "html"`, "format", nil)
		return
	}

	events, err := s.store.List(r.Context(), filter)
	if err != nil {
		s.log.Error("report query failed", "error", err)
		writeError(w, http.StatusInternalServerError, "storage_error", "storage_error",
			"events could not be read", "", nil)
		return
	}
	report := buildReport(events, filter, s.now())

	switch format {
	case "html":
		var buf bytes.Buffer
		if err := reportTemplate.Execute(&buf, report); err != nil {
			s.log.Error("html report render failed", "error", err)
			writeError(w, http.StatusInternalServerError, "render_error", "render_error",
				"report could not be rendered", "", nil)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	default:
		body, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			s.log.Error("json report encode failed", "error", err)
			writeError(w, http.StatusInternalServerError, "render_error", "render_error",
				"report could not be encoded", "", nil)
			return
		}
		body = append(body, '\n')
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

func readLimited(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	defer r.Body.Close()
	reader := http.MaxBytesReader(w, r.Body, limit)
	var buf bytes.Buffer
	_, err := buf.ReadFrom(reader)
	return buf.Bytes(), err
}

func setCommonHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// Reports contain audit metadata; never let a browser or proxy cache them.
	w.Header().Set("Cache-Control", "no-store")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"error":"render_error","detail":"response could not be encoded"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func writeError(w http.ResponseWriter, status int, category, code, detail, field string, index *int) {
	writeJSON(w, status, errorResponse{
		Error:  category,
		Code:   code,
		Detail: detail,
		Field:  field,
		Index:  index,
	})
}
