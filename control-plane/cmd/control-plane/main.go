// Command control-plane runs the minimal audit control plane: it ingests
// data-sparse audit events (POST /events) into SQLite plus a JSONL archive and
// serves an audit report (GET /report) as JSON or HTML.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"llm-audit-suite/control-plane/internal/server"
	"llm-audit-suite/control-plane/internal/store"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flags := flag.NewFlagSet("control-plane", flag.ContinueOnError)
	addr := flags.String("addr", envOr("CONTROL_PLANE_ADDR", ":8090"),
		"listen address (env CONTROL_PLANE_ADDR)")
	dbPath := flags.String("db", envOr("CONTROL_PLANE_DB", "data/control-plane.db"),
		"SQLite database path (env CONTROL_PLANE_DB)")
	jsonlPath := flags.String("jsonl", envOr("CONTROL_PLANE_JSONL", "data/events.jsonl"),
		"append-only JSONL archive path; empty disables it (env CONTROL_PLANE_JSONL)")
	showVersion := flags.Bool("version", false, "print version and exit")
	flags.Usage = func() {
		out := flags.Output()
		fmt.Fprintf(out, "control-plane %s - data-sparse LLM audit ingestion and reporting\n\n", version)
		fmt.Fprintln(out, "Endpoints:")
		fmt.Fprintln(out, "  POST /events   ingest one event object or an array of events")
		fmt.Fprintln(out, "  GET  /report   audit report (?format=json|html, ?tenant_id=, ?workflow_id=)")
		fmt.Fprintln(out, "  GET  /healthz  liveness probe")
		fmt.Fprintln(out, "\nFlags:")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Println("control-plane", version)
		return 0
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "control-plane: unexpected argument %q\n", flags.Arg(0))
		return 2
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := store.Open(*dbPath, *jsonlPath, log)
	if err != nil {
		log.Error("cannot open store", "error", err)
		return 1
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Error("closing store failed", "error", err)
		}
	}()

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Error("cannot listen", "addr", *addr, "error", err)
		return 1
	}

	httpServer := &http.Server{
		Handler:           server.New(st, log).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		log.Info("shutdown requested")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Error("graceful shutdown failed", "error", err)
		}
	}()

	log.Info("control-plane listening", "version", version, "addr", listener.Addr().String(),
		"db", *dbPath, "jsonl", *jsonlPath)

	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("http server failed", "error", err)
		return 1
	}
	if ctx.Err() != nil {
		<-shutdownDone
	}
	log.Info("control-plane stopped")
	return 0
}

func envOr(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok && value != "" {
		return value
	}
	return fallback
}
