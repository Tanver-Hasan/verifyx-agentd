package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
)

func TestLogRoutePersistFailures(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const secretPath = "/var/lib/agent/routes.json.fail-closed"
	err := errors.Join(errors.New("routes fetch: HTTP 401"),
		&allowlist.PersistError{Step: allowlist.PersistStepMarker, Err: errors.New("open " + secretPath + ": no space left")},
		&allowlist.PersistError{Step: allowlist.PersistStepRoutes, Err: errors.New("rename failed")})
	logRoutePersistFailures("con_1", err)
	out := buf.String()
	if strings.Count(out, `"event":"agentd_routes_persist_failed"`) != 2 ||
		!strings.Contains(out, `"step":"fail_closed_marker"`) || !strings.Contains(out, `"step":"routes_file"`) {
		t.Fatalf("logs = %s", out)
	}
	if strings.Contains(out, secretPath) || strings.Contains(out, "no space") {
		t.Fatalf("log carries the error text: %s", out)
	}

	buf.Reset()
	logRoutePersistFailures("con_1", errors.New("routes fetch: HTTP 502"))
	logRoutePersistFailures("con_1", nil)
	if buf.Len() != 0 {
		t.Fatalf("unexpected log: %s", buf.String())
	}
}
