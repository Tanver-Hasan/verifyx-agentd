package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
)

type resolveRequestBody struct {
	ObjectGUID string `json:"object_guid"`
	Groups     string `json:"groups"`
}

type resolveResponseBody struct {
	Result            string              `json:"result"`
	AccountEnabled    *bool               `json:"account_enabled,omitempty"`
	AccountStateKnown *bool               `json:"account_state_known,omitempty"`
	Groups            *[]VerifyGroup      `json:"groups,omitempty"`
	GroupsMechanism   string              `json:"groups_mechanism,omitempty"`
	GroupsTruncated   bool                `json:"groups_truncated,omitempty"`
	GroupsFallback    string              `json:"groups_fallback,omitempty"`
	RetryAfterSeconds int                 `json:"retry_after_seconds,omitempty"`
	Directory         verifyDirectoryBody `json:"directory"`
}

// ResolveResponseJSON renders a group lookup in the wire form.
func ResolveResponseJSON(r *ResolveResult) ([]byte, error) {
	out := resolveResponseBody{Result: r.Result, Directory: verifyDirectoryBody{Kind: r.DirectoryKind}}
	switch r.Result {
	case ResultOK:
		enabled, known := r.AccountEnabled, r.AccountStateKnown
		g := r.Groups
		if g == nil {
			g = []VerifyGroup{}
		}
		out.AccountEnabled, out.AccountStateKnown, out.Groups = &enabled, &known, &g
		out.GroupsMechanism, out.GroupsTruncated, out.GroupsFallback = r.GroupsMechanism, r.GroupsTruncated, r.GroupsFallback
	case ResultThrottled:
		out.RetryAfterSeconds = max(1, r.RetryAfterSeconds)
	}
	return json.Marshal(out)
}

func (s *Server) handleResolveGroups(ctx context.Context, w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified) {
	if s.cred == nil {
		log.Warn("bridge_resolve_rejected", "reason", "not_configured")
		writeError(w, http.StatusServiceUnavailable, "not_configured", reqID)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(verified.Body))
	dec.DisallowUnknownFields()
	var in resolveRequestBody
	reason := ""
	if err := dec.Decode(&in); err != nil {
		reason = "malformed_json"
	} else if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		reason = "trailing_data"
	}
	if reason != "" {
		log.Warn("bridge_resolve_rejected", "reason", reason)
		writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		return
	}
	res, err := s.resolveGroups(ctx, log, ResolveRequest{ObjectGUID: in.ObjectGUID, Groups: in.Groups})
	if err != nil {
		var br *badRequest
		switch {
		case errors.As(err, &br):
			log.Warn("bridge_resolve_rejected", "reason", br.reason)
			writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		case errors.Is(err, ErrVerifyRateLimited):
			log.Warn("bridge_resolve_rejected", "reason", "rate_limited")
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "rate_limited", reqID)
		case errors.Is(err, ErrVerifyBusy):
			log.Warn("bridge_resolve_rejected", "reason", "busy")
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "busy", reqID)
		default:
			log.Warn("bridge_resolve_rejected", "reason", "not_configured")
			writeError(w, http.StatusServiceUnavailable, "not_configured", reqID)
		}
		return
	}
	b, err := ResolveResponseJSON(res)
	if err != nil || len(b) > maxResponseBytes {
		log.Error("bridge_resolve_encode_failed")
		writeError(w, http.StatusInternalServerError, "internal_error", reqID)
		return
	}
	writeRaw(w, http.StatusOK, b)
}
