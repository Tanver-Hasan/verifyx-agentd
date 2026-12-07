package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
)

type verifyRequestBody struct {
	Login           string        `json:"login"`
	LoginAttributes []string      `json:"login_attributes"`
	Password        *passwordBody `json:"password"`
	Attributes      []string      `json:"attributes"`
	Groups          string        `json:"groups"`
}

type passwordBody struct {
	KID  string  `json:"kid"`
	Enc  string  `json:"enc"`
	CT   string  `json:"ct"`
	KEM  *uint16 `json:"kem"`
	KDF  *uint16 `json:"kdf"`
	AEAD *uint16 `json:"aead"`
}

type verifyResponseBody struct {
	Result            string              `json:"result"`
	PasswordVerified  bool                `json:"password_verified"`
	User              *verifyUserBody     `json:"user,omitempty"`
	Groups            *[]VerifyGroup      `json:"groups,omitempty"`
	GroupsTruncated   bool                `json:"groups_truncated,omitempty"`
	GroupsFallback    string              `json:"groups_fallback,omitempty"`
	GroupsMechanism   string              `json:"groups_mechanism,omitempty"`
	RetryAfterSeconds int                 `json:"retry_after_seconds,omitempty"`
	AccountRef        string              `json:"account_ref,omitempty"`
	Directory         verifyDirectoryBody `json:"directory"`
}

type verifyUserBody struct {
	DN         string                    `json:"dn"`
	ObjectGUID string                    `json:"object_guid"`
	Attributes map[string]attributeValue `json:"attributes"`
}

type verifyDirectoryBody struct {
	Kind string `json:"kind"`
}

// VerifyResponseJSON renders a result in the wire form (also used by the
// CLI's --json output).
func VerifyResponseJSON(r *VerifyResult) ([]byte, error) {
	out := verifyResponseBody{Result: r.Result, PasswordVerified: r.PasswordVerified, RetryAfterSeconds: r.RetryAfterSeconds, Directory: verifyDirectoryBody{Kind: r.DirectoryKind}}
	if accountRefResults[r.Result] {
		out.AccountRef = r.AccountRef
	}
	if r.Result == ResultOK && r.User != nil {
		out.User = &verifyUserBody{DN: r.User.DN, ObjectGUID: r.User.ObjectGUID, Attributes: r.User.Attributes}
		if r.GroupsRequested {
			g := r.Groups
			if g == nil {
				g = []VerifyGroup{}
			}
			out.Groups = &g
			out.GroupsTruncated = r.GroupsTruncated
			out.GroupsFallback = r.GroupsFallback
			out.GroupsMechanism = r.GroupsMechanism
		}
	}
	return json.Marshal(out)
}

const maxKIDLength = 128

func decodeB64(s string, maxLen int) ([]byte, bool) {
	if s == "" || len(s) > base64.RawURLEncoding.EncodedLen(maxLen) {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

func (s *Server) handleVerify(ctx context.Context, w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified) {
	if s.keys == nil || s.cred == nil || len(s.cfg.LoginAttributes) == 0 {
		log.Warn("bridge_verify_rejected", "reason", "not_configured")
		writeError(w, http.StatusServiceUnavailable, "not_configured", reqID)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(verified.Body))
	dec.DisallowUnknownFields()
	var in verifyRequestBody
	reason := ""
	if err := dec.Decode(&in); err != nil {
		reason = "malformed_json"
	} else if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		reason = "trailing_data"
	} else if in.Password == nil {
		reason = "missing_password"
	} else if p := in.Password; (p.KEM != nil && *p.KEM != credkey.KEMID) || (p.KDF != nil && *p.KDF != credkey.KDFID) || (p.AEAD != nil && *p.AEAD != credkey.AEADID) {
		reason = "unsupported_suite"
	} else if p.KID == "" || len(p.KID) > maxKIDLength {
		reason = "bad_kid"
	}
	var enc, ct []byte
	if reason == "" {
		var ok1, ok2 bool
		enc, ok1 = decodeB64(in.Password.Enc, credkey.EncSize)
		ct, ok2 = decodeB64(in.Password.CT, credkey.MaxCiphertextSize)
		if !ok1 || !ok2 {
			reason = "bad_ciphertext_encoding"
		}
	}
	if reason != "" {
		log.Warn("bridge_verify_rejected", "reason", reason)
		writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		return
	}
	info, err1 := credkey.Info(s.cfg.ConnectorID, s.cfg.Issuer)
	aad, err2 := credkey.AAD(verified.JTI, in.Login)
	if err1 != nil || err2 != nil {
		log.Warn("bridge_verify_rejected", "reason", "bad_context")
		writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		return
	}
	password, err := s.keys.Open(in.Password.KID, enc, ct, info, aad)
	if err != nil {
		reason := "decrypt_failed"
		if errors.Is(err, credkey.ErrUnknownKID) {
			reason = "unknown_kid"
		}
		log.Warn("bridge_verify_rejected", "reason", reason)
		writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		return
	}
	res, err := s.verifyCredentials(ctx, log, VerifyRequest{
		Login: in.Login, LoginAttributes: in.LoginAttributes, Password: password,
		Attributes: in.Attributes, Groups: in.Groups,
	})
	clear(password) // VerifyCredentials clears it too; this covers early returns
	if err != nil {
		var br *badRequest
		switch {
		case errors.As(err, &br):
			log.Warn("bridge_verify_rejected", "reason", br.reason)
			writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		case errors.Is(err, ErrVerifyRateLimited):
			log.Warn("bridge_verify_rejected", "reason", "rate_limited")
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "rate_limited", reqID)
		case errors.Is(err, ErrVerifyBusy):
			log.Warn("bridge_verify_rejected", "reason", "busy")
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "busy", reqID)
		default:
			log.Warn("bridge_verify_rejected", "reason", "not_configured")
			writeError(w, http.StatusServiceUnavailable, "not_configured", reqID)
		}
		return
	}
	b, err := VerifyResponseJSON(res)
	if err != nil || len(b) > maxResponseBytes {
		log.Error("bridge_verify_encode_failed")
		writeError(w, http.StatusInternalServerError, "internal_error", reqID)
		return
	}
	writeRaw(w, http.StatusOK, b)
}
