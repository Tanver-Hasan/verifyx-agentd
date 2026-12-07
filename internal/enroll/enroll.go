// Package enroll registers an agentd install with the VerifyX control plane.
//
// The administrator enters the connector's enrollment code (shown once in
// the VerifyX console). Exchange sends it to the control plane, which
// answers with the per-connector agent credential used for heartbeat and
// route sync and the credential the connector transport runs with. Neither
// the entered value nor any credential is ever echoed, logged or put in an
// error.
//
// Only an enrollment code (it starts with "vxe_") is accepted. Any other
// value, such as a raw transport token copied from an older console, is
// refused with ErrNotEnrollmentCode before any request: nothing is sent and
// nothing is written. A state file an older agent wrote from such a value
// keeps working for run; only new enrollment changed.
//
// Wire contract (POST {controlPlane}/connectors/enroll, no auth header). The
// request carries exactly one field:
//
//	{"enrollment_code": "vxe_<32 hex>"}
//
// Response 200:
//
//	{"connector_id": "...", "agent_token": "...", "routes_url": "...",
//	 "heartbeat_url": "...", "transport_token": "..."}
//
// Rules:
//
//   - transport_token present and a non-empty string: it is the transport
//     credential; the entered code is never stored.
//   - transport_token present but not a non-empty string: refused.
//   - no transport_token: refused (fail closed; the transport would
//     otherwise run with the code).
//
// An enrollment code is sent only to an https control plane URL (http only
// to a loopback host, for local development), checked before any request:
// the response carries secrets.
//
// Errors the control plane answers with ({"error": "<key>"}) are mapped to
// fixed messages; the key itself is never shown: 400 https_required, 400
// enrollment_code_field_required / invalid_request, 401, 409, 429.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
)

// CodePrefix starts every VerifyX enrollment code.
const CodePrefix = "vxe_"

// IsEnrollmentCode reports whether v is a VerifyX enrollment code, the only
// value Exchange accepts.
func IsEnrollmentCode(v string) bool { return strings.HasPrefix(v, CodePrefix) }

// Response is the control plane's enroll answer.
type Response struct {
	ConnectorID  string `json:"connector_id"`
	AgentToken   string `json:"agent_token"`
	RoutesURL    string `json:"routes_url"`
	HeartbeatURL string `json:"heartbeat_url"`
	// TransportToken is the transport credential the control plane issued.
	// Exchange returns a Response only when it is a non-empty string.
	TransportToken string `json:"-"`
}

// Errors. Their text is shown to the administrator; none quotes the entered
// value, a credential, or the control plane's error key.
var (
	ErrNotEnrollmentCode     = errors.New("Enrollment needs the one-time code from the console (vxe_…). Raw transport tokens are no longer accepted.")
	ErrInsecureControlPlane  = errors.New("the control plane URL must use https (http is allowed only for a loopback address); the enrollment code was not sent")
	ErrHTTPSRequired         = errors.New("the control plane requires https: use an https:// control plane URL")
	ErrMalformedRequest      = errors.New("the control plane refused the enrollment request as malformed: check that the whole enrollment code was entered, and that this agent version matches the control plane")
	ErrCodeNotAccepted       = errors.New("the enrollment code was not accepted: it may be wrong, already used, replaced, expired or the connector revoked")
	ErrConflict              = errors.New("the connector cannot be enrolled now (conflict): open a re-enrollment window for it in the VerifyX console, then enroll with the new enrollment code")
	ErrRateLimited           = errors.New("too many enrollment attempts: wait and try again")
	ErrInvalidTransportToken = errors.New("the control plane returned an invalid transport credential; enrollment refused and nothing was written")
	ErrNoTransportToken      = errors.New("the control plane did not return a transport credential for the enrollment code; it may be too old or misconfigured. Enrollment refused and nothing was written")
)

// Exchange posts the entered value to {controlPlane}/connectors/enroll and
// returns the credentials. They must not be logged.
func Exchange(ctx context.Context, controlPlane, entered string) (*Response, error) {
	controlPlane = strings.TrimRight(controlPlane, "/")
	if controlPlane == "" {
		return nil, fmt.Errorf("control plane URL is required")
	}
	if entered == "" {
		return nil, fmt.Errorf("enrollment code is required")
	}
	if !IsEnrollmentCode(entered) {
		return nil, ErrNotEnrollmentCode
	}
	if !secureURL(controlPlane) {
		return nil, ErrInsecureControlPlane
	}
	body, err := json.Marshal(map[string]string{"enrollment_code": entered})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		controlPlane+"/connectors/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the control plane URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")

	client := egress.Client(30 * time.Second)
	// Never follow a redirect: it could carry the code elsewhere.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enroll request failed: %s", egress.ErrorKind(err))
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, errors.New("enroll response could not be read")
	}
	if res.StatusCode != http.StatusOK {
		return nil, statusError(res, raw)
	}
	out, err := parseResponse(raw)
	if err != nil {
		return nil, err
	}
	if out.TransportToken == "" {
		return nil, ErrNoTransportToken
	}
	return out, nil
}

// secureURL reports whether u is https, or http to a loopback host.
func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return false
}

// statusError maps a non-200 answer to a fixed message.
func statusError(res *http.Response, raw []byte) error {
	var doc struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &doc)
	switch res.StatusCode {
	case http.StatusBadRequest:
		switch doc.Error {
		case "https_required":
			return ErrHTTPSRequired
		case "enrollment_code_field_required", "invalid_request":
			return ErrMalformedRequest
		}
	case http.StatusUnauthorized:
		return ErrCodeNotAccepted
	case http.StatusConflict:
		return ErrConflict
	case http.StatusTooManyRequests:
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 && s < 86400 {
			return fmt.Errorf("%w (retry after %d s)", ErrRateLimited, s)
		}
		return ErrRateLimited
	}
	return fmt.Errorf("enroll failed: HTTP %d", res.StatusCode)
}

// errNotJSON never quotes the body.
var errNotJSON = errors.New("enroll response is not the expected JSON")

// parseResponse decodes the answer. Its errors never quote the body.
func parseResponse(raw []byte) (*Response, error) {
	var out Response
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errNotJSON
	}
	var extra struct {
		TransportToken json.RawMessage `json:"transport_token"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		return nil, errNotJSON
	}
	if extra.TransportToken != nil {
		var s string
		if err := json.Unmarshal(extra.TransportToken, &s); err != nil || strings.TrimSpace(s) == "" {
			return nil, ErrInvalidTransportToken
		}
		out.TransportToken = s
	}
	if out.ConnectorID == "" || out.AgentToken == "" {
		return nil, fmt.Errorf("enroll response missing credentials")
	}
	return &out, nil
}
