package enroll

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	code   = "vxe_0123456789abcdef0123456789abcdef"
	legacy = "eyJhIjoiRkFLRS1MRUdBQ1kifQ" // a raw transport token, as older consoles showed
)

type reply struct {
	status  int
	body    string
	headers map[string]string
}

// server answers every enroll call with r and records the request body.
func server(t *testing.T, r reply) (*httptest.Server, *map[string]any, *atomic.Int32) {
	t.Helper()
	var got map[string]any
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Method != http.MethodPost || req.URL.Path != "/connectors/enroll" {
			http.Error(w, "nope", http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(req.Body)
		got = nil
		_ = json.Unmarshal(raw, &got)
		for k, v := range r.headers {
			w.Header().Set(k, v)
		}
		if r.status != 0 {
			w.WriteHeader(r.status)
		}
		_, _ = io.WriteString(w, r.body)
	}))
	t.Cleanup(srv.Close)
	return srv, &got, &calls
}

const okWithTransport = `{"connector_id":"conn_1","agent_token":"FAKE-AGENT","routes_url":"r","heartbeat_url":"h","transport_token":"FAKE-TRANSPORT-CRED"}`
const okNoTransport = `{"connector_id":"conn_1","agent_token":"FAKE-AGENT","routes_url":"r","heartbeat_url":"h"}`

func noSecret(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{code, legacy, "FAKE", "tunnel_token_invalid", "enrollment_code_field_required", "https_required"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error %q contains %q", err, s)
		}
	}
}

func TestEnrollmentCodeIsSentAsEnrollmentCode(t *testing.T) {
	srv, got, _ := server(t, reply{body: okWithTransport})
	res, err := Exchange(context.Background(), srv.URL, code) // httptest: http on 127.0.0.1
	if err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)["enrollment_code"] != code {
		t.Fatalf("request body = %v", *got)
	}
	if res.TransportToken != "FAKE-TRANSPORT-CRED" {
		t.Fatalf("credential = %q", res.TransportToken)
	}
}

// A raw transport token (or anything else without the vxe_ prefix) is
// refused with the fixed message before any request is made, whatever the
// control plane URL.
func TestNonCodeValueIsRefusedBeforeAnyRequest(t *testing.T) {
	srv, _, calls := server(t, reply{body: okWithTransport})
	for _, entered := range []string{legacy, "VXE_0123456789abcdef0123456789abcdef", " vxe_0123", "vx_0123", "tunnel-token"} {
		for _, u := range []string{srv.URL, "https://cp.example", "http://cp.example"} {
			_, err := Exchange(context.Background(), u, entered)
			if !errors.Is(err, ErrNotEnrollmentCode) {
				t.Errorf("%q to %s: err = %v", entered, u, err)
			}
			noSecret(t, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("%d request(s) sent for a value that is not an enrollment code", calls.Load())
	}
	const want = "Enrollment needs the one-time code from the console (vxe_…). Raw transport tokens are no longer accepted."
	if ErrNotEnrollmentCode.Error() != want {
		t.Fatalf("message = %q", ErrNotEnrollmentCode)
	}
}

func TestEnrollmentCodeWithoutTransportTokenFailsClosed(t *testing.T) {
	srv, _, _ := server(t, reply{body: okNoTransport})
	_, err := Exchange(context.Background(), srv.URL, code)
	if !errors.Is(err, ErrNoTransportToken) {
		t.Fatalf("err = %v", err)
	}
	noSecret(t, err)
}

func TestInvalidTransportTokenIsRefused(t *testing.T) {
	for _, v := range []string{`""`, `"  "`, `null`, `42`, `{"a":1}`, `["x"]`, `true`} {
		srv, _, _ := server(t, reply{body: `{"connector_id":"conn_1","agent_token":"FAKE-AGENT","transport_token":` + v + `}`})
		_, err := Exchange(context.Background(), srv.URL, code)
		if !errors.Is(err, ErrInvalidTransportToken) {
			t.Errorf("transport_token %s: err = %v", v, err)
		}
		noSecret(t, err)
	}
}

func TestCodeIsNeverSentOverPlainHTTPToARemoteHost(t *testing.T) {
	for _, u := range []string{"http://cp.example", "http://10.0.0.5:8080", "ftp://cp.example", "https://user:pw@cp.example", "not a url"} {
		_, err := Exchange(context.Background(), u, code)
		if !errors.Is(err, ErrInsecureControlPlane) {
			t.Errorf("%s: err = %v", u, err)
		}
		noSecret(t, err)
	}
	for _, u := range []string{"https://cp.example", "http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"} {
		if !secureURL(u) {
			t.Errorf("%s refused", u)
		}
	}
}

func TestErrorAnswersMapToFixedMessages(t *testing.T) {
	cases := []struct {
		r    reply
		want error
	}{
		{reply{status: 400, body: `{"error":"https_required"}`}, ErrHTTPSRequired},
		{reply{status: 400, body: `{"error":"enrollment_code_field_required"}`}, ErrMalformedRequest},
		{reply{status: 400, body: `{"error":"invalid_request"}`}, ErrMalformedRequest},
		{reply{status: 401, body: `{"error":"tunnel_token_invalid"}`}, ErrCodeNotAccepted},
		{reply{status: 409, body: `{"error":"conflict"}`}, ErrConflict},
		{reply{status: 429, body: `{}`, headers: map[string]string{"Retry-After": "30"}}, ErrRateLimited},
	}
	for _, tc := range cases {
		srv, _, _ := server(t, tc.r)
		_, err := Exchange(context.Background(), srv.URL, code)
		if !errors.Is(err, tc.want) {
			t.Errorf("%d %s: err = %v, want %v", tc.r.status, tc.r.body, err, tc.want)
		}
		noSecret(t, err)
	}
	srv, _, _ := server(t, reply{status: 429, headers: map[string]string{"Retry-After": "30"}})
	if _, err := Exchange(context.Background(), srv.URL, code); err == nil || !strings.Contains(err.Error(), "30 s") {
		t.Errorf("429 Retry-After not shown: %v", err)
	}
	srv, _, _ = server(t, reply{status: 500, body: `{"error":"boom FAKE"}`})
	_, err := Exchange(context.Background(), srv.URL, code)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("500: %v", err)
	}
	noSecret(t, err)
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	target, _, calls := server(t, reply{body: okWithTransport})
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/connectors/enroll", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	if _, err := Exchange(context.Background(), redirect.URL, code); err == nil {
		t.Fatal("a redirect was followed or accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("the code reached the redirect target")
	}
}

func TestParseErrorsQuoteNothing(t *testing.T) {
	for _, body := range []string{`not json FAKE-SECRET`, `{"connector_id":5,"agent_token":"FAKE-SECRET"}`, `{"agent_token":"FAKE-SECRET"}`} {
		srv, _, _ := server(t, reply{body: body})
		_, err := Exchange(context.Background(), srv.URL, code)
		if err == nil {
			t.Errorf("body %q accepted", body)
		}
		noSecret(t, err)
	}
}
