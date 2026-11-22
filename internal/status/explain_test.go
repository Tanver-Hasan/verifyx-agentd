package status

import (
	"strings"
	"testing"
)

func TestEveryReasonHasAnExplanation(t *testing.T) {
	for _, code := range []string{
		ReasonTunnelStopped, ReasonTunnelNotRunning, ReasonTunnelNotReady, ReasonTunnelReadinessUnknown,
		ReasonHeartbeatFailing, ReasonRoutesFailClosed, ReasonLDAPUnreachable, ReasonJWKSUnavailable, ReasonClockSkew,
	} {
		e := Explain(code)
		if e.Summary == "" || e.Action == "" || strings.Contains(e.Summary, code) {
			t.Errorf("%s: %+v", code, e)
		}
	}
	if e := Explain("something_new"); !strings.Contains(e.Summary, "something_new") || e.Action == "" {
		t.Fatalf("unknown code: %+v", e)
	}
}
