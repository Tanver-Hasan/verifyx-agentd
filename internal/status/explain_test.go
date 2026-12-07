package status

import (
	"strings"
	"testing"
)

func TestEveryReasonHasAnExplanation(t *testing.T) {
	for _, code := range []string{
		ReasonTunnelStopped, ReasonTunnelNotRunning, ReasonTunnelNotReady, ReasonTunnelReadinessUnknown,
		ReasonHeartbeatFailing, ReasonRoutesFailClosed, ReasonLDAPUnreachable, ReasonJWKSUnavailable, ReasonClockSkew,
		ReasonRouteProxyNotForwarding,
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

func TestEveryReasonNamesAHop(t *testing.T) {
	for code, e := range explanations {
		if e.Hop == "" {
			t.Errorf("%s has no hop", code)
		}
	}
	s := Snapshot{}
	s.Bridge.LDAPErrorKind = "unavailable"
	if e := ExplainIn(ReasonLDAPUnreachable, s); e.Hop != HopDirectory {
		t.Fatalf("unavailable directory = %q", e.Hop)
	}
	s.Bridge.LDAPErrorKind = "bind_failed"
	if e := ExplainIn(ReasonLDAPUnreachable, s); e.Hop != HopServiceAccount || e.Action == "" {
		t.Fatalf("refused bind = %+v", e)
	}
	if e := ExplainIn(ReasonClockSkew, s); e != Explain(ReasonClockSkew) {
		t.Fatal("ExplainIn changed another reason")
	}
}
