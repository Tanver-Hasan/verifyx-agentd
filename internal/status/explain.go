package status

// Explanation turns an overall reason code into plain words for people: which
// hop fails, what is wrong and what to do next. The status command and the
// local console both use it, so the wording lives in one place.
type Explanation struct {
	// Hop names the link in the chain that fails, in plain words (one of
	// the Hop constants).
	Hop string
	// Summary says what is wrong, in one sentence.
	Summary string
	// Action says what to do next, in one sentence.
	Action string
}

// Hops: the links between VerifyX and the directory, as people name them.
const (
	HopControlPlane   = "VerifyX control plane"
	HopNetwork        = "Connector network"
	HopDirectory      = "Directory server"
	HopServiceAccount = "Service account"
	HopSigningKeys    = "Signing keys"
	HopClock          = "This host's clock"
	HopRouteProxy     = "Route proxy"
	HopUnknown        = "Agent"
)

var explanations = map[string]Explanation{
	ReasonTunnelStopped: {
		Hop:     HopNetwork,
		Summary: "The tunnel is stopped, so VerifyX cannot reach anything through this connector.",
		Action:  "Restart the agent. If it stops again, read the agent log for agentd_tunnel_exited events.",
	},
	ReasonTunnelNotRunning: {
		Hop:     HopNetwork,
		Summary: "The connector transport is starting, or restarting after it exited.",
		Action:  "Wait a minute. If it keeps restarting, run doctor and read the last exit reason on the tunnel line.",
	},
	ReasonTunnelNotReady: {
		Hop:     HopNetwork,
		Summary: "The connector transport is running but has no connection to the VerifyX connector network.",
		Action:  "Run doctor and allow outbound TCP and UDP 7844 to the connector network endpoints listed in the README; QUIC must not be blocked.",
	},
	ReasonTunnelReadinessUnknown: {
		Hop:     HopNetwork,
		Summary: "The agent could not read the connector transport's readiness endpoint, so it cannot tell whether the tunnel is connected.",
		Action:  "Run doctor to check the connector transport (verifyx-transport, shipped beside the agent) and make sure nothing else uses its metrics port.",
	},
	ReasonHeartbeatFailing: {
		Hop:     HopControlPlane,
		Summary: "Heartbeats to the VerifyX control plane are failing, so the console may show this connector as offline.",
		Action:  "Run doctor to check HTTPS to the control plane, the proxy settings and the clock.",
	},
	ReasonRoutesFailClosed: {
		Hop:     HopControlPlane,
		Summary: "The route allow-list was emptied to deny every route, because it was revoked, invalid or unreadable.",
		Action:  "Check the connector in the VerifyX console; re-enroll if it was revoked or deleted.",
	},
	ReasonLDAPUnreachable: {
		Hop:     HopDirectory,
		Summary: "The directory bridge could not bind to or read the directory on its last health check.",
		Action:  "Run doctor with the bridge config to check the LDAP connection, certificate and service account.",
	},
	ReasonClockSkew: {
		Hop:     HopClock,
		Summary: "This host's clock differs from the VerifyX control plane's by more than two minutes, which makes signed tokens fail.",
		Action:  "Synchronise the clock with NTP (on Windows: w32tm /resync), then wait for the next heartbeat.",
	},
	ReasonRouteProxyNotForwarding: {
		Hop:     HopRouteProxy,
		Summary: "The local route proxy refuses every request: it is not serving, or the route allow-list is missing, emptied, or not confirmed by VerifyX within its maximum age.",
		Action:  "Run status to see route_proxy.refusing_reason; check route sync to the control plane (doctor) and that nothing else uses the proxy's port.",
	},
	ReasonJWKSUnavailable: {
		Hop:     HopSigningKeys,
		Summary: "The directory bridge could not fetch its issuer's signing keys, so it denies every request.",
		Action:  "Allow outbound HTTPS to the tenant issuer and run doctor with the bridge config.",
	},
}

// serviceAccountRefused refines ldap_unreachable when the last health check
// reached the directory but its bind was refused.
var serviceAccountRefused = Explanation{
	Hop:     HopServiceAccount,
	Summary: "The directory server answered, but it refused the bridge's service account.",
	Action:  "Check ldap.bind_dn and the bind password source in the bridge config, and whether the account is disabled, locked or has an expired password; then run doctor with the bridge config.",
}

// Explain returns the explanation for a reason code. An unknown code gets a
// generic explanation that still names it.
func Explain(code string) Explanation {
	if e, ok := explanations[code]; ok {
		return e
	}
	return Explanation{
		Hop:     HopUnknown,
		Summary: "The agent reported " + code + ".",
		Action:  "Run doctor and check the agent log.",
	}
}

// ExplainIn is Explain with the snapshot's detail: ldap_unreachable whose
// last health check failed at the bind names the service account rather
// than the directory server.
func ExplainIn(code string, s Snapshot) Explanation {
	if code == ReasonLDAPUnreachable && s.Bridge.LDAPErrorKind == "bind_failed" {
		return serviceAccountRefused
	}
	return Explain(code)
}
