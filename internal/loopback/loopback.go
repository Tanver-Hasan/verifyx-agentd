// Package loopback holds the agent's one rule for local-only listeners: a
// listen address must name a loopback IP (or "localhost"), and a listener
// must actually be bound to a loopback IP before anything is served on it.
// The directory bridge and the status listener both use it.
package loopback

import (
	"fmt"
	"net"
)

// ValidateListen checks that listen is host:port with a loopback host:
// "localhost" or a loopback IP literal such as 127.0.0.1 or ::1.
func ValidateListen(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return fmt.Errorf("listen %q must be host:port", listen)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %q must be a loopback address", listen)
	}
	return nil
}

// IsLoopbackAddr reports whether a is a TCP address on a loopback IP. Use it
// on a listener's real address: "localhost" is resolved when listening, and
// the result is what must be checked.
func IsLoopbackAddr(a net.Addr) bool {
	addr, ok := a.(*net.TCPAddr)
	return ok && addr.IP.IsLoopback()
}
