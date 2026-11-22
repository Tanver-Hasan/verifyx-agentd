package loopback

import (
	"net"
	"testing"
)

func TestValidateListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:7393", "[::1]:7393", "localhost:1", "127.5.6.7:80"} {
		if err := ValidateListen(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:7393", ":7393", "[::]:7393", "10.0.0.1:7393", "example.com:7393", "127.0.0.1", "127.0.0.1:", ""} {
		if err := ValidateListen(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHostChecker(t *testing.T) {
	ok := HostChecker("127.0.0.1:7394")
	for _, h := range []string{"127.0.0.1:7394", "[::1]:7394", "localhost:7394"} {
		if !ok(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range []string{"", "127.0.0.1", "127.0.0.1:7393", "evil.example:7394", "LOCALHOST:7394", "localhost.:7394", "127.0.0.2:7394", "0x7f.1:7394", "[::ffff:127.0.0.1]:7394"} {
		if ok(h) {
			t.Errorf("%q accepted", h)
		}
	}
	if HostChecker("bad")("localhost:0") || HostChecker("127.0.0.1:0")("127.0.0.1:0") {
		t.Fatal("unbound or invalid listener accepted a host")
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	if !IsLoopbackAddr(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}) {
		t.Fatal("127.0.0.1 rejected")
	}
	if IsLoopbackAddr(&net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 1}) {
		t.Fatal("0.0.0.0 accepted")
	}
	if IsLoopbackAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}) {
		t.Fatal("non-TCP address accepted")
	}
}
