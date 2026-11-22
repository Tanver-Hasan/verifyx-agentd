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
