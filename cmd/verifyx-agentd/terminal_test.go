package main

import (
	"strings"
	"testing"
)

func TestReadLine(t *testing.T) {
	for in, want := range map[string]string{"pw\n": "pw", "pw\r\nrest": "pw", "with space \n": "with space ", "noeol": "noeol"} {
		got, err := readLine(strings.NewReader(in))
		if err != nil || string(got) != want {
			t.Fatalf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "\n", "\r\n", strings.Repeat("x", 2000) + "\n"} {
		if _, err := readLine(strings.NewReader(in)); err == nil {
			t.Fatalf("%q accepted", in[:min(len(in), 8)])
		}
	}
}
