//go:build !linux && !windows

package main

import "errors"

func stdinIsTerminal() bool { return false }

func readPasswordNoEcho(string) ([]byte, error) {
	return nil, errors.New("no terminal prompt on this platform; pass --password-file -")
}
