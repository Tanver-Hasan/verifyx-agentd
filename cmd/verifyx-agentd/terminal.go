package main

import (
	"errors"
	"io"
)

// readLine reads one line (at most 1024 bytes of password) byte by byte, so
// nothing past the newline is consumed or buffered. The newline (and a
// preceding carriage return) is removed.
func readLine(r io.Reader) ([]byte, error) {
	// Preallocated so appends never copy the password to a new array.
	line := make([]byte, 0, 1027)
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			if len(line) > 1025 {
				clear(line)
				return nil, errors.New("password too long")
			}
			line = append(line, b[0])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			clear(line)
			return nil, errors.New("password read failed")
		}
	}
	line = trimNewline(append(line, '\n'))
	if len(line) == 0 {
		return nil, errors.New("the password is empty")
	}
	return line, nil
}
