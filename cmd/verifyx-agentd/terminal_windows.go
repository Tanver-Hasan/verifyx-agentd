//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const enableEchoInput = 0x0004

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

func setConsoleMode(h syscall.Handle, mode uint32) error {
	r, _, e := procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	if r == 0 {
		return e
	}
	return nil
}

func stdinIsTerminal() bool {
	var m uint32
	return syscall.GetConsoleMode(syscall.Handle(os.Stdin.Fd()), &m) == nil
}

// readPasswordNoEcho prompts on the console (CONIN$/CONOUT$) with echo off
// and reads one line. Echo is restored on return.
func readPasswordNoEcho(prompt string) ([]byte, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no console to prompt on; pass --password-file -")
	}
	defer in.Close()
	out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		return nil, errors.New("no console to prompt on; pass --password-file -")
	}
	defer out.Close()
	h := syscall.Handle(in.Fd())
	var old uint32
	if err := syscall.GetConsoleMode(h, &old); err != nil {
		return nil, errors.New("no console to prompt on; pass --password-file -")
	}
	if err := setConsoleMode(h, old&^enableEchoInput); err != nil {
		return nil, err
	}
	defer func() { _ = setConsoleMode(h, old) }()
	fmt.Fprint(out, prompt)
	line, err := readLine(in)
	fmt.Fprintln(out)
	return line, err
}
