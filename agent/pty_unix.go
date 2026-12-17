//go:build !windows

package main

import (
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

type Shell interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	PID() int
}

type unixShell struct {
	cmd  *exec.Cmd
	ptmx *os.File
}

func AvailableProfiles() []string {
	candidates := []string{"zsh", "bash", "sh"}
	var out []string
	for _, bin := range candidates {
		if _, err := exec.LookPath(bin); err == nil {
			out = append(out, bin)
		}
	}
	return out
}

func SpawnShell(profile, cwd string, cols, rows int) (Shell, error) {
	bin := os.Getenv("SHELL")
	if profile != "" {
		if resolved, err := exec.LookPath(profile); err == nil {
			bin = resolved
		}
	}
	if bin == "" {
		bin = "/bin/sh"
	}
	cmd := exec.Command(bin, "-l")
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "COLORTERM=truecolor")
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(max(cols, 20)),
		Rows: uint16(max(rows, 5)),
	})
	if err != nil {
		return nil, err
	}
	return &unixShell{cmd: cmd, ptmx: ptmx}, nil
}

func (u *unixShell) Read(p []byte) (int, error)  { return u.ptmx.Read(p) }
func (u *unixShell) Write(p []byte) (int, error) { return u.ptmx.Write(p) }
func (u *unixShell) PID() int                    { return u.cmd.Process.Pid }

func (u *unixShell) Resize(cols, rows int) error {
	return pty.Setsize(u.ptmx, &pty.Winsize{
		Cols: uint16(max(cols, 20)),
		Rows: uint16(max(rows, 5)),
	})
}

func (u *unixShell) Close() error {
	_ = u.ptmx.Close()
	if u.cmd.Process != nil {
		_ = u.cmd.Process.Signal(syscall.SIGTERM)
		go func() { _ = u.cmd.Wait() }()
	}
	return nil
}
