//go:build windows

package main

import (
	"io"
	"os/exec"

	"github.com/UserExistsError/conpty"
)

type Shell interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	PID() int
}

type winShell struct {
	cpty *conpty.ConPty
}

var winProfileMap = map[string]string{
	"pwsh":       "pwsh.exe",
	"powershell": "powershell.exe",
	"cmd":        "cmd.exe",
	"wsl":        "wsl.exe",
}

func AvailableProfiles() []string {
	order := []string{"pwsh", "powershell", "cmd", "wsl"}
	var out []string
	for _, name := range order {
		if _, err := exec.LookPath(winProfileMap[name]); err == nil {
			out = append(out, name)
		}
	}
	return out
}

func SpawnShell(profile, cwd string, cols, rows int) (Shell, error) {
	exe, ok := winProfileMap[profile]
	if !ok {
		exe = "powershell.exe"
		if _, err := exec.LookPath("pwsh.exe"); err == nil {
			exe = "pwsh.exe"
		}
	}
	opts := []conpty.ConPtyOption{
		conpty.ConPtyDimensions(max(cols, 20), max(rows, 5)),
	}
	if cwd != "" {
		opts = append(opts, conpty.ConPtyWorkDir(cwd))
	}
	cpty, err := conpty.Start(exe, opts...)
	if err != nil {
		return nil, err
	}
	return &winShell{cpty: cpty}, nil
}

func (w *winShell) Read(p []byte) (int, error)  { return w.cpty.Read(p) }
func (w *winShell) Write(p []byte) (int, error) { return w.cpty.Write(p) }
func (w *winShell) PID() int                    { return w.cpty.Pid() }
func (w *winShell) Resize(cols, rows int) error { return w.cpty.Resize(max(cols, 20), max(rows, 5)) }
func (w *winShell) Close() error                { return w.cpty.Close() }
