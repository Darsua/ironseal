package tpm

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// SWTPMInstance manages an isolated software TPM 2.0 daemon over Unix sockets.
type SWTPMInstance struct {
	StateDir   string
	ServerSock string
	CtrlSock   string
	cmd        *exec.Cmd
}

func StartSWTPM(stateDir string) (*SWTPMInstance, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir swtpm state: %w", err)
	}
	inst := &SWTPMInstance{
		StateDir:   stateDir,
		ServerSock: filepath.Join(stateDir, "swtpm.sock"),
		CtrlSock:   filepath.Join(stateDir, "swtpm.ctrl"),
	}
	if err := inst.Start(); err != nil {
		return nil, err
	}
	return inst, nil
}

func (s *SWTPMInstance) Start() error {
	_ = os.Remove(s.ServerSock)
	_ = os.Remove(s.CtrlSock)

	cmd := exec.Command(
		"swtpm", "socket",
		"--tpm2",
		"--tpmstate", "dir="+s.StateDir,
		"--server", "type=unixio,path="+s.ServerSock,
		"--ctrl", "type=unixio,path="+s.CtrlSock,
		"--flags", "not-need-init,startup-clear",
	)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start swtpm: %w", err)
	}
	s.cmd = cmd

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", s.ServerSock, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = s.Stop()
	return fmt.Errorf("swtpm socket %s did not become ready", s.ServerSock)
}

func (s *SWTPMInstance) Stop() error {
	if s.cmd == nil || s.cmd.Process == nil {
		return nil
	}
	_ = s.cmd.Process.Kill()
	_ = s.cmd.Wait()
	s.cmd = nil
	return nil
}

func (s *SWTPMInstance) Restart() error {
	_ = s.Stop()
	return s.Start()
}
