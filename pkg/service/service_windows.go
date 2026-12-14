//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const winServiceName = "PeerGate"

type winHandler struct {
	run func(ctx context.Context) error
}

func (h *winHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-done:
			cancel()
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				return false, 1
			}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// RunIfService detects if the process was launched by Windows Service Control Manager.
func RunIfService(run func(ctx context.Context) error) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	return true, svc.Run(winServiceName, &winHandler{run: run})
}

func Install(cfg Config) error {
	var err error
	cfg, err = NormalizeConfig(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(winServiceName); err == nil {
		_, _ = existing.Control(svc.Stop)
		_ = existing.Delete()
		existing.Close()
		time.Sleep(500 * time.Millisecond)
	}

	s, err := m.CreateService(winServiceName, cfg.BinaryPath, mgr.Config{
		DisplayName: "PeerGate Zero-Trust Network Daemon",
		Description: "PeerGate private overlay network background service (zero Clash TUN conflict)",
		StartType:   mgr.StartAutomatic,
	}, DaemonArgs(cfg)...)
	if err != nil {
		return fmt.Errorf("create Windows service: %w", err)
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("start Windows service: %w", err)
	}
	return nil
}

func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(winServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	time.Sleep(300 * time.Millisecond)
	return s.Delete()
}

func Start() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(winServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Start()
}

func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(winServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = s.Control(svc.Stop)
	return err
}

func GetStatus() StatusInfo {
	st := StatusInfo{Manager: "windows-scm", UnitPath: winServiceName}
	m, err := mgr.Connect()
	if err != nil {
		st.Detail = "requires Administrator to query SCM"
		return st
	}
	defer m.Disconnect()
	s, err := m.OpenService(winServiceName)
	if err != nil {
		st.Detail = "not installed"
		return st
	}
	defer s.Close()
	st.Installed = true
	q, err := s.Query()
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	st.Running = q.State == svc.Running
	if st.Running {
		st.Detail = "running"
	} else {
		st.Detail = fmt.Sprintf("state=%d", q.State)
	}
	return st
}
