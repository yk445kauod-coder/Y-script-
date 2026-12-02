//go:build windows

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"names/internal/config"
	"names/internal/daemon"
)

func windowsService(cmd, name, cfgPath string, log *slog.Logger) error {
	switch cmd {
	case "install":
		return installService(name, cfgPath)
	case "uninstall":
		return uninstallService(name)
	case "run":
		isSvc, err := svc.IsWindowsService()
		if err != nil {
			return err
		}
		if !isSvc {
			return fmt.Errorf("not running as a Windows service; use `namesd -config ...` for console mode")
		}
		return svc.Run(name, &handler{cfgPath: cfgPath, log: log})
	default:
		return fmt.Errorf("unknown service command %q", cmd)
	}
}

type handler struct {
	cfgPath string
	log     *slog.Logger
}

func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	cfg, err := config.Load(h.cfgPath)
	if err != nil {
		h.log.Error("config", "err", err)
		return false, 1
	}
	d, err := daemon.New(cfg, version, h.log)
	if err != nil {
		h.log.Error("start", "err", err)
		return false, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := d.Run(ctx); err != nil {
			h.log.Error("run", "err", err)
		}
	}()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
			}
			return false, 0
		}
	}
	return false, 0
}

func installService(name, cfgPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	absCfg, _ := filepath.Abs(cfgPath)
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(name, exe, mgr.Config{
		DisplayName: "NAMES Gateway",
		Description: "Network access management: DHCP, DNS policy, daily quotas and kill switch.",
		StartType:   mgr.StartAutomatic,
	}, "-service", "run", "-config", absCfg)
	if err != nil {
		return err
	}
	defer s.Close()
	// Restart automatically on crash; the watchdog script adds a health check.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
	}, 86400)
	return s.Start()
}

func uninstallService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	time.Sleep(time.Second)
	return s.Delete()
}
