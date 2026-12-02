//go:build !windows

package main

import (
	"fmt"
	"log/slog"
	"runtime"
)

func windowsService(string, string, string, *slog.Logger) error {
	return fmt.Errorf("service mode is Windows-only (running on %s)", runtime.GOOS)
}
