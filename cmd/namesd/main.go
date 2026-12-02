package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"names/internal/config"
	"names/internal/daemon"
	"names/internal/policy"
)

var version = "0.1.0-dev"

func main() {
	var (
		cfgPath = flag.String("config", "config/names.json", "path to runtime config")
		check   = flag.Bool("check", false, "validate config and policy, then exit")
		svcCmd  = flag.String("service", "", "Windows: install | uninstall | run")
		ver     = flag.Bool("version", false, "print version")
	)
	flag.Parse()
	if *ver {
		fmt.Println("namesd", version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	if *check {
		p, err := policy.Load(cfg.Policy)
		if err != nil {
			log.Error("policy", "err", err)
			os.Exit(1)
		}
		fmt.Printf("ok: policy %s (tenant %s, %d devices, %d rules, timezone %s)\n",
			p.Version, p.Tenant.ID, len(p.Devices), len(p.Rules), p.Settings.Timezone)
		return
	}

	if runtime.GOOS == "windows" && *svcCmd != "" {
		if err := windowsService(*svcCmd, "names", *cfgPath, log); err != nil {
			log.Error("service", "err", err)
			os.Exit(1)
		}
		return
	}

	d, err := daemon.New(cfg, version, log)
	if err != nil {
		log.Error("start", "err", err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := d.Run(ctx); err != nil {
		log.Error("run", "err", err)
		os.Exit(1)
	}
}
