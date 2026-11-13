package main

import (
	"time"

	"wheelplay-go/internal/config"
	"wheelplay-go/internal/controller"
	"wheelplay-go/internal/domain"
	"wheelplay-go/internal/topology"
	"wheelplay-go/internal/web"
)

// setupTopology wires the pure-AP topology: the Wi-Fi radio stays in AP mode,
// the hotspot identity handed to the iPhone comes from hostapd.conf, and the
// certificate renewal rides on Bluetooth PAN tethered to the iPhone.
func setupTopology(cfg *config.Config, manager *domain.Manager, ctrl *controller.Controller, session *web.Session, logger func(string, ...any)) *topology.RenewScheduler {
	if !cfg.BtTetherEnabled {
		return nil
	}
	tether := topology.NewBtTether(cfg.BtTetherDeviceMAC, func(msg string) { logger("%s", msg) })
	scheduler := topology.NewRenewScheduler(
		tether,
		time.Duration(cfg.RenewalWindowHours)*time.Hour,
		cfg.RenewOnlyIdle,
		func() bool { return session.Streaming() },
		manager.CheckOnce,
		func(msg string) { logger("%s", msg) },
	)
	scheduler.NextInterval = manager.NextCheckInterval
	go scheduler.Run()
	return scheduler
}
