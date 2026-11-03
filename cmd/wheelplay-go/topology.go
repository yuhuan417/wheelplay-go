package main

import (
	"fmt"
	"strings"
	"time"

	"wheelplay-go/internal/config"
	"wheelplay-go/internal/controller"
	"wheelplay-go/internal/domain"
	"wheelplay-go/internal/radio"
	"wheelplay-go/internal/topology"
	"wheelplay-go/internal/web"
)

// setupTopology wires the pure-AP topology: the Wi-Fi radio stays in AP mode,
// the hotspot identity handed to the iPhone comes from hostapd.conf, and the
// certificate renewal rides on Bluetooth PAN tethered to the iPhone.
func setupTopology(cfg *config.Config, power *radio.Power, manager *domain.Manager, ctrl *controller.Controller, session *web.Session, logger func(string, ...any)) *topology.RenewScheduler {
	// Boot: make sure the AP is up.
	power.EnsureHotspot()

	if !cfg.BtTetherEnabled {
		return nil
	}
	if strings.TrimSpace(cfg.BtTetherDeviceMAC) == "" {
		logger("bt-tether enabled but no device MAC configured")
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
	go scheduler.Run()
	return scheduler
}

// hotspotIdentityFromConfig reads the AP identity for the CarPlay handshake.
func hotspotIdentityFromConfig(cfg *config.Config) (topology.APIdentity, error) {
	id, err := topology.ReadHostapdIdentity(cfg.HostapdConf)
	if err != nil {
		return topology.APIdentity{}, fmt.Errorf("hostapd 配置不可读: %w", err)
	}
	return id, nil
}
