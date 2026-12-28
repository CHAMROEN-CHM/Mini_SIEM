// main.go — SIEM Tool for Linux
// Starts all monitors and the Telegram bot polling loop.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/commands"
	"siemtool/internal/detections"
	"siemtool/internal/events"
	"siemtool/internal/logging"
	"siemtool/internal/monitors"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "Path to config file")
	flag.Parse()

	// ── Load config ───────────────────────────────────────────────────────────
	// Validation failures are reported in full and exit non-zero so systemd
	// shows a readable reason instead of a bare crash.
	if err := config.Load(*cfgPath); err != nil {
		log.Printf("startup failed: %v", err)
		os.Exit(1)
	}

	// ── Logging ───────────────────────────────────────────────────────────────
	logFile := setupLogging()
	if logFile != nil {
		defer logFile.Close()
	}

	// ── Telegram bot ──────────────────────────────────────────────────────────
	alert.Init()

	// ── Event queue ───────────────────────────────────────────────────────────
	eq := events.NewQueue(500)
	defer eq.Close()

	// ── Stop channel ─────────────────────────────────────────────────────────
	stop := make(chan struct{})

	// ── Active monitors list (for startup/shutdown alert) ─────────────────────
	var activeMonitors []string

	// ── Start monitors based on config ────────────────────────────────────────
	cfg := config.Cfg.Monitors

	if cfg.Process {
		monitors.NewProcessMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "Process Monitor        ")
	}
	if cfg.Network {
		monitors.NewNetworkMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "Network Monitor        ")
	}
	if cfg.NetworkAdvanced {
		monitors.NewAdvancedNetworkMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "Adv Network Monitor    ")
	}
	if cfg.USB {
		monitors.NewUSBMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "USB Monitor            ")
	}
	if cfg.Shell {
		monitors.NewShellMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "Shell Monitor          ")
	}
	if cfg.App {
		monitors.NewAppMonitor().Start(stop)
		activeMonitors = append(activeMonitors, "App Monitor            ")
	}
	if cfg.Disk {
		monitors.NewDiskMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "Disk Monitor           ")
	}
	if cfg.Temperature {
		monitors.NewTempMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "Temperature Monitor    ")
	}
	if cfg.SSH {
		monitors.NewSSHMonitor(eq).Start(stop)
		activeMonitors = append(activeMonitors, "SSH Login Monitor      ")
	}
	if cfg.Power {
		pm := monitors.NewPowerMonitor(eq)
		pm.SendPowerOnAlert()
		pm.Start(stop)
		activeMonitors = append(activeMonitors, "Power Monitor          ")
	}

	// ── Detection engines ─────────────────────────────────────────────────────
	detections.NewNetworkRulesEngine(eq).Start(stop)
	activeMonitors = append(activeMonitors, "Network Rules Engine   ")
	detections.NewEndpointRulesEngine(eq).Start(stop)
	activeMonitors = append(activeMonitors, "Endpoint Rules Engine  ")

	// ── Telegram command polling ──────────────────────────────────────────────
	go commands.StartPolling(stop)
	activeMonitors = append(activeMonitors, "Telegram Command Bot   ")

	// ── Re-apply firewall blocks saved by /block ──────────────────────────────
	commands.ApplyStoredIPBlocks()

	// ── Startup alert ─────────────────────────────────────────────────────────
	log.Println("All monitors running. Press Ctrl+C to stop.")
	alert.SendStartup(activeMonitors)

	// ── Wait for signal ───────────────────────────────────────────────────────
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Println("Shutting down…")
	// Stop the monitors first, then queue the offline notice and wait for the
	// delivery worker to actually finish sending it before exiting.
	close(stop)
	alert.SendShutdown(activeMonitors)
	alert.Flush(5 * time.Second)
}

// setupLogging points the standard logger at the rotating app log. It returns
// the writer so main can close it, or nil when file logging is unavailable.
func setupLogging() *logging.RotatingFile {
	logPath := config.Cfg.Paths.LogFile
	f, err := logging.Open(logPath, config.Cfg.Logging.MaxMB, config.Cfg.Logging.Keep)
	if err != nil {
		log.Printf("Cannot open log file %s: %v — logging to stdout only", logPath, err)
		return nil
	}
	log.SetOutput(f)
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	return f
}
