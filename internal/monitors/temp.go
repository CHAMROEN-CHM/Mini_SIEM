package monitors

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type TempMonitor struct {
	eq      *events.Queue
	alerted bool
}

func NewTempMonitor(eq *events.Queue) *TempMonitor {
	return &TempMonitor{eq: eq}
}

func (m *TempMonitor) Start(stop <-chan struct{}) {
	log.Println("[TempMonitor] Started.")
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		m.check()
		for {
			select {
			case <-stop:
				log.Println("[TempMonitor] Stopped.")
				return
			case <-ticker.C:
				m.check()
			}
		}
	}()
}

func (m *TempMonitor) check() {
	zones, err := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	if err != nil || len(zones) == 0 {
		return
	}

	threshold := config.Cfg.Thresholds.TempCelsius
	var maxTemp float64
	var maxZone string

	for _, zone := range zones {
		data, err := os.ReadFile(zone)
		if err != nil {
			continue
		}
		raw, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		if err != nil {
			continue
		}
		celsius := raw / 1000.0
		if celsius > maxTemp {
			maxTemp = celsius
			// Get zone type for nicer name
			typePath := filepath.Dir(zone) + "/type"
			typeData, _ := os.ReadFile(typePath)
			maxZone = strings.TrimSpace(string(typeData))
			if maxZone == "" {
				maxZone = filepath.Base(filepath.Dir(zone))
			}
		}
	}

	if maxTemp >= threshold {
		if !m.alerted {
			m.alerted = true
			data := map[string]interface{}{
				"zone":           maxZone,
				"temperature":    fmt.Sprintf("%.1f°C", maxTemp),
				"threshold":      fmt.Sprintf("%.1f°C", threshold),
				"warning":        "Laptop may throttle or shut down to protect hardware",
			}
			m.eq.Put("high_temperature", data, "high")
			msg := alert.FormatAlert("🌡️ High CPU Temperature Warning", "high", data)
			alert.SendHTML(msg)
			log.Printf("[TempMonitor] High temp: %.1f°C on zone %s", maxTemp, maxZone)
		}
	} else {
		m.alerted = false
	}
}
