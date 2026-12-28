package monitors

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/events"
)

type usbPolicy struct {
	Blocked []string `json:"blocked"`
}

type pendingUSBEntry struct {
	deviceID   string
	deviceName string
	devicePath string
	decide     chan string // buffered(1): receives "allow" or "block"
	once       sync.Once
}

// resolve records the first user decision for this device. Later clicks are
// ignored, so a double-press cannot close a channel twice or overwrite the
// outcome chosen by the user.
func (e *pendingUSBEntry) resolve(decision string) {
	e.once.Do(func() {
		e.decide <- decision
	})
}

type USBMonitor struct {
	eq      *events.Queue
	mu      sync.Mutex
	policy  usbPolicy
	pending map[string]*pendingUSBEntry
}

var globalUSBMonitor *USBMonitor

func NewUSBMonitor(eq *events.Queue) *USBMonitor {
	m := &USBMonitor{
		eq:      eq,
		pending: make(map[string]*pendingUSBEntry),
	}
	m.loadPolicy()
	globalUSBMonitor = m
	return m
}

func ApplyUSBDecision(deviceID, decision string) {
	if globalUSBMonitor == nil {
		return
	}
	globalUSBMonitor.mu.Lock()
	entry, ok := globalUSBMonitor.pending[deviceID]
	globalUSBMonitor.mu.Unlock()
	if !ok {
		return
	}
	entry.resolve(decision)
}

func (m *USBMonitor) Start(stop <-chan struct{}) {
	go m.watchUdev(stop)
	log.Println("[USBMonitor] Started.")
}

func (m *USBMonitor) watchUdev(stop <-chan struct{}) {
	cmd := exec.Command("udevadm", "monitor", "--udev", "--subsystem-match=usb")
	out, err := cmd.StdoutPipe()
	if err != nil {
		log.Printf("[USBMonitor] pipe error: %v", err)
		return
	}
	if err := cmd.Start(); err != nil {
		log.Printf("[USBMonitor] start error: %v", err)
		return
	}
	defer cmd.Process.Kill()
	go func() {
		<-stop
		cmd.Process.Kill()
	}()

	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		devicePath, ok := parseUdevAddEvent(scanner.Text())
		if !ok {
			continue
		}
		go m.handleNewUSB(devicePath)
	}
}

// parseUdevAddEvent extracts the device path from a `udevadm monitor` line.
//
// Output shape differs between the KERNEL and UDEV streams:
//
//	KERNEL[1234.5678] add      /devices/.../usb1/1-3 (usb)
//	UDEV  [1234.567890] add      /devices/.../usb1/1-3 (usb)
//
// so the path is located by looking for the /devices/ token rather than by
// field position. It reports false for non-add events, non-USB events, and USB
// interface events (whose last path segment carries a ":" suffix, e.g. "1-3:1.0").
func parseUdevAddEvent(line string) (string, bool) {
	if !strings.Contains(line, "add") {
		return "", false
	}
	for _, f := range strings.Fields(line) {
		if !strings.HasPrefix(f, "/devices/") {
			continue
		}
		if !strings.Contains(f, "/usb") {
			return "", false
		}
		lastSeg := f[strings.LastIndex(f, "/")+1:]
		if strings.Contains(lastSeg, ":") {
			return "", false
		}
		return f, true
	}
	return "", false
}

func (m *USBMonitor) handleNewUSB(devicePath string) {
	deviceID := m.getDeviceFingerprint(devicePath)
	deviceName := m.getDeviceName(devicePath)
	isHID := m.isHIDKeyboard(devicePath)

	log.Printf("[USBMonitor] USB plugged: %s (HID=%v)", deviceName, isHID)

	// BadUSB / HID keyboard → instant permanent block
	if isHID {
		m.blockDevice(devicePath)
		m.ejectDevice(devicePath)
		m.addToBlocklist(deviceID)
		data := map[string]interface{}{
			"device_name": deviceName,
			"device_id":   deviceID,
			"reason":      "HID keyboard detected (possible BadUSB)",
		}
		m.eq.Put("HID_USB_DETECTED", data, "critical")
		alert.SendHTML(alert.FormatAlert("🚨 BadUSB / HID Keyboard — AUTO BLOCKED", "critical", data))
		return
	}

	// Previously blocked → auto block + eject, no question
	if m.isBlocked(deviceID) {
		m.blockDevice(devicePath)
		m.ejectDevice(devicePath)
		data := map[string]interface{}{"device_name": deviceName, "device_id": deviceID}
		m.eq.Put("USB_AUTO_BLOCKED", data, "high")
		alert.SendHTML(alert.FormatAlert("🔴 USB Auto-Blocked (Previously Blocked) — Drive Ejected", "high", data))
		return
	}

	// Unknown device → ask user
	entry := &pendingUSBEntry{
		deviceID:   deviceID,
		deviceName: deviceName,
		devicePath: devicePath,
		decide:     make(chan string, 1),
	}
	m.mu.Lock()
	m.pending[deviceID] = entry
	m.mu.Unlock()

	timeout := 60
	msg := fmt.Sprintf(
		"🔌 <b>USB Device Connected</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"🕐 <b>Time</b>   : <code>%s</code>\n"+
			"💾 <b>Device</b> : <code>%s</code>\n"+
			"🆔 <b>ID</b>     : <code>%s</code>\n\n"+
			"⏳ Auto-block in <b>%ds</b> if no response.\n\nChoose action:",
		time.Now().Format("2006-01-02 15:04:05"), deviceName, deviceID, timeout,
	)
	rows := [][]tgbotapi.InlineKeyboardButton{{
		tgbotapi.NewInlineKeyboardButtonData("✅ ALLOW", fmt.Sprintf("usb_allow:%s", deviceID)),
		tgbotapi.NewInlineKeyboardButtonData("❌ BLOCK", fmt.Sprintf("usb_block:%s", deviceID)),
	}}
	alert.SendWithButtons(msg, rows)

	timer := time.NewTimer(time.Duration(timeout) * time.Second)
	defer timer.Stop()
	decision := "block"
	select {
	case decision = <-entry.decide:
	case <-timer.C:
	}

	m.mu.Lock()
	delete(m.pending, deviceID)
	m.mu.Unlock()

	if decision == "allow" {
		// Session-only — NOT saved, will ask again next plug-in
		data := map[string]interface{}{"device_name": deviceName, "device_id": deviceID}
		m.eq.Put("USB_CONNECTED", data, "low")
		alert.SendHTML(fmt.Sprintf("✅ USB <b>ALLOWED</b>: <code>%s</code>\n(Will ask again next time)", deviceName))
	} else {
		// Permanent block — save + eject
		m.blockDevice(devicePath)
		m.ejectDevice(devicePath)
		m.addToBlocklist(deviceID)
		data := map[string]interface{}{"device_name": deviceName, "device_id": deviceID}
		m.eq.Put("USB_BLOCKED", data, "high")
		alert.SendHTML(fmt.Sprintf("❌ USB <b>BLOCKED</b>: <code>%s</code> — Drive ejected, permanently blocked", deviceName))
	}
}

func (m *USBMonitor) blockDevice(devicePath string) {
	base := strings.Replace(devicePath, "/devices/", "/sys/devices/", 1)
	os.WriteFile(base+"/authorized", []byte("0"), 0o644)
	log.Printf("[USBMonitor] Blocked device at %s", devicePath)
}

func (m *USBMonitor) ejectDevice(devicePath string) {
	base := strings.Replace(devicePath, "/devices/", "/sys/devices/", 1)
	findAndUnmountUSB(base)
	exec.Command("udisksctl", "power-off", "-b", devicePath).Run()
}

func findAndUnmountUSB(path string) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	for _, e := range entries {
		full := path + "/" + e.Name()
		if e.Name() == "block" {
			blockEntries, _ := os.ReadDir(full)
			for _, be := range blockEntries {
				dev := "/dev/" + be.Name()
				exec.Command("umount", "-l", dev).Run()
				log.Printf("[USBMonitor] Unmounted %s", dev)
			}
			return
		}
		findAndUnmountUSB(full)
	}
}

func (m *USBMonitor) getDeviceFingerprint(devicePath string) string {
	base := strings.Replace(devicePath, "/devices/", "/sys/devices/", 1)
	vendor, _ := os.ReadFile(base + "/idVendor")
	product, _ := os.ReadFile(base + "/idProduct")
	serial, _ := os.ReadFile(base + "/serial")
	v := strings.TrimSpace(string(vendor))
	p := strings.TrimSpace(string(product))
	s := strings.TrimSpace(string(serial))
	if v == "" && p == "" {
		return devicePath
	}
	return fmt.Sprintf("%s:%s:%s", v, p, s)
}

func (m *USBMonitor) getDeviceName(devicePath string) string {
	base := strings.Replace(devicePath, "/devices/", "/sys/devices/", 1)
	mfr, _ := os.ReadFile(base + "/manufacturer")
	prod, _ := os.ReadFile(base + "/product")
	m1 := strings.TrimSpace(string(mfr))
	p1 := strings.TrimSpace(string(prod))
	if m1 != "" && p1 != "" {
		return m1 + " " + p1
	}
	if p1 != "" {
		return p1
	}
	return devicePath
}

func (m *USBMonitor) isHIDKeyboard(devicePath string) bool {
	base := strings.Replace(devicePath, "/devices/", "/sys/devices/", 1)
	entries, err := os.ReadDir(base)
	if err != nil {
		return false
	}
	for _, e := range entries {
		class, _ := os.ReadFile(base + "/" + e.Name() + "/bInterfaceClass")
		proto, _ := os.ReadFile(base + "/" + e.Name() + "/bInterfaceProtocol")
		if strings.TrimSpace(string(class)) == "03" && strings.TrimSpace(string(proto)) == "01" {
			return true
		}
	}
	return false
}

func (m *USBMonitor) isBlocked(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.policy.Blocked {
		if b == id {
			return true
		}
	}
	return false
}

func (m *USBMonitor) addToBlocklist(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.policy.Blocked {
		if b == id {
			return
		}
	}
	m.policy.Blocked = append(m.policy.Blocked, id)
	m.savePolicy()
}

func (m *USBMonitor) UnblockDevice(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, b := range m.policy.Blocked {
		if b == id || strings.HasPrefix(b, id) {
			m.policy.Blocked = append(m.policy.Blocked[:i], m.policy.Blocked[i+1:]...)
			m.savePolicy()
			return true
		}
	}
	return false
}

func (m *USBMonitor) loadPolicy() {
	data, err := os.ReadFile(config.Cfg.Paths.USBPolicy)
	if err != nil {
		return
	}
	json.Unmarshal(data, &m.policy)
}

func (m *USBMonitor) savePolicy() {
	data, _ := json.MarshalIndent(m.policy, "", "  ")
	os.WriteFile(config.Cfg.Paths.USBPolicy, data, 0o644)
}
