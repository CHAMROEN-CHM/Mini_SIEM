// internal/commands/handler.go
package commands

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	gopsnet "github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
	"siemtool/config"
	"siemtool/internal/alert"
	"siemtool/internal/monitors"
)

func StartPolling(stop <-chan struct{}) {
	// The bot connects in the background (startup must not block on Telegram),
	// so wait for it here instead of giving up when it isn't ready yet.
	bot := alert.Bot()
	if bot == nil {
		log.Println("[Commands] Waiting for Telegram bot to initialise…")
		for bot == nil {
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
				bot = alert.Bot()
			}
		}
		log.Println("[Commands] Telegram bot ready.")
	}
	u := tgbotapi.NewUpdate(0)
	u.Timeout = 60
	u.AllowedUpdates = []string{"message", "callback_query"}
	updates := bot.GetUpdatesChan(u)
	log.Println("[Commands] Telegram polling started.")
	for {
		select {
		case <-stop:
			bot.StopReceivingUpdates()
			log.Println("[Commands] Polling stopped.")
			return
		case update := <-updates:
			if update.Message != nil {
				handleMessage(update.Message)
			}
			if update.CallbackQuery != nil {
				handleCallback(update.CallbackQuery)
			}
		}
	}
}

func handleMessage(msg *tgbotapi.Message) {
	if msg.Chat.ID != config.Cfg.Telegram.ChatID {
		log.Printf("[Commands] Ignored message from unknown chat %d", msg.Chat.ID)
		return
	}
	text := strings.TrimSpace(msg.Text)
	log.Printf("[Commands] Received: %q", text)
	parts := strings.Fields(text)
	if len(parts) == 0 {
		return
	}
	cmd := strings.ToLower(parts[0])
	args := parts[1:]

	switch cmd {
	case "/status":
		alert.SendHTML(buildStatus())
	case "/top":
		alert.SendHTML(buildTopProcesses())
	case "/kill":
		if len(args) == 0 {
			alert.SendHTML("❌ Usage: <code>/kill &lt;pid&gt;</code>")
			return
		}
		killProcess(args[0])
	case "/killtop":
		killTopProcess()
	case "/netinfo":
		alert.SendHTML(buildNetInfo())
	case "/block":
		if len(args) == 0 {
			alert.SendHTML("❌ Usage: <code>/block &lt;ip&gt;</code>")
			return
		}
		blockIP(args[0])
	case "/unblock":
		if len(args) == 0 {
			alert.SendHTML("❌ Usage: <code>/unblock &lt;ip&gt;</code>")
			return
		}
		unblockIP(args[0])
	case "/monitor":
		if len(args) == 0 {
			state := "OFF 🟢 (you are at your laptop)"
			if monitors.MonitorActive() {
				state = "ON 🔴 (away mode — shell+USB monitoring active)"
			}
			alert.SendHTML(fmt.Sprintf("🛡️ Monitor mode: <b>%s</b>\n\nUse <code>/monitor on</code> or <code>/monitor off</code>", state))
			return
		}
		switch strings.ToLower(args[0]) {
		case "on":
			monitors.SetMonitor(true)
			alert.SendHTML("🔴 <b>Monitor ON</b> — Away mode activated.\nShell + USB events will now ask for Allow/Block.")
		case "off":
			monitors.SetMonitor(false)
			alert.SendHTML("🟢 <b>Monitor OFF</b> — You're back at your laptop.\nShell + USB monitoring paused.")
		default:
			alert.SendHTML("❌ Usage: <code>/monitor on</code> or <code>/monitor off</code>")
		}
	case "/blocklist":
		alert.SendHTML(listBlockedIPs())
	case "/shutdown":
		confirmAndRun("shutdown", "🛑 Shutting down…", "systemctl", "poweroff")
	case "/reboot":
		confirmAndRun("reboot", "🔄 Rebooting…", "systemctl", "reboot")
	case "/sleep":
		confirmAndRun("sleep", "😴 Suspending…", "systemctl", "suspend")
	case "/logout":
		confirmAndRun("logout", "👋 Logging out current user…", "loginctl", "terminate-user", "matt")
	case "/help":
		alert.SendHTML(helpText())
	}
}

func handleCallback(cb *tgbotapi.CallbackQuery) {
	if cb.Message == nil || cb.Message.Chat.ID != config.Cfg.Telegram.ChatID {
		return
	}
	data := cb.Data
	log.Printf("[Commands] Callback: %q", data)
	parts := strings.SplitN(data, ":", 2)
	if len(parts) != 2 {
		return
	}
	action, payload := parts[0], parts[1]
	switch action {
	case "shell_allow":
		pid, err := strconv.ParseInt(payload, 10, 32)
		if err == nil {
			monitors.ApplyShellDecision(int32(pid), "allow")
		}
	case "shell_block":
		pid, err := strconv.ParseInt(payload, 10, 32)
		if err == nil {
			monitors.ApplyShellDecision(int32(pid), "block")
		}
	case "usb_allow":
		monitors.ApplyUSBDecision(payload, "allow")
	case "usb_block":
		monitors.ApplyUSBDecision(payload, "block")
	case "block_ip":
		blockIP(payload)
	}
	if bot := alert.Bot(); bot != nil {
		ack := tgbotapi.NewCallback(cb.ID, "")
		bot.Request(ack)
	}
}

func buildStatus() string {
	cpuPcts, _ := cpu.Percent(500*time.Millisecond, false)
	vm, _ := mem.VirtualMemory()
	du, _ := disk.Usage("/")
	uptime := getUptime()
	iface, ip := config.PrimaryInterface()
	temp := readMaxTemp()
	cpuStr := "N/A"
	if len(cpuPcts) > 0 {
		cpuStr = fmt.Sprintf("%.1f%%", cpuPcts[0])
	}
	return fmt.Sprintf(
		"📊 <b>System Status</b>\n━━━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"💻 <b>Host</b>     : <code>%s</code>\n"+
			"🕐 <b>Uptime</b>   : <code>%s</code>\n"+
			"🌐 <b>IP</b>       : <code>%s</code> (<code>%s</code>)\n"+
			"━━━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"🖥️  <b>CPU</b>      : <code>%s</code>\n"+
			"🧠 <b>RAM</b>      : <code>%.1f%% (%.1f / %.1f GB)</code>\n"+
			"💾 <b>Disk /</b>   : <code>%.1f%% (%.1f / %.1f GB free)</code>\n"+
			"🌡️  <b>CPU Temp</b> : <code>%s</code>\n",
		config.Hostname, uptime, ip, iface, cpuStr,
		vm.UsedPercent, float64(vm.Used)/1e9, float64(vm.Total)/1e9,
		du.UsedPercent, float64(du.Free)/1e9, float64(du.Total)/1e9,
		temp,
	)
}

func buildTopProcesses() string {
	procs, err := process.Processes()
	if err != nil {
		return "❌ Could not list processes."
	}
	type pinfo struct {
		pid  int32
		name string
		cpu  float64
		mem  float32
	}
	var list []pinfo
	for _, p := range procs {
		cpu, _ := p.CPUPercent()
		memPct, _ := p.MemoryPercent()
		name, _ := p.Name()
		list = append(list, pinfo{p.Pid, name, cpu, memPct})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].cpu > list[j].cpu })
	if len(list) > 10 {
		list = list[:10]
	}
	var sb strings.Builder
	sb.WriteString("🔝 <b>Top 10 Processes by CPU</b>\n━━━━━━━━━━━━━━━━━━━━━━━━━━\n")
	for i, p := range list {
		sb.WriteString(fmt.Sprintf(
			"%d. <code>%-20s</code> PID:<code>%d</code> CPU:<code>%.1f%%</code> MEM:<code>%.1f%%</code>\n"+
				"   ➡️ <code>/kill %d</code> to terminate\n",
			i+1, p.name, p.pid, p.cpu, p.mem, p.pid,
		))
	}
	return sb.String()
}

func killProcess(pidStr string) {
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		alert.SendHTML(fmt.Sprintf("❌ Invalid PID: <code>%s</code>", pidStr))
		return
	}
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		alert.SendHTML(fmt.Sprintf("❌ Process PID <code>%d</code> not found.", pid))
		return
	}
	name, _ := p.Name()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		alert.SendHTML(fmt.Sprintf("❌ Failed to kill PID <code>%d</code>: %v", pid, err))
		return
	}
	alert.SendHTML(fmt.Sprintf("✅ Killed process <b>%s</b> (PID <code>%d</code>)", name, pid))
	log.Printf("[Commands] Killed PID %d (%s)", pid, name)
}

func killTopProcess() {
	procs, _ := process.Processes()
	var topPID int32
	var topCPU float64
	var topName string
	for _, p := range procs {
		cpu, _ := p.CPUPercent()
		if cpu > topCPU {
			topCPU = cpu
			topPID = p.Pid
			topName, _ = p.Name()
		}
	}
	if topPID == 0 {
		alert.SendHTML("❌ No processes found.")
		return
	}
	syscall.Kill(int(topPID), syscall.SIGKILL)
	alert.SendHTML(fmt.Sprintf("✅ Killed top CPU process <b>%s</b> (PID <code>%d</code>, CPU: <code>%.1f%%</code>)",
		topName, topPID, topCPU))
}

func buildNetInfo() string {
	conns, err := gopsnet.Connections("inet")
	if err != nil {
		return "❌ Could not read network connections."
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("🌐 <b>Active Connections</b> (%d total)\n━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(conns)))
	count := 0
	for _, c := range conns {
		if c.Status != "ESTABLISHED" || c.Raddr.IP == "" {
			continue
		}
		sb.WriteString(fmt.Sprintf(
			"• <code>%s:%d</code> → <code>%s:%d</code> (PID %d)\n",
			c.Laddr.IP, c.Laddr.Port, c.Raddr.IP, c.Raddr.Port, c.Pid,
		))
		count++
		if count >= 20 {
			sb.WriteString(fmt.Sprintf("… and %d more\n", len(conns)-count))
			break
		}
	}
	if count == 0 {
		sb.WriteString("No established connections.")
	}
	return sb.String()
}

func confirmAndRun(action, msg string, cmdParts ...string) {
	alert.SendHTML(fmt.Sprintf("⚡ <b>%s</b> requested — executing in 3 seconds…", strings.Title(action)))
	time.Sleep(3 * time.Second)
	if len(cmdParts) == 0 {
		return
	}
	cmd := exec.Command(cmdParts[0], cmdParts[1:]...)
	if err := cmd.Run(); err != nil {
		alert.SendHTML(fmt.Sprintf("❌ Failed to %s: <code>%v</code>", action, err))
		log.Printf("[Commands] %s failed: %v", action, err)
		return
	}
	alert.SendHTML(msg)
	log.Printf("[Commands] %s executed.", action)
}

func helpText() string {
	return `📋 <b>SIEM Bot Commands</b>
━━━━━━━━━━━━━━━━━━━━━━━━━━
<b>📊 Monitoring</b>
/status       — System snapshot (CPU, RAM, disk, temp)
/top          — Top 10 CPU-consuming processes
/netinfo      — Active network connections

<b>⚙️ Process Control</b>
/kill &lt;pid&gt;   — Kill a process by PID
/killtop      — Kill the #1 CPU process

<b>🔒 IP Firewall</b>
/block &lt;ip&gt;   — Block an IP (iptables DROP, persistent)
/unblock &lt;ip&gt; — Remove IP block
/blocklist    — Show all blocked IPs

<b>🛡 Monitor Mode</b>
/monitor      — Show current monitor mode
/monitor on   — Away mode (shell+USB ask Allow/Block)
/monitor off  — At desk (shell+USB run freely)

<b>💻 Power Control</b>
/shutdown     — Shut down the laptop
/reboot       — Reboot the laptop
/sleep        — Suspend to RAM (sleep)
/logout       — Log out current user

<b>ℹ️ Other</b>
/help         — Show this message`
}

func getUptime() string {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return "unknown"
	}
	parts := strings.Fields(string(data))
	if len(parts) == 0 {
		return "unknown"
	}
	var total float64
	fmt.Sscanf(parts[0], "%f", &total)
	h := int(total) / 3600
	m := (int(total) % 3600) / 60
	s := int(total) % 60
	return fmt.Sprintf("%dh %dm %ds", h, m, s)
}

func readMaxTemp() string {
	for _, path := range []string{
		"/sys/class/thermal/thermal_zone0/temp",
		"/sys/class/thermal/thermal_zone1/temp",
		"/sys/class/thermal/thermal_zone2/temp",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var raw float64
		fmt.Sscanf(strings.TrimSpace(string(data)), "%f", &raw)
		return fmt.Sprintf("%.1f°C", raw/1000)
	}
	return "N/A"
}

func currentUser() string {
	out, err := exec.Command("whoami").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// ── IP Firewall ───────────────────────────────────────────────────────────────

const blockedIPsFile = "/opt/siemtool/blocked_ips.txt"

func blockIP(ip string) {
	if net.ParseIP(ip) == nil {
		alert.SendHTML(fmt.Sprintf("❌ Invalid IP address: <code>%s</code>", ip))
		return
	}
	err1 := exec.Command("iptables", "-I", "INPUT", "-s", ip, "-j", "DROP").Run()
	err2 := exec.Command("iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP").Run()
	if err1 != nil || err2 != nil {
		alert.SendHTML(fmt.Sprintf("❌ Failed to block <code>%s</code>: %v / %v", ip, err1, err2))
		return
	}
	saveBlockedIP(ip)
	alert.SendHTML(fmt.Sprintf(
		"🔒 <b>IP Blocked</b>\n━━━━━━━━━━━━━━━━━━━━━━━━━━\n"+
			"🚫 <code>%s</code> — all traffic dropped\n"+
			"💾 Saved (survives reboot)\n\n"+
			"➡️ <code>/unblock %s</code> to remove", ip, ip))
	log.Printf("[Commands] Blocked IP %s", ip)
}

func unblockIP(ip string) {
	if net.ParseIP(ip) == nil {
		alert.SendHTML(fmt.Sprintf("❌ Invalid IP address: <code>%s</code>", ip))
		return
	}
	exec.Command("iptables", "-D", "INPUT", "-s", ip, "-j", "DROP").Run()
	exec.Command("iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP").Run()
	removeBlockedIP(ip)
	alert.SendHTML(fmt.Sprintf("✅ IP <code>%s</code> unblocked — traffic allowed again.", ip))
	log.Printf("[Commands] Unblocked IP %s", ip)
}

func listBlockedIPs() string {
	data, err := os.ReadFile(blockedIPsFile)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return "✅ No IPs currently blocked."
	}
	var ips []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			ips = append(ips, line)
		}
	}
	if len(ips) == 0 {
		return "✅ No IPs currently blocked."
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("🔒 <b>Blocked IPs</b> (%d)\n━━━━━━━━━━━━━━━━━━━━━━━━━━\n", len(ips)))
	for _, ip := range ips {
		sb.WriteString(fmt.Sprintf("• <code>%s</code>   ➡️ <code>/unblock %s</code>\n", ip, ip))
	}
	return sb.String()
}

func saveBlockedIP(ip string) {
	data, _ := os.ReadFile(blockedIPsFile)
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == ip {
			return
		}
	}
	f, err := os.OpenFile(blockedIPsFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, ip)
}

func removeBlockedIP(ip string) {
	data, err := os.ReadFile(blockedIPsFile)
	if err != nil {
		return
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != ip && strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	content := ""
	if len(kept) > 0 {
		content = strings.Join(kept, "\n") + "\n"
	}
	os.WriteFile(blockedIPsFile, []byte(content), 0o644)
}

func ApplyStoredIPBlocks() {
	data, err := os.ReadFile(blockedIPsFile)
	if err != nil {
		return
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		ip := strings.TrimSpace(line)
		if ip == "" || net.ParseIP(ip) == nil {
			continue
		}
		exec.Command("iptables", "-I", "INPUT", "-s", ip, "-j", "DROP").Run()
		exec.Command("iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP").Run()
		count++
	}
	if count > 0 {
		log.Printf("[Commands] Re-applied %d blocked IPs", count)
	}
}
