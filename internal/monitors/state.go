package monitors

import "sync"

var monitorMu sync.RWMutex
var monitorActive = false

func MonitorActive() bool {
	monitorMu.RLock()
	defer monitorMu.RUnlock()
	return monitorActive
}

func SetMonitor(on bool) {
	monitorMu.Lock()
	defer monitorMu.Unlock()
	monitorActive = on
}
