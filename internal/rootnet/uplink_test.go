package rootnet

import "testing"

func TestUplinkMonitorCachesTheProbeResult(t *testing.T) {
	online := true
	monitor := NewUplinkMonitor(nil)
	monitor.Check = func() bool { return online }

	if monitor.Online() {
		t.Fatal("the initial state must be offline until the first probe")
	}
	if !monitor.Refresh() || !monitor.Online() {
		t.Fatal("a successful probe must report online")
	}
	online = false
	monitor.Refresh()
	if monitor.Online() {
		t.Fatal("a failed probe must report offline")
	}
}

func TestUplinkMonitorLogsOnlyTransitions(t *testing.T) {
	var lines []string
	monitor := NewUplinkMonitor(func(line string) { lines = append(lines, line) })
	monitor.Check = func() bool { return true }
	monitor.Refresh()
	monitor.Refresh()
	monitor.Refresh()
	if len(lines) != 1 {
		t.Fatalf("expected one transition line, got %v", lines)
	}
}
