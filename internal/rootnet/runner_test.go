package rootnet

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Run the actual transaction shell with fake network tools. These tests never
// change host routes or firewall rules and require no root privileges.
func transactionCommand(t *testing.T, failCommand string) (*exec.Cmd, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"id":  "#!/bin/sh\nprintf '0\\n'\n",
		"awk": "#!/bin/sh\nexit 0\n", // no occupied ports in the fake environment
		"ip": `#!/bin/sh
name=${0##*/}
if [ "$name $*" = 'iptables -w 2 -t nat -S' ]; then exit 0; fi
printf '%s %s\n' "$name" "$*" >> "$WHEELPLAY_TEST_COMMANDS"
if [ "$name $*" = "$WHEELPLAY_TEST_FAIL" ]; then
  echo 'simulated network command failure' >&2
  exit 1
fi
`,
	}
	files["iptables"] = files["ip"]
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := testPlan().Script()
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "commands")
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(),
		"PATH="+dir+":"+os.Getenv("PATH"),
		"WHEELPLAY_TEST_COMMANDS="+logPath,
		"WHEELPLAY_TEST_FAIL="+failCommand,
	)
	return cmd, logPath
}

func readCommands(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestRoutingTransactionExecutesAndRollsBack(t *testing.T) {
	cmd, logPath := transactionCommand(t, "")
	session, err := startRootSession(cmd, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	steps, err := testPlan().steps()
	if err != nil {
		t.Fatal(err)
	}
	if session.AppliedSteps() != len(steps) || !session.Running() {
		t.Fatalf("routing session not live: %v", session.Diagnostics())
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if !session.CleanConfirmed() || session.Running() {
		t.Fatal("routing shell must exit after confirmed cleanup")
	}
	var want []string
	for _, step := range steps {
		want = append(want, step[0])
	}
	for i := len(steps) - 1; i >= 0; i-- {
		want = append(want, steps[i][1])
	}
	if got := readCommands(t, logPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("commands ran in the wrong order:\ngot %v\nwant %v", got, want)
	}
}

func TestRoutingTransactionRollsBackOnlyAppliedSteps(t *testing.T) {
	fail := "iptables -w 2 -t nat -I PREROUTING -i ap0 -d 6.6.6.6/32 -p tcp --dport 80 -m comment --comment wheelplay-tesla-port-80 -j DNAT --to-destination 192.168.50.1:8080"
	cmd, logPath := transactionCommand(t, fail)
	session, err := startRootSession(cmd, 3*time.Second)
	if session != nil || err == nil || !strings.Contains(err.Error(), fail) {
		t.Fatalf("expected failed command in diagnostics: session=%v err=%v", session, err)
	}
	if errors.Is(err, errCleanupUnconfirmed) {
		t.Fatalf("partial installation should have been cleaned up: %v", err)
	}
	want := []string{
		"iptables -w 2 -I INPUT -i ap0 -d 192.168.50.1/32 -p tcp --dport 8080 -j ACCEPT",
		"iptables -w 2 -I OUTPUT -o ap0 -s 192.168.50.1/32 -d 192.168.50.0/24 -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
		fail,
		"iptables -w 2 -D OUTPUT -o ap0 -s 192.168.50.1/32 -d 192.168.50.0/24 -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
		"iptables -w 2 -D INPUT -i ap0 -d 192.168.50.1/32 -p tcp --dport 8080 -j ACCEPT",
	}
	if got := readCommands(t, logPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("partial rollback: got %v, want %v", got, want)
	}
}

func TestRoutingTransactionReportsCleanupFailure(t *testing.T) {
	cmd, _ := transactionCommand(t, "iptables -w 2 -t nat -D PREROUTING -i ap0 -d 6.6.6.6/32 -p tcp --dport 80 -m comment --comment wheelplay-tesla-port-80 -j DNAT --to-destination 192.168.50.1:8080")
	session, err := startRootSession(cmd, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := session.Close(); !errors.Is(err, errCleanupUnconfirmed) {
			t.Fatalf("cleanup failure must survive repeated Close calls: %v", err)
		}
	}
	if session.CleanConfirmed() {
		t.Fatal("failed rollback must not be marked clean")
	}
}
