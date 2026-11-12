package rootnet

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// RootRunner executes root shell scripts. On Linux the daemon typically runs
// as root already; otherwise it falls back to su/sudo (RootRadioPower's
// `su -c` behaviour).
type RootRunner interface {
	// Run executes a whole script and returns merged output.
	Run(script string) (string, error)
	// Available reports whether root access works.
	Available() bool
}

// ShellRunner runs scripts via sh -c when already root, or su -c otherwise.
type ShellRunner struct {
	mu        sync.Mutex
	available *bool
}

// NewShellRunner probes root availability lazily.
func NewShellRunner() *ShellRunner { return &ShellRunner{} }

func (r *ShellRunner) command(script string) *exec.Cmd {
	if os.Geteuid() == 0 {
		return exec.Command("sh", "-c", script)
	}
	if _, err := exec.LookPath("sudo"); err == nil {
		return exec.Command("sudo", "-n", "sh", "-c", script)
	}
	return exec.Command("su", "-c", script)
}

// Run executes the script with a 20 s timeout (RootRadioPower default).
func (r *ShellRunner) Run(script string) (string, error) {
	cmd := r.command(script)
	out, err := runWithTimeout(cmd, 20*time.Second)
	return out, err
}

// Available probes root by running an empty script (RootAccess.kt).
func (r *ShellRunner) Available() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.available != nil {
		return *r.available
	}
	ok := false
	if os.Geteuid() == 0 {
		out, err := r.Run("id -u")
		ok = err == nil && strings.TrimSpace(out) == "0"
	} else {
		_, err := r.Run("true")
		ok = err == nil
	}
	r.available = &ok
	return ok
}

func runWithTimeout(cmd *exec.Cmd, timeout time.Duration) (string, error) {
	var combined strings.Builder
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	if err := cmd.Start(); err != nil {
		return combined.String(), err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return combined.String(), err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return combined.String(), fmt.Errorf("root script timed out after %s", timeout)
	}
}

// errCleanupUnconfirmed prevents replacing routes when rollback was not confirmed.
var errCleanupUnconfirmed = errors.New("root 路由清理未确认，请检查规则或重启设备")

// RootSession owns a long-lived routing transaction. Closing stdin makes the
// shell roll back its installed rules before the process exits.
type RootSession struct {
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	ready      chan struct{}
	done       chan struct{}
	mu         sync.Mutex
	applied    int
	cleanSeen  bool
	failure    string
	closeOnce  sync.Once
	closeErr   error
	lastOutput []string
}

// StartPlan launches the transaction and waits for the READY marker.
func StartPlan(runner RootRunner, plan *Plan, readyTimeout time.Duration) (*RootSession, error) {
	if !runner.Available() {
		return nil, errors.New("请先请求 Root 权限")
	}
	script, err := plan.Script()
	if err != nil {
		return nil, err
	}
	return startRootSession(rootCommandFor(script), readyTimeout)
}

func startRootSession(cmd *exec.Cmd, readyTimeout time.Duration) (*RootSession, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	// Progress, failures and lifecycle markers must all reach the read loop.
	cmd.Stderr = cmd.Stdout
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("root 路由启动失败: %w", err)
	}
	s := &RootSession{cmd: cmd, stdin: stdin, ready: make(chan struct{}), done: make(chan struct{})}
	go func() {
		s.readLoop(stdout)
		_ = cmd.Wait()
		close(s.done)
	}()
	timer := time.NewTimer(readyTimeout)
	defer timer.Stop()
	select {
	case <-s.ready:
		return s, nil
	case <-s.done:
	case <-timer.C:
	}
	cleanupErr := s.Close()
	s.mu.Lock()
	detail := s.failure
	if detail == "" {
		detail = strings.Join(s.lastOutput, "\n")
	}
	s.mu.Unlock()
	if detail == "" {
		detail = "等待路由就绪超时或进程提前退出"
	}
	return nil, errors.Join(fmt.Errorf("Root 路由启动失败: %s", detail), cleanupErr)
}

func rootCommandFor(script string) *exec.Cmd {
	if os.Geteuid() == 0 {
		return exec.Command("sh", "-c", script)
	}
	if _, err := exec.LookPath("sudo"); err == nil {
		return exec.Command("sudo", "-n", "sh", "-c", script)
	}
	return exec.Command("su", "-c", script)
}

func (s *RootSession) readLoop(r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 8192)
	for scanner.Scan() {
		line := scanner.Text()
		s.mu.Lock()
		s.lastOutput = append(s.lastOutput, line)
		if len(s.lastOutput) > 200 {
			s.lastOutput = s.lastOutput[1:]
		}
		switch {
		case strings.HasPrefix(line, "WHEELPLAY_ROOT_FAILED "):
			if s.failure == "" {
				s.failure = strings.TrimPrefix(line, "WHEELPLAY_ROOT_FAILED ")
			}
		case line == "WHEELPLAY_HTTP_ROUTING_READY":
			select {
			case <-s.ready:
			default:
				close(s.ready)
			}
		case line == "WHEELPLAY_HTTP_ROUTING_CLEAN":
			s.cleanSeen = true
		case strings.HasPrefix(line, "WHEELPLAY_ROOT_STEP "):
			s.applied++
		}
		s.mu.Unlock()
	}
}

// Running reports whether the routing shell is still alive.
func (s *RootSession) Running() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// CleanConfirmed reports whether the rollback completed.
func (s *RootSession) CleanConfirmed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cleanSeen
}

// AppliedSteps returns the number of successful install steps.
func (s *RootSession) AppliedSteps() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applied
}

// Close ends the transaction and requires an explicit rollback confirmation.
func (s *RootSession) Close() error {
	s.closeOnce.Do(func() {
		_, _ = s.stdin.Write([]byte("stop\n"))
		_ = s.stdin.Close()
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
			_ = s.cmd.Process.Kill()
			select {
			case <-s.done:
			case <-time.After(2 * time.Second):
			}
		}
		if !s.CleanConfirmed() {
			s.closeErr = errCleanupUnconfirmed
		}
	})
	return s.closeErr
}

// Diagnostics returns the captured shell output tail.
func (s *RootSession) Diagnostics() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.lastOutput...)
}
