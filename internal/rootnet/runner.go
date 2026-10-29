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

// RootSession owns one long-lived routing transaction (RootHttpRouting
// session): the shell script installs rules and blocks on stdin; closing the
// session writes "stop" and relies on the EXIT trap to revert.
type RootSession struct {
	runner RootRunner
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr *bufio.Reader

	applied    int
	ready      chan struct{}
	cleanSeen  chan struct{}
	failure    string
	closeOnce  sync.Once
	lastStderr []string
}

// StartPlan launches the transaction and waits for WHEELPLAY_HTTP_ROUTING_READY.
func StartPlan(runner RootRunner, plan *Plan, readyTimeout time.Duration) (*RootSession, error) {
	script, err := plan.Script()
	if err != nil {
		return nil, err
	}
	cmd := rootCommandFor(script)
	cmd.StderrPipe()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("root 路由启动失败: %w", err)
	}
	s := &RootSession{
		runner: runner,
		cmd:    cmd,
		stdin:  stdin,
		stderr: bufio.NewReader(io.MultiReader(stdout, errorDrain{})),
		ready:  make(chan struct{}),
	}
	// The script writes progress to stdout; markers on stdout.
	go s.readLoop(stdout)
	select {
	case <-s.ready:
		return s, nil
	case <-time.After(readyTimeout):
		_ = s.Close()
		if strings.Contains(s.failure, "Root authorization required") {
			return nil, errors.New("请先请求 Root 权限")
		}
		return nil, fmt.Errorf("Root 路由启动失败: %s", s.failure)
	}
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

type errorDrain struct{}

func (errorDrain) Read([]byte) (int, error) { return 0, io.EOF }

func (s *RootSession) readLoop(r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 8192)
	for scanner.Scan() {
		line := scanner.Text()
		s.lastStderr = append(s.lastStderr, line)
		if len(s.lastStderr) > 200 {
			s.lastStderr = s.lastStderr[1:]
		}
		switch {
		case strings.HasPrefix(line, "WHEELPLAY_ROOT_FAILED "):
			if s.failure == "" {
				s.failure = strings.TrimPrefix(line, "WHEELPLAY_ROOT_FAILED ")
			}
		case line == "WHEELPLAY_HTTP_ROUTING_READY":
			close(s.ready)
		case line == "WHEELPLAY_HTTP_ROUTING_CLEAN":
			select {
			case <-s.cleanSeen:
			default:
				close(s.cleanSeen)
			}
		case strings.HasPrefix(line, "WHEELPLAY_ROOT_STEP "):
			s.applied++
		}
	}
}

// CleanConfirmed reports whether the rollback completed.
func (s *RootSession) CleanConfirmed() bool {
	select {
	case <-s.cleanSeen:
		return true
	default:
		return false
	}
}

// AppliedSteps returns how many install steps succeeded.
func (s *RootSession) AppliedSteps() int { return s.applied }

// Close ends the transaction: write stop, wait, then kill.
func (s *RootSession) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		if s.stdin != nil {
			_, _ = s.stdin.Write([]byte("stop\n"))
			_ = s.stdin.Close()
		}
		done := make(chan struct{})
		go func() { _ = s.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = s.cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				closeErr = errors.New("root 路由清理失败：进程未退出，请检查规则或重启设备")
			}
		}
	})
	return closeErr
}

// Diagnostics returns the captured shell output tail.
func (s *RootSession) Diagnostics() []string {
	out := append([]string{}, s.lastStderr...)
	return out
}
