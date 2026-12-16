// Package response executes remediation actions received from the brain.
// The brain sends a JSON command over /v1/agent/commands/; this package
// decodes and dispatches each action locally.
package response

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Action types the brain can send.
const (
	ActionKillProcess  = "kill_process"
	ActionQuarantine   = "quarantine_file"
	ActionBlockIP      = "block_ip"
	ActionIsolateHost  = "isolate_host"
	ActionUnisolate    = "unisolate_host"
	ActionCollectFile  = "collect_file"
	ActionRunScript    = "run_script"
)

// Command is one remediation instruction from the brain.
type Command struct {
	ID     string         `json:"id"`
	Action string         `json:"action"`
	Params map[string]any `json:"params"`
}

// Result is the execution outcome reported back to the brain.
type Result struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
	Output  string `json:"output,omitempty"`
}

// Executor polls the brain for commands and dispatches them.
type Executor struct {
	token   string
	baseURL string
	hostID  string
	client  *http.Client
}

// New creates an Executor.
func New(token, baseURL, hostID string) *Executor {
	return &Executor{
		token:   token,
		baseURL: baseURL,
		hostID:  hostID,
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

// Start polls /v1/agent/commands/ on a 10-second interval until ctx is done.
func (e *Executor) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.poll(ctx)
			}
		}
	}()
}

func (e *Executor) poll(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, "GET",
		e.baseURL+"/v1/agent/commands/", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-Host-ID", e.hostID)

	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var commands []Command
	if err := json.NewDecoder(resp.Body).Decode(&commands); err != nil {
		return
	}

	for _, cmd := range commands {
		result := e.dispatch(ctx, cmd)
		e.report(ctx, result)
	}
}

func (e *Executor) dispatch(ctx context.Context, cmd Command) Result {
	log.Printf("response: executing %s (id=%s)", cmd.Action, cmd.ID)
	var err error
	var output string

	switch cmd.Action {
	case ActionKillProcess:
		err = killProcess(cmd.Params)
	case ActionQuarantine:
		err = quarantineFile(cmd.Params)
	case ActionBlockIP:
		output, err = blockIP(cmd.Params)
	case ActionIsolateHost:
		output, err = isolateHost()
	case ActionUnisolate:
		output, err = unisolateHost()
	case ActionCollectFile:
		output, err = collectFile(cmd.Params)
	case ActionRunScript:
		output, err = runScript(ctx, cmd.Params)
	default:
		err = fmt.Errorf("unknown action: %s", cmd.Action)
	}

	r := Result{ID: cmd.ID, Action: cmd.Action, Output: output}
	if err != nil {
		r.Error = err.Error()
		log.Printf("response: %s failed: %v", cmd.Action, err)
	} else {
		r.Success = true
	}
	return r
}

func (e *Executor) report(ctx context.Context, r Result) {
	body, _ := json.Marshal(r)
	req, err := http.NewRequestWithContext(ctx, "POST",
		e.baseURL+"/v1/agent/commands/result",
		strings.NewReader(string(body)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := e.client.Do(req)
	if err != nil {
		log.Printf("response: report failed: %v", err)
		return
	}
	resp.Body.Close()
}

// ──────────────────────────────────────────────────────────────────────────────
// Individual action implementations
// ──────────────────────────────────────────────────────────────────────────────

func killProcess(params map[string]any) error {
	pidVal, ok := params["pid"]
	if !ok {
		return fmt.Errorf("missing pid")
	}
	var pid int
	switch v := pidVal.(type) {
	case float64:
		pid = int(v)
	case string:
		var err error
		pid, err = strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid pid: %v", v)
		}
	default:
		return fmt.Errorf("invalid pid type")
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	// SIGKILL — no opportunity for the process to ignore it.
	return proc.Signal(syscall.SIGKILL)
}

func quarantineFile(params map[string]any) error {
	path, _ := params["path"].(string)
	if path == "" {
		return fmt.Errorf("missing path")
	}
	// Move to quarantine directory and strip execute bit.
	const qDir = "/var/lib/x-edr/quarantine"
	if err := os.MkdirAll(qDir, 0700); err != nil {
		return err
	}
	dest := qDir + "/" + strconv.FormatInt(time.Now().UnixNano(), 16)
	if err := os.Rename(path, dest); err != nil {
		return err
	}
	return os.Chmod(dest, 0000)
}

func blockIP(params map[string]any) (string, error) {
	ip, _ := params["ip"].(string)
	if ip == "" {
		return "", fmt.Errorf("missing ip")
	}
	// Use iptables to drop all traffic to/from the IP.
	for _, dir := range []string{"INPUT", "OUTPUT"} {
		out, err := exec.Command("iptables", "-I", dir, "-s", ip, "-j", "DROP").CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("iptables %s: %w", dir, err)
		}
	}
	return fmt.Sprintf("blocked %s in INPUT+OUTPUT", ip), nil
}

func isolateHost() (string, error) {
	// Drop all traffic except loopback and established connections to brain.
	// Flush existing rules first, then apply a minimal allow-list.
	cmds := [][]string{
		{"iptables", "-F"},
		{"iptables", "-P", "INPUT", "DROP"},
		{"iptables", "-P", "OUTPUT", "DROP"},
		{"iptables", "-P", "FORWARD", "DROP"},
		{"iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"},
		{"iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
	}
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return string(out), fmt.Errorf("%v: %w", c, err)
		}
	}
	return "host isolated (loopback + established only)", nil
}

func unisolateHost() (string, error) {
	cmds := [][]string{
		{"iptables", "-F"},
		{"iptables", "-P", "INPUT", "ACCEPT"},
		{"iptables", "-P", "OUTPUT", "ACCEPT"},
		{"iptables", "-P", "FORWARD", "ACCEPT"},
	}
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return string(out), fmt.Errorf("%v: %w", c, err)
		}
	}
	return "host unisolated", nil
}

func collectFile(params map[string]any) (string, error) {
	path, _ := params["path"].(string)
	if path == "" {
		return "", fmt.Errorf("missing path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	// Return base64-encoded content; the brain stores it.
	// Using hex for simplicity and to avoid import of encoding/base64.
	return fmt.Sprintf("%x", data), nil
}

func runScript(ctx context.Context, params map[string]any) (string, error) {
	script, _ := params["script"].(string)
	if script == "" {
		return "", fmt.Errorf("missing script")
	}
	// Write to a temp file and execute with a 60-second timeout.
	f, err := os.CreateTemp("/tmp", "x-edr-script-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	if err := os.Chmod(f.Name(), 0700); err != nil {
		return "", err
	}
	ctx2, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx2, "/bin/sh", f.Name()).CombinedOutput()
	return string(out), err
}
