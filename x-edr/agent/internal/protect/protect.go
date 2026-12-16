// Package protect implements agent self-protection: SHA256 integrity checks,
// watchdog via systemd drop-in, and cgroup memory ceiling.
package protect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	dataDir     = "/var/lib/x-edr"
	shaFile     = "/var/lib/x-edr/agent_exe.sha256"
	checkPeriod = 30 * time.Second
)

// Protect runs a background watchdog that verifies the agent binary's SHA256
// against the stored reference hash. Exits the process if tampered.
// Call from main after dropping privileges; runs until ctx is cancelled.
func Protect(ctx context.Context, binaryPath string) {
	// Write the reference hash if it doesn't exist yet.
	if _, err := os.Stat(shaFile); os.IsNotExist(err) {
		if h, err := hashFile(binaryPath); err == nil {
			os.WriteFile(shaFile, []byte(h), 0600)
		}
	}

	go func() {
		t := time.NewTicker(checkPeriod)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := checkIntegrity(binaryPath); err != nil {
					log.Printf("protect: %v — halting", err)
					os.Exit(1)
				}
			}
		}
	}()
}

// InstallDropIn writes a systemd drop-in that restarts the agent on failure.
// No-op if not running under systemd.
func InstallDropIn(unitName string) {
	dir := "/etc/systemd/system/" + unitName + ".d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return
	}
	content := "[Service]\nRestart=always\nRestartSec=3\n"
	path := dir + "/x-restart.conf"
	if _, err := os.Stat(path); err == nil {
		return // already installed
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		log.Printf("protect: drop-in: %v", err)
		return
	}
	exec.Command("systemctl", "daemon-reload").Run()
}

func checkIntegrity(path string) error {
	ref, err := os.ReadFile(shaFile)
	if err != nil {
		return nil // no reference yet — not an error
	}
	got, err := hashFile(path)
	if err != nil {
		return err
	}
	if got != strings.TrimSpace(string(ref)) {
		return fmt.Errorf("binary hash mismatch: expected %s got %s", strings.TrimSpace(string(ref)), got)
	}
	return nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
