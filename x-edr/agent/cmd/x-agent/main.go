// X-EDR agent entrypoint.
// Environment variables:
//   X_TOKEN   — Bearer token for the X-EDR brain API (required)
//   X_URL     — Brain URL, e.g. https://brain.x-edr.internal (required)
//   X_ENFORCE — set "1" to enable enforcement mode in kguard (default: audit)
//   X_HOST_ID — stable host identifier; falls back to hostname
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/x-edr/agent/agent/internal/bpfmount"
	"github.com/x-edr/agent/agent/internal/collect"
	"github.com/x-edr/agent/agent/internal/kguard"
	"github.com/x-edr/agent/agent/internal/pipeline"
	"github.com/x-edr/agent/agent/internal/protect"
	"github.com/x-edr/agent/agent/internal/response"
)

func main() {
	token := os.Getenv("X_TOKEN")
	brainURL := os.Getenv("X_URL")
	if token == "" || brainURL == "" {
		log.Fatal("x-agent: X_TOKEN and X_URL must be set")
	}

	hostID := os.Getenv("X_HOST_ID")
	if hostID == "" {
		if h, err := os.Hostname(); err == nil {
			hostID = h
		} else {
			hostID = "unknown"
		}
	}

	enforce := os.Getenv("X_ENFORCE") == "1"

	// Ensure BPF filesystem is available.
	if err := bpfmount.Ensure(); err != nil {
		log.Printf("x-agent: bpfmount: %v (continuing — kguard will fail if BPF FS is absent)", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Self-protection watchdog.
	exe, _ := os.Executable()
	protect.Protect(ctx, exe)
	protect.InstallDropIn("x-agent.service")

	// Start kguard LSM.
	g, err := kguard.Start(kguard.Config{
		Enforce: enforce,
		ProtectedPaths: []string{
			exe,
			"/var/lib/x-edr",
			"/sys/fs/bpf/x-edr",
			"/etc/x-edr",
		},
	})
	if err != nil {
		log.Printf("x-agent: kguard: %v (LSM guard disabled — kernel may lack BPF LSM support)", err)
	} else {
		defer g.Close()
		log.Printf("x-agent: kguard attached (enforce=%v)", enforce)
	}

	// Start event collection engine.
	engine := collect.New(hostID)
	if err := engine.Start(ctx); err != nil {
		log.Fatalf("x-agent: collect engine: %v", err)
	}

	// Feed kguard tamper events through the same pipeline.
	if g != nil {
		if err := engine.AttachGuardRingbuf(g.Events()); err != nil {
			log.Printf("x-agent: guard ringbuf: %v", err)
		}
	}

	// Start pipeline (disk buffer + HTTP ingest).
	pipe := pipeline.New(engine.Events(), token, brainURL)
	pipe.Start(ctx)

	// Start response executor (polls brain for remediation commands).
	exec := response.New(token, brainURL, hostID)
	exec.Start(ctx)

	log.Printf("x-agent: running (host=%s brain=%s enforce=%v)", hostID, brainURL, enforce)
	<-ctx.Done()
	log.Printf("x-agent: shutting down")

	engine.Stop()
	pipe.Wait()
}
