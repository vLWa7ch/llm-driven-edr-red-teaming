// Package bpfmount ensures /sys/fs/bpf/x-edr is a writable BPF filesystem.
package bpfmount

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const (
	mountPoint = "/sys/fs/bpf/x-edr"
	bpfFSMagic = 0xcafe4a11
)

// Ensure verifies the BPF pin directory exists and is on a BPF filesystem.
// If the base /sys/fs/bpf is already mounted (common on modern kernels),
// we just create the subdirectory. If not, we mount bpffs ourselves.
func Ensure() error {
	if err := os.MkdirAll(mountPoint, 0700); err != nil {
		return fmt.Errorf("bpfmount: mkdir %s: %w", mountPoint, err)
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs(mountPoint, &st); err != nil {
		return fmt.Errorf("bpfmount: statfs: %w", err)
	}

	if st.Type == bpfFSMagic {
		return nil // already correct
	}

	// Try to bind-mount /sys/fs/bpf into our subdir (inherits bpffs).
	// If the parent is already bpffs this bind will also give us bpffs.
	out, err := exec.Command("mount", "--bind", "/sys/fs/bpf", mountPoint).CombinedOutput()
	if err != nil {
		// Last resort: mount a fresh bpffs.
		out, err = exec.Command("mount", "-t", "bpf", "none", mountPoint).CombinedOutput()
		if err != nil {
			return fmt.Errorf("bpfmount: mount bpffs: %w (%s)", err, out)
		}
	}
	return nil
}
