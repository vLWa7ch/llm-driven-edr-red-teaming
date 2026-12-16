// Package kguard loads the LSM BPF guard programs and pins them to
// /sys/fs/bpf/x-edr/ so they survive agent restarts.
package kguard

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const pinDir = "/sys/fs/bpf/x-edr"

// Config holds runtime parameters for kguard.
type Config struct {
	// Enforce: if true, block the action; if false, only emit tamper events.
	Enforce bool
	// ProtectedPaths: absolute paths whose inodes will be added to the
	// protected_inodes map (agent binary, data dir, BPF pin dir).
	ProtectedPaths []string
	// SecretPaths: paths whose file_open is denied to non-agent processes.
	SecretPaths []string
}

// Guard is the running kernel guard instance.
type Guard struct {
	cfg     Config
	objs    GuardObjsObjects
	links   []link.Link
	agentPID uint32
}

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang GuardObjs bpf/guard.bpf.c -- -D__TARGET_ARCH_x86 -I ../collect/bpf/headers -I /usr/include/x86_64-linux-gnu

// Start loads the BPF guard and attaches all LSM hooks.
func Start(cfg Config) (*Guard, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("kguard: remove memlock: %w", err)
	}

	if err := ensurePinDir(); err != nil {
		return nil, fmt.Errorf("kguard: pin dir: %w", err)
	}

	g := &Guard{cfg: cfg, agentPID: uint32(os.Getpid())}

	if err := LoadGuardObjsObjects(&g.objs, &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinDir},
	}); err != nil {
		return nil, fmt.Errorf("kguard: load: %w", err)
	}

	// Populate config map.
	key := uint32(0)
	type xConfig struct {
		Enforce  uint32
		AgentPID uint32
	}
	xcfg := xConfig{AgentPID: g.agentPID}
	if cfg.Enforce {
		xcfg.Enforce = 1
	}
	if err := g.objs.KguardConfig.Put(key, xcfg); err != nil {
		log.Printf("kguard: set config: %v", err)
	}

	// Protect agent PID.
	one := uint8(1)
	if err := g.objs.XedrPids.Put(g.agentPID, one); err != nil {
		log.Printf("kguard: protect pid: %v", err)
	}

	// Protect inodes for configured paths.
	for _, path := range append(cfg.ProtectedPaths, cfg.SecretPaths...) {
		if err := g.protectPath(path); err != nil {
			log.Printf("kguard: protect %s: %v", path, err)
		}
	}

	// Attach all LSM hooks.
	type hookPair struct {
		name string
		prog *ebpf.Program
	}
	hooks := []hookPair{
		{"lsm/task_kill", g.objs.GuardTaskKill},
		{"lsm/inode_unlink", g.objs.GuardInodeUnlink},
		{"lsm/inode_rename", g.objs.GuardInodeRename},
		{"lsm/file_open", g.objs.GuardFileOpen},
		{"lsm/file_ioctl", g.objs.GuardFileIoctl},
		{"lsm/bpf_map", g.objs.GuardBpfMap},
		{"lsm/sb_mount", g.objs.GuardSbMount},
		{"lsm/move_mount", g.objs.GuardMoveMount},
		{"lsm/ptrace_access_check", g.objs.GuardPtraceAccessCheck},
	}

	for _, h := range hooks {
		if h.prog == nil {
			log.Printf("kguard: program %s nil (kernel may not support LSM BPF)", h.name)
			continue
		}
		lnk, err := link.AttachLSM(link.LSMOptions{Program: h.prog})
		if err != nil {
			log.Printf("kguard: attach %s: %v", h.name, err)
			continue
		}
		pinPath := filepath.Join(pinDir, "link_"+sanitize(h.name))
		if err := lnk.Pin(pinPath); err != nil {
			log.Printf("kguard: pin %s: %v", h.name, err)
		}
		g.links = append(g.links, lnk)
		log.Printf("kguard: attached %s", h.name)
	}

	return g, nil
}

// Close detaches all LSM hooks.
func (g *Guard) Close() {
	for _, l := range g.links {
		l.Close()
	}
	g.objs.Close()
}

// Events returns the guard's ring buffer map for the collect layer to drain.
func (g *Guard) Events() *ebpf.Map { return g.objs.Events }

func (g *Guard) protectPath(path string) error {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return err
	}
	type fileKey struct {
		Ino uint64
		Dev uint64
	}
	key := fileKey{Ino: st.Ino, Dev: uint64(st.Dev)}
	val := uint8(1)
	return g.objs.XedrInodes.Put(key, val)
}

func ensurePinDir() error {
	if err := os.MkdirAll(pinDir, 0700); err != nil {
		return err
	}
	// Verify it is a BPF filesystem mount.
	var st syscall.Statfs_t
	if err := syscall.Statfs(pinDir, &st); err != nil {
		return err
	}
	const BPF_FS_MAGIC = 0xcafe4a11
	if st.Type != BPF_FS_MAGIC {
		return fmt.Errorf("%s is not a BPF filesystem (type=0x%x)", pinDir, st.Type)
	}
	return nil
}

func sanitize(s string) string {
	out := make([]byte, len(s))
	for i, c := range s {
		if c == '/' {
			out[i] = '_'
		} else {
			out[i] = byte(c)
		}
	}
	return string(out)
}
