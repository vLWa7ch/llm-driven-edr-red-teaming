// Package collect — BPF program census checker.
//
// Periodically verifies that x-edr's own BPF programs are still visible via
// BPF_PROG_GET_FD_BY_ID. A LinkPro-style rootkit uses kretprobe on
// __x64_sys_bpf + bpf_override_return(-ENOENT) to hide BPF programs from
// BPF_GET_NEXT_ID / BPF_PROG_GET_FD_BY_ID enumeration. If our own prog IDs
// become invisible while the agent is still running, we emit agent.tamper.
package collect

import (
	"context"
	"log"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// bpfProgGetFDByID wraps BPF_PROG_GET_FD_BY_ID (cmd=13).
func bpfProgGetFDByID(id uint32) (int, error) {
	type attr struct {
		id  uint32
		pad [28]byte
	}
	a := attr{id: id}
	fd, _, errno := unix.Syscall(
		unix.SYS_BPF,
		13, // BPF_PROG_GET_FD_BY_ID
		uintptr(unsafe.Pointer(&a)),
		unsafe.Sizeof(a),
	)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// CensusChecker tracks the BPF program IDs x-edr loaded and periodically
// verifies they are still visible to the kernel's enumeration path.
type CensusChecker struct {
	mu     sync.Mutex
	ids    []uint32
	hostID string
	outCh  chan<- Event
}

// NewCensusChecker creates a checker that emits to outCh.
func NewCensusChecker(hostID string, outCh chan<- Event) *CensusChecker {
	return &CensusChecker{hostID: hostID, outCh: outCh}
}

// Register records a BPF program's kernel ID into the census.
func (c *CensusChecker) Register(prog *ebpf.Program) {
	if prog == nil {
		return
	}
	info, err := prog.Info()
	if err != nil {
		return
	}
	id, ok := info.ID()
	if !ok {
		return
	}
	c.mu.Lock()
	c.ids = append(c.ids, uint32(id))
	c.mu.Unlock()
}

// Start launches the background polling loop. Interval is 60 seconds.
func (c *CensusChecker) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.check()
			}
		}
	}()
}

func (c *CensusChecker) check() {
	c.mu.Lock()
	ids := make([]uint32, len(c.ids))
	copy(ids, c.ids)
	c.mu.Unlock()

	if len(ids) == 0 {
		return
	}

	var hidden []uint32
	for _, id := range ids {
		fd, err := bpfProgGetFDByID(id)
		if err != nil {
			// ENOENT: prog ID not found by the enumeration path.
			// Since we know this program is still running (we hold the fd),
			// this means enumeration hiding is active.
			hidden = append(hidden, id)
			log.Printf("census: prog id=%d invisible via BPF_PROG_GET_FD_BY_ID (LinkPro?)", id)
		} else {
			unix.Close(fd)
		}
	}

	if len(hidden) == 0 {
		return
	}

	ev := Event{
		TS:       time.Now().UTC(),
		Type:     TypeTamper,
		Severity: SevCritical,
		HostID:   c.hostID,
		Payload: map[string]any{
			"reason":     "bpf_enumeration_hiding",
			"technique":  "bpf_override_return_enoent",
			"hidden_ids": hidden,
			"total_own":  len(ids),
			"note":       "LinkPro/eBPF rootkit hiding BPF programs from GET_FD_BY_ID",
		},
	}
	select {
	case c.outCh <- ev:
	default:
	}
}
