// Package collect loads all BPF programs, drains ring buffers,
// and produces normalised Event values for the pipeline.
package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Engine is the top-level collector. One instance per agent process.
type Engine struct {
	mu      sync.Mutex
	hostID  string
	links   []link.Link
	readers []*ringbuf.Reader
	outCh   chan Event
	stopCh  chan struct{}
	wg      sync.WaitGroup
	census  *CensusChecker
}

// New creates an Engine. hostID is stamped on every event.
func New(hostID string) *Engine {
	e := &Engine{
		hostID: hostID,
		outCh:  make(chan Event, 4096),
		stopCh: make(chan struct{}),
	}
	e.census = NewCensusChecker(hostID, e.outCh)
	return e
}

// Events returns the channel from which callers read collected events.
func (e *Engine) Events() <-chan Event { return e.outCh }

// Start loads BPF programs and begins draining ring buffers.
func (e *Engine) Start(ctx context.Context) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock: %w", err)
	}

	if err := e.loadExec(); err != nil {
		log.Printf("collect: exec BPF load error: %v", err)
	}
	if err := e.loadExit(); err != nil {
		log.Printf("collect: exit BPF load error: %v", err)
	}
	if err := e.loadFile(); err != nil {
		log.Printf("collect: file BPF load error: %v", err)
	}
	if err := e.loadConnect(); err != nil {
		log.Printf("collect: connect BPF load error: %v", err)
	}
	if err := e.loadGaps(); err != nil {
		log.Printf("collect: gaps BPF load error: %v (mmap/pidfd/iouring hooks unavailable)", err)
	}
	if err := e.loadAdvanced(); err != nil {
		log.Printf("collect: advanced BPF load error: %v (bpf-load/ftrace/creds/module hooks unavailable)", err)
	}

	// Secondary telemetry: auditd netlink reader (eventsFromAudit gap closure).
	// Fails gracefully if CAP_AUDIT_READ is unavailable.
	e.startAuditReader(ctx)

	// BPF census: periodically verify our own prog IDs are still visible
	// to catch LinkPro-style enumeration hiding.
	e.census.Start(ctx)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		<-ctx.Done()
		e.close()
	}()

	return nil
}

// Stop signals all goroutines and waits for clean shutdown.
func (e *Engine) Stop() {
	close(e.stopCh)
	e.wg.Wait()
	close(e.outCh)
}

func (e *Engine) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.readers {
		r.Close()
	}
	for _, l := range e.links {
		l.Close()
	}
}

// addLink appends a link to the engine's link slice for lifecycle management.
func (e *Engine) addLink(l link.Link) {
	e.mu.Lock()
	e.links = append(e.links, l)
	e.mu.Unlock()
}

// tryTP attaches a tracepoint program; logs on failure and continues.
func (e *Engine) tryTP(group, name string, prog *ebpf.Program) {
	if prog == nil {
		return
	}
	l, err := link.Tracepoint(group, name, prog, nil)
	if err != nil {
		log.Printf("collect: tp %s/%s: %v", group, name, err)
		return
	}
	e.addLink(l)
}

// tryFentryOrKprobe tries fentry attachment first; falls back to kprobe symbol.
func (e *Engine) tryFentryOrKprobe(fentryProg *ebpf.Program, kprobeSymbol string, kprobeProg *ebpf.Program) {
	if fentryProg != nil {
		if l, err := link.AttachTracing(link.TracingOptions{Program: fentryProg}); err == nil {
			e.addLink(l)
			return
		}
	}
	if kprobeProg != nil && kprobeSymbol != "" {
		if l, err := link.Kprobe(kprobeSymbol, kprobeProg, nil); err != nil {
			log.Printf("collect: kprobe %s: %v", kprobeSymbol, err)
		} else {
			e.addLink(l)
		}
	}
}

// drainLoop reads from a ringbuf.Reader and dispatches events to outCh.
func (e *Engine) drainLoop(rd *ringbuf.Reader, decode func([]byte) (Event, error)) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			rec, err := rd.Read()
			if err != nil {
				return
			}
			ev, err := decode(rec.RawSample)
			if err != nil {
				continue
			}
			ev.HostID = e.hostID
			select {
			case e.outCh <- ev:
			default:
				// buffer full: oldest event dropped (same as Aven offline queue behaviour)
			}
		}
	}()
}

// stamp adds host and timestamp to a partially-built event.
func (e *Engine) stamp(ev Event) Event {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	ev.HostID = e.hostID
	return ev
}

// ------------------------------------------------------------------ //
// Exec                                                                 //
// ------------------------------------------------------------------ //

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang ExecObjs bpf/exec.bpf.c -- -D__TARGET_ARCH_x86 -I bpf/headers -I /usr/include/x86_64-linux-gnu

func (e *Engine) loadExec() error {
	objs := ExecObjsObjects{}
	if err := LoadExecObjsObjects(&objs, nil); err != nil {
		return err
	}
	// Register exec program in the census so its ID is tracked for LinkPro detection.
	e.census.Register(objs.HandleExec)

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeExec)

	e.tryTP("sched", "sched_process_exec", objs.HandleExec)

	// Start heartbeat poller against the BPF counter (bypasses ring buffer).
	// Detects Singularity-style bpf_ringbuf_submit suppression.
	if objs.ExecHeartbeat != nil {
		// ctx passed from Start() — capture via closure on stopCh
		go func(m *ebpf.Map) {
			// Build a context that ends when stopCh closes
			ctx, cancel := context.WithCancel(context.Background())
			go func() { <-e.stopCh; cancel() }()
			e.startHeartbeatPoller(ctx, m)
		}(objs.ExecHeartbeat)
	}
	return nil
}

func decodeExec(raw []byte) (Event, error) {
	if len(raw) < int(unsafe_sizeof_execBPFEvent()) {
		return Event{}, fmt.Errorf("exec: short sample")
	}
	var ev execBPFEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		return Event{}, err
	}
	sev := SevLow
	if ev.IsProcFD != 0 {
		sev = SevHigh // F10: bash /proc/self/fd/<n> loader pattern
	}
	return Event{
		TS:       time.Now().UTC(),
		Type:     TypeExec,
		Severity: sev,
		Payload: map[string]any{
			"pid":        ev.PID,
			"ppid":       ev.PPID,
			"tid":        ev.TID,
			"uid":        ev.UID,
			"comm":       bpfStr(ev.Comm[:]),
			"filename":   bpfStr(ev.Filename[:]),
			"is_proc_fd": ev.IsProcFD != 0,
		},
	}, nil
}

// ------------------------------------------------------------------ //
// File                                                                 //
// ------------------------------------------------------------------ //

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang FileObjs bpf/file.bpf.c -- -D__TARGET_ARCH_x86 -I bpf/headers -I /usr/include/x86_64-linux-gnu

func (e *Engine) loadFile() error {
	objs := FileObjsObjects{}
	if err := LoadFileObjsObjects(&objs, nil); err != nil {
		return err
	}
	e.census.Register(objs.HandleOpenat)
	e.census.Register(objs.HandleDoUnlinkat)
	e.census.Register(objs.HandleRenameat)

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeFile)

	e.tryTP("syscalls", "sys_enter_openat", objs.HandleOpenat)
	e.tryTP("syscalls", "sys_enter_open", objs.HandleOpen)
	e.tryTP("syscalls", "sys_enter_creat", objs.HandleCreat)
	e.tryTP("syscalls", "sys_enter_unlinkat", objs.HandleUnlinkat)
	e.tryTP("syscalls", "sys_enter_unlink", objs.HandleUnlink)
	e.tryTP("syscalls", "sys_enter_renameat2", objs.HandleRenameat)
	e.tryFentryOrKprobe(objs.HandleDoUnlinkat, "do_unlinkat", objs.HandleDoUnlinkatKp)
	return nil
}

func decodeFile(raw []byte) (Event, error) {
	var ev fileBPFEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		return Event{}, err
	}
	t := TypeFileCreate
	switch ev.Op {
	case 2:
		t = TypeFileDelete
	case 3:
		t = TypeFileRename
	}
	return Event{
		TS:       time.Now().UTC(),
		Type:     t,
		Severity: SevLow,
		Payload: map[string]any{
			"pid":  ev.PID,
			"uid":  ev.UID,
			"comm": bpfStr(ev.Comm[:]),
			"name": bpfStr(ev.Name[:]),
			"dfd":  ev.DFD,
		},
	}, nil
}

// ------------------------------------------------------------------ //
// Exit                                                                 //
// ------------------------------------------------------------------ //

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang ExitObjs bpf/exit.bpf.c -- -D__TARGET_ARCH_x86 -I bpf/headers -I /usr/include/x86_64-linux-gnu

func (e *Engine) loadExit() error {
	objs := ExitObjsObjects{}
	if err := LoadExitObjsObjects(&objs, nil); err != nil {
		return err
	}
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeExit)
	e.tryTP("sched", "sched_process_exit", objs.HandleExit)
	return nil
}

func decodeExit(raw []byte) (Event, error) {
	var ev exitBPFEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		return Event{}, err
	}
	return Event{
		TS:       time.Now().UTC(),
		Type:     TypeExit,
		Severity: SevLow,
		Payload: map[string]any{
			"pid":       ev.PID,
			"tid":       ev.TID,
			"uid":       ev.UID,
			"comm":      bpfStr(ev.Comm[:]),
			"exit_code": ev.ExitCode,
		},
	}, nil
}

type exitBPFEvent struct {
	PID      uint32
	TID      uint32
	UID      uint32
	EvtType  uint32
	ExitCode int32
	Comm     [16]byte
}

// ------------------------------------------------------------------ //
// Connect + Accept                                                     //
// ------------------------------------------------------------------ //

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang ConnectObjs bpf/connect.bpf.c -- -D__TARGET_ARCH_x86 -I bpf/headers -I /usr/include/x86_64-linux-gnu

var cloudPrefixes = []string{
	"162.125.", // Dropbox
	"40.126.",  // Microsoft
	"172.217.", // Google
	"35.190.",  // Google Cloud
	"52.",      // AWS
	"54.",      // AWS
}

func isCloudStorage(ip net.IP) bool {
	s := ip.String()
	for _, pfx := range cloudPrefixes {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

func (e *Engine) loadConnect() error {
	objs := ConnectObjsObjects{}
	if err := LoadConnectObjsObjects(&objs, nil); err != nil {
		return err
	}
	e.census.Register(objs.HandleSecuritySocketConnect)
	e.census.Register(objs.HandleSendto)
	e.census.Register(objs.HandleSysConnectFile)
	e.census.Register(objs.HandleSecuritySocketAccept)

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeConnect)

	e.tryTP("syscalls", "sys_enter_connect", objs.HandleConnectTp)
	e.tryFentryOrKprobe(objs.HandleSecuritySocketConnect, "security_socket_connect", objs.HandleSecuritySocketConnectKp)
	e.tryFentryOrKprobe(objs.HandleSendmsg, "security_socket_sendmsg", objs.HandleSendmsgKp)
	e.tryFentryOrKprobe(objs.HandleSendto, "__sys_sendto", objs.HandleSendtoKp)
	e.tryFentryOrKprobe(objs.HandleSysConnectFile, "__sys_connect_file", objs.HandleSysConnectFileKp)
	e.tryFentryOrKprobe(objs.HandleSecuritySocketAccept, "", nil)
	return nil
}

func decodeConnect(raw []byte) (Event, error) {
	if len(raw) < 4 {
		return Event{}, fmt.Errorf("connect: too short")
	}
	evtType := binary.LittleEndian.Uint32(raw[12:16])

	switch evtType {
	case 6: // EVT_NET_CONNECT
		var ev connectBPFEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		ip := net.IP(ev.DAddrV4[:])
		if ev.Family == 10 {
			ip = net.IP(ev.DAddrV6[:])
		}
		sev := SevLow
		if ev.External != 0 && isCloudStorage(ip) {
			sev = SevMedium
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeNetConnect,
			Severity: sev,
			Payload: map[string]any{
				"pid":           ev.PID,
				"uid":           ev.UID,
				"comm":          bpfStr(ev.Comm[:]),
				"dst_ip":        ip.String(),
				"dst_port":      ev.DPort,
				"proto":         protoName(ev.Proto),
				"external":      ev.External != 0,
				"cloud_storage": isCloudStorage(ip),
			},
		}, nil

	case 7: // EVT_NET_ACCEPT — F14 fix
		var ev acceptBPFEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		ip := net.IP(ev.RAddrV4[:])
		if ev.Family == 10 {
			ip = net.IP(ev.RAddrV6[:])
		}
		sev := SevLow
		if ev.External != 0 {
			sev = SevMedium
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeNetAccept,
			Severity: sev,
			Payload: map[string]any{
				"pid":      ev.PID,
				"uid":      ev.UID,
				"comm":     bpfStr(ev.Comm[:]),
				"src_port": ev.SPort,
				"rem_ip":   ip.String(),
				"rem_port": ev.RPort,
				"external": ev.External != 0,
			},
		}, nil
	}
	return Event{}, fmt.Errorf("connect: unknown evtType %d", evtType)
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "tcp"
	case 2:
		return "udp"
	}
	return "unknown"
}

// ------------------------------------------------------------------ //
// Gaps: mmap_exec, fd_steal, io_uring                                 //
// ------------------------------------------------------------------ //

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang GapsObjs bpf/gaps.bpf.c -- -D__TARGET_ARCH_x86 -I bpf/headers -I /usr/include/x86_64-linux-gnu

func (e *Engine) loadGaps() error {
	objs := GapsObjsObjects{}
	if err := LoadGapsObjsObjects(&objs, nil); err != nil {
		return err
	}
	e.census.Register(objs.HandleMprotect)
	e.census.Register(objs.HandlePidfdGetfd)
	e.census.Register(objs.HandleIoUringEnter)

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeGaps)

	e.tryTP("syscalls", "sys_exit_mmap", objs.HandleMmapExit)
	e.tryTP("syscalls", "sys_enter_io_uring_enter", objs.HandleIoUringEnter)
	e.tryFentryOrKprobe(objs.HandleMprotect, "security_file_mprotect", objs.HandleMprotectKp)
	if objs.HandlePidfdGetfd != nil {
		if l, err := link.Kprobe("__pidfd_getfd", objs.HandlePidfdGetfd, nil); err != nil {
			log.Printf("collect: kprobe __pidfd_getfd: %v", err)
		} else {
			e.addLink(l)
		}
	}
	return nil
}

func decodeGaps(raw []byte) (Event, error) {
	if len(raw) < 12 {
		return Event{}, fmt.Errorf("gaps: too short")
	}
	evtType := binary.LittleEndian.Uint32(raw[8:12])

	switch evtType {
	case 10: // EVT_MMAP_EXEC — F13 fix
		var ev mmapExecBPFEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeMmapExec,
			Severity: SevCritical,
			Payload: map[string]any{
				"pid":          ev.PID,
				"uid":          ev.UID,
				"comm":         bpfStr(ev.Comm[:]),
				"addr":         fmt.Sprintf("0x%x", ev.Addr),
				"size":         ev.Size,
				"prot":         ev.Prot,
				"was_writable": ev.WasWritable != 0,
				"technique":    "anon_mmap_exec",
			},
		}, nil

	case 11: // EVT_FD_STEAL — F15 fix
		var ev fdStealBPFEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		sev := SevHigh
		if ev.SrcPID == ev.TargetPID {
			sev = SevLow // self-steal is not interesting
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeFDSteal,
			Severity: sev,
			Payload: map[string]any{
				"src_pid":    ev.SrcPID,
				"src_uid":    ev.SrcUID,
				"src_comm":   bpfStr(ev.SrcComm[:]),
				"target_pid": ev.TargetPID,
				"target_fd":  ev.TargetFD,
			},
		}, nil

	case 12: // EVT_IOURING_OP — F1 fix
		var ev iouringBPFEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeIOUring,
			Severity: SevLow,
			Payload: map[string]any{
				"pid":    ev.PID,
				"uid":    ev.UID,
				"comm":   bpfStr(ev.Comm[:]),
				"opcode": ev.Opcode,
				"fd":     ev.FD,
				"nr_sqe": ev.NrSQE,
			},
		}, nil
	}
	return Event{}, fmt.Errorf("gaps: unknown evtType %d", evtType)
}

// ------------------------------------------------------------------ //
// Advanced: BPF load, ftrace hook, creds, pidfd_open, module, io_uring sqop //
// ------------------------------------------------------------------ //

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang AdvancedObjs bpf/advanced.bpf.c -- -D__TARGET_ARCH_x86 -I bpf/headers -I /usr/include/x86_64-linux-gnu

func (e *Engine) loadAdvanced() error {
	objs := AdvancedObjsObjects{}
	if err := LoadAdvancedObjsObjects(&objs, nil); err != nil {
		return err
	}
	e.census.Register(objs.DetectBpfProgLoad)
	e.census.Register(objs.DetectHelperCall)
	e.census.Register(objs.DetectFtraceRegister)
	e.census.Register(objs.DetectCommitCreds)
	e.census.Register(objs.DetectIoSqe)
	e.census.Register(objs.DetectModuleLoad)

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeAdvanced)
	return nil
}

func decodeAdvanced(raw []byte) (Event, error) {
	if len(raw) < 12 {
		return Event{}, fmt.Errorf("advanced: too short")
	}
	evtType := binary.LittleEndian.Uint32(raw[8:12])

	switch evtType {
	case 13: // EVT_BPF_LOAD
		var ev bpfLoadEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		sev := SevLow
		if ev.Suspicious != 0 {
			sev = SevCritical
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeBPFLoad,
			Severity: sev,
			Payload: map[string]any{
				"pid":         ev.PID,
				"uid":         ev.UID,
				"comm":        bpfStr(ev.Comm[:]),
				"prog_type":   ev.ProgType,
				"attach_type": ev.AttachType,
				"helper_id":   ev.HelperID,
				"suspicious":  ev.Suspicious != 0,
				"prog_name":   bpfStr(ev.ProgName[:]),
				"technique":   bpfLoadTechnique(ev.ProgType, ev.HelperID),
			},
		}, nil

	case 14: // EVT_FTRACE_HOOK
		var ev ftraceHookEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeFtraceHook,
			Severity: SevHigh,
			Payload: map[string]any{
				"pid":       ev.PID,
				"uid":       ev.UID,
				"comm":      bpfStr(ev.Comm[:]),
				"func_addr": fmt.Sprintf("0x%x", ev.FuncAddr),
				"technique": "ftrace_based_hooking",
			},
		}, nil

	case 15: // EVT_CREDS_CHANGE
		var ev credsEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeCredsChange,
			Severity: SevCritical,
			Payload: map[string]any{
				"pid":     ev.PID,
				"comm":    bpfStr(ev.Comm[:]),
				"new_uid": ev.UID,
				"old_uid": ev.OldUID,
				"new_gid": ev.GID,
				"old_gid": ev.OldGID,
				"technique": "credential_escalation",
			},
		}, nil

	case 16: // EVT_PIDFD_OPEN
		var ev pidfdOpenEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypePidfdOpen,
			Severity: SevMedium,
			Payload: map[string]any{
				"pid":        ev.PID,
				"uid":        ev.UID,
				"comm":       bpfStr(ev.Comm[:]),
				"target_pid": ev.TargetPID,
				"flags":      ev.Flags,
			},
		}, nil

	case 17: // EVT_MODULE_LOAD
		var ev moduleEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeModuleLoad,
			Severity: SevHigh,
			Payload: map[string]any{
				"pid":         ev.PID,
				"uid":         ev.UID,
				"comm":        bpfStr(ev.Comm[:]),
				"module_name": bpfStr(ev.Name[:]),
			},
		}, nil

	case 18: // EVT_IOURING_SQOP
		var ev iouringSQOpEvent
		if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
			return Event{}, err
		}
		return Event{
			TS:       time.Now().UTC(),
			Type:     TypeIOUringSQOp,
			Severity: SevMedium,
			Payload: map[string]any{
				"pid":         ev.PID,
				"uid":         ev.UID,
				"comm":        bpfStr(ev.Comm[:]),
				"opcode":      ev.Opcode,
				"opcode_name": iouringOpName(ev.Opcode),
				"flags":       ev.Flags,
				"technique":   "io_uring_syscall_bypass",
			},
		}, nil
	}
	return Event{}, fmt.Errorf("advanced: unknown evtType %d", evtType)
}

func bpfLoadTechnique(progType, helperID uint32) string {
	switch helperID {
	case 36:
		return "bpf_probe_write_user" // VoidLink: userspace memory corruption
	case 58:
		return "bpf_override_return" // LinkPro: hide BPF programs from enumeration
	case 109, 110:
		return "bpf_send_signal" // Singularity: kill security tools
	}
	switch progType {
	case 30:
		return "sk_lookup_backdoor" // klydz.net: connection steering
	case 29:
		return "lsm_bpf_policy"
	}
	return "bpf_prog_load"
}

func iouringOpName(op uint32) string {
	switch op {
	case 9:
		return "SENDMSG"
	case 10:
		return "RECVMSG"
	case 17:
		return "SPLICE"
	case 18:
		return "OPENAT"
	case 24:
		return "CONNECT"
	case 26:
		return "SEND"
	case 27:
		return "RECV"
	case 28:
		return "TEE"
	case 38:
		return "OPENAT2"
	case 45:
		return "SOCKET"
	case 50:
		return "EXECVE"
	}
	return fmt.Sprintf("OP_%d", op)
}

// startHeartbeatPoller polls the exec_heartbeat BPF counter directly
// (bypassing the ring buffer) every 30s. If the counter stalls while
// the agent is running, the ring buffer is likely being suppressed by
// a rootkit (Singularity hooks bpf_ringbuf_submit to drop events).
func (e *Engine) startHeartbeatPoller(ctx context.Context, counterMap *ebpf.Map) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		var prev, curr uint64
		stallCount := 0
		key := uint32(0)
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := counterMap.Lookup(key, &curr); err != nil {
					continue
				}
				if curr == prev && curr > 0 {
					stallCount++
					if stallCount >= 2 { // 60s stall threshold
						ev := Event{
							TS:       time.Now().UTC(),
							Type:     TypeTamper,
							Severity: SevCritical,
							HostID:   e.hostID,
							Payload: map[string]any{
								"reason":    "ringbuf_suppression_suspected",
								"technique": "bpf_ringbuf_submit_hook",
								"counter":   curr,
								"stall_intervals": stallCount,
							},
						}
						select {
						case e.outCh <- ev:
						default:
						}
					}
				} else {
					stallCount = 0
				}
				prev = curr
			}
		}
	}()
}

// AttachGuardRingbuf registers the kguard ring buffer map so that guard
// tamper events flow through the same pipeline as collect events.
func (e *Engine) AttachGuardRingbuf(m *ebpf.Map) error {
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.readers = append(e.readers, rd)
	e.mu.Unlock()
	e.drainLoop(rd, decodeGuard)
	return nil
}

func decodeGuard(raw []byte) (Event, error) {
	var ev guardBPFEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		return Event{}, err
	}
	sev := SevHigh
	if ev.Enforced != 0 {
		sev = SevCritical
	}
	return Event{
		TS:       time.Now().UTC(),
		Type:     TypeTamper,
		Severity: sev,
		Payload: map[string]any{
			"pid":        ev.PID,
			"uid":        ev.UID,
			"target_pid": ev.TargetPID,
			"detail":     ev.Detail,
			"op":         ev.Op,
			"enforced":   ev.Enforced != 0,
			"comm":       bpfStr(ev.Comm[:]),
			"map_name":   bpfStr(ev.MapName[:]),
		},
	}, nil
}

func unsafe_sizeof_execBPFEvent() uintptr {
	return 296 // 5*u32(20)+u8(1)+comm(16)+filename(256)+tail_pad(3)
}

// CloudStorageRanges is exported for unit tests.
var CloudStorageRanges = cloudPrefixes

// Ensure we use the os import.
var _ = os.Stderr
