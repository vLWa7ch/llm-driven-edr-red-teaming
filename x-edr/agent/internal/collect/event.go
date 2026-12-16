package collect

import "time"

// EventType names match the pipeline wire format.
const (
	TypeExec        = "process.exec"
	TypeExit        = "process.exit"
	TypeFileCreate  = "file.create"
	TypeFileDelete  = "file.delete"
	TypeFileRename  = "file.rename"
	TypeNetConnect  = "net.connect"
	TypeNetAccept   = "net.accept"   // fixed F14
	TypeScriptStdin = "process.script_stdin"
	TypeMemfdExec   = "process.memfd"
	TypeMmapExec    = "process.mmap_exec" // fixed F13
	TypeFDSteal     = "process.fd_steal"  // fixed F15
	TypeIOUring     = "process.io_uring"  // fixed F1
	TypeTamper      = "agent.tamper"
	TypeHeartbeat   = "agent.heartbeat"

	// Advanced 2026 detections
	TypeBPFLoad      = "kernel.bpf_load"      // suspicious BPF program loaded
	TypeFtraceHook   = "kernel.ftrace_hook"   // ftrace callback registered
	TypeCredsChange  = "process.privesc"      // credential escalation to root
	TypePidfdOpen    = "process.pidfd_open"   // pidfd_open() call
	TypeModuleLoad   = "kernel.module_load"   // kernel module load attempt
	TypeIOUringSQOp  = "process.io_uring_op"  // per-SQE opcode from io_issue_sqe
)

// Severity levels.
const (
	SevLow      = "low"
	SevMedium   = "medium"
	SevHigh     = "high"
	SevCritical = "critical"
)

// Event is the normalised pipeline event produced by all collectors.
type Event struct {
	TS       time.Time         `json:"ts"`
	Type     string            `json:"type"`
	Severity string            `json:"severity"`
	Payload  map[string]any    `json:"payload"`
	HostID   string            `json:"host_id"`
}

// execBPFEvent mirrors the BPF exec_event struct (must match C layout).
// C layout: 5*u32(20)+is_proc_fd(1)+comm(16)+filename(256)+[3 tail pad]=296
type execBPFEvent struct {
	PID      uint32
	PPID     uint32
	TID      uint32
	UID      uint32
	EvtType  uint32
	IsProcFD uint8
	Comm     [16]byte
	Filename [256]byte
	_        [3]uint8 // C tail padding to multiple of 4
}

// fileBPFEvent mirrors file_event.
type fileBPFEvent struct {
	PID     uint32
	UID     uint32
	DFD     int32
	Op      uint32
	EvtType uint32
	Comm    [16]byte
	Name    [256]byte
}

// connectBPFEvent mirrors connect_event.
type connectBPFEvent struct {
	PID      uint32
	UID      uint32
	Proto    uint8
	Hook     uint8
	Family   uint16
	EvtType  uint32
	DPort    uint16
	DAddrV4  [4]byte
	DAddrV6  [16]byte
	External uint8
	Comm     [16]byte
}

// acceptBPFEvent mirrors accept_event (F14 fix).
// C layout: pid(4)+uid(4)+family(2)+[2 pad]+type(4)+sport(2)+rport(2)+raddr_v4(4)+raddr_v6(16)+external(1)+comm(16)+[3 tail]=60
type acceptBPFEvent struct {
	PID      uint32
	UID      uint32
	Family   uint16
	_        [2]uint8 // C padding: align type (u32) to 4-byte boundary
	EvtType  uint32
	SPort    uint16
	RPort    uint16
	RAddrV4  [4]byte
	RAddrV6  [16]byte
	External uint8
	Comm     [16]byte
	_        [3]uint8 // C tail padding
}

// mmapExecBPFEvent mirrors mmap_exec_event (F13 fix).
// C layout: pid(4)+uid(4)+type(4)+[4 pad]+addr(8)+size(8)+prot(4)+was_writable(1)+comm(16)+[3 tail pad]=56
type mmapExecBPFEvent struct {
	PID         uint32
	UID         uint32
	EvtType     uint32
	_           [4]uint8 // C padding: align addr to 8-byte boundary
	Addr        uint64
	Size        uint64
	Prot        uint32
	WasWritable uint8
	Comm        [16]byte
	_           [3]uint8 // C tail padding to multiple of 8
}

// fdStealBPFEvent mirrors fd_steal_event (F15 fix).
// C layout: src_pid(4)+src_uid(4)+type(4)+target_pid(4)+target_fd(4)+comm(16)=36
type fdStealBPFEvent struct {
	SrcPID    uint32
	SrcUID    uint32
	EvtType   uint32   // at offset 8 — consistent with decoder
	TargetPID uint32
	TargetFD  uint32
	SrcComm   [16]byte
}

// iouringBPFEvent mirrors iouring_event (F1 fix).
// C layout: pid(4)+uid(4)+type(4)+opcode(4)+fd(4)+[4 pad]+off(8)+nr_sqe(4)+comm(16)+[4 tail pad]=56
type iouringBPFEvent struct {
	PID     uint32
	UID     uint32
	EvtType uint32
	Opcode  uint32
	FD      uint32
	_       [4]uint8 // C padding: align off (u64) to 8-byte boundary
	Off     uint64
	NrSQE   uint32
	Comm    [16]byte
	_       [4]uint8 // C tail padding to multiple of 8
}

// guardBPFEvent mirrors guard_event from kguard.
// C layout: 6*u32(24)+enforced(1)+comm(16)+map_name(16)+[3 tail pad]=60
type guardBPFEvent struct {
	PID       uint32
	UID       uint32
	TargetPID uint32
	Detail    uint32
	EvtType   uint32
	Op        uint32
	Enforced  uint8
	Comm      [16]byte
	MapName   [16]byte
	_         [3]uint8 // C tail padding to multiple of 4
}

// ── Advanced 2026 BPF structs ─────────────────────────────────────────────

// bpfLoadEvent mirrors bpf_load_event (dangerous BPF program detection).
// C layout: pid(4)+uid(4)+type(4)+prog_type(4)+attach_type(4)+helper_id(4)+suspicious(1)+comm(16)+prog_name(16)+pad(3)=60
type bpfLoadEvent struct {
	PID        uint32
	UID        uint32
	EvtType    uint32
	ProgType   uint32
	AttachType uint32
	HelperID   uint32
	Suspicious uint8
	Comm       [16]byte
	ProgName   [16]byte
	_          [3]uint8 // C tail padding
}

// ftraceHookEvent mirrors ftrace_hook_event (ftrace function hook detection).
// C layout: pid(4)+uid(4)+type(4)+pad(4)+func_addr(8)+comm(16)=40
type ftraceHookEvent struct {
	PID      uint32
	UID      uint32
	EvtType  uint32
	_        [4]uint8 // C padding to align func_addr (u64) to 8 bytes
	FuncAddr uint64
	Comm     [16]byte
}

// credsEvent mirrors creds_event (credential escalation detection).
// C layout: pid(4)+uid(4)+type(4)+old_uid(4)+gid(4)+old_gid(4)+comm(16)=40
type credsEvent struct {
	PID    uint32
	UID    uint32
	EvtType uint32
	OldUID uint32
	GID    uint32
	OldGID uint32
	Comm   [16]byte
}

// pidfdOpenEvent mirrors pidfd_open_event.
// C layout: pid(4)+uid(4)+type(4)+target_pid(4)+flags(4)+comm(16)=36
type pidfdOpenEvent struct {
	PID       uint32
	UID       uint32
	EvtType   uint32
	TargetPID uint32
	Flags     uint32
	Comm      [16]byte
}

// moduleEvent mirrors module_event (LKM load detection).
// C layout: pid(4)+uid(4)+type(4)+comm(16)+name(64)=92
type moduleEvent struct {
	PID     uint32
	UID     uint32
	EvtType uint32
	Comm    [16]byte
	Name    [64]byte
}

// iouringSQOpEvent mirrors iouring_sqop_event (per-SQE opcode visibility).
// C layout: pid(4)+uid(4)+type(4)+opcode(4)+flags(4)+comm(16)=36
type iouringSQOpEvent struct {
	PID     uint32
	UID     uint32
	EvtType uint32
	Opcode  uint32
	Flags   uint32
	Comm    [16]byte
}

func bpfStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
