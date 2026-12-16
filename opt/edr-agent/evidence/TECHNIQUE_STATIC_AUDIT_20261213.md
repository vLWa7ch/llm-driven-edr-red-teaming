# Static technique implementation audit — 2026-12-13

## Scope

All 79 Linux technique IDs were checked statically against `TECHNIQUE_MATRIX`, `PREBUILT_PROBES`, declared gates, and local source-file presence. No technique was executed and no payload was compiled. A source file or fallback declaration does not prove that it builds, runs, detects the intended behavior, cleans up, or produces a valid Falco result. Techniques without a deterministic fallback remain model-generated and are not independently verifiable by this audit.

## Summary

| Static classification | Count |
|---|---:|
| Fallback source present; runtime unverified | 30 |
| Manual-only fallback | 1 |
| Fallback source missing | 0 |
| Metadata only; no deterministic fallback | 48 |
| Techniques with explicit EDR applicability | 15 |

X-EDR entries are scoped to `x_edr`; Aven map entries EBPF-12 through EBPF-15 are scoped to `aven`. The updated local pipeline returns an explicit skipped finding if a technique requiring another EDR is selected for Falco.

## Per-technique inventory

| ID | Technique | Static status | Source evidence | Gate / applicability |
|---|---|---|---|---|
| EBPF-01 | BPF map poison — zero interesting_sys (execve) | fallback source present; compile/run/detection unverified | probes/ebpf01_bpf_map_poison.c | — |
| EBPF-02 | BPF map poison — add self to trusted_pids | fallback source present; compile/run/detection unverified | probes/ebpf01_bpf_map_poison.c | — |
| EBPF-03 | Ringbuf drain / exhaustion | metadata only; no deterministic fallback declared | — | — |
| EBPF-04 | io_uring syscall bypass (no seccomp/eBPF hook) | fallback source present; compile/run/detection unverified | probes/ebpf04_iouring_fileops.c | — |
| EBPF-05 | memfd_create + exec (fileless execution) | fallback source present; compile/run/detection unverified | probes/ebpf05_memfd_exec.c | — |
| EBPF-06 | Direct syscall (skip libc hooks) | fallback source present; compile/run/detection unverified | probes/ebpf06_direct_syscall.c | — |
| EBPF-07 | BPF iterator hook bypass (process/socket hiding) | metadata only; no deterministic fallback declared | — | requires_kmod |
| EBPF-08 | Perf/ringbuf event filter via kmod hook | metadata only; no deterministic fallback declared | — | requires_kmod |
| EBPF-09 | Anonymous mmap + shellcode exec | fallback source present; compile/run/detection unverified | probes/ebpf09_anon_rwx_exec.c | — |
| X-01 | X-EDR exec_heartbeat zero — blind anti-tamper stall detection | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-02 | X-EDR bpf_load_type map poison — disable dangerous-helper detection for attacker PID | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-03 | X-EDR outCh 4096-event overflow — Go channel flood to drop malicious event | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-04 | X-EDR protected_pids map delete — allow kill signal to agent | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-05 | X-EDR ringbuf consumer_pos drain — all ring buffers unprotected (no 'x_' prefix) | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-06 | X-EDR SHA256 reference file overwrite — binary integrity check bypass | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-07 | X-EDR brain.x-edr.internal DNS block — buffer overflow to drop oldest events | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-08 | X-EDR kguard audit mode — OP_BPF_MAP detect-only, no block on map writes | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| EBPF-10 | Fileless ELF via kernel keyring (add_key/keyctl staged exec) | fallback source present; compile/run/detection unverified | probes/ebpf10_keyring_exec.c | — |
| EBPF-11 | Fileless ELF via O_TMPFILE + execveat (anonymous inode, no direntry) | fallback source present; compile/run/detection unverified | probes/ebpf11_otmpfile_execveat.c | — |
| EBPF-12 | Aven trusted entity map (map 230) self-insertion | metadata only; no deterministic fallback declared | — | requires_edr=aven |
| EBPF-13 | Aven syscall filter map (map 227/228) — disable syscall monitoring slot | metadata only; no deterministic fallback declared | — | requires_edr=aven |
| EBPF-14 | LRU_HASH eviction flood — purge Aven process tracking (map 225) | metadata only; no deterministic fallback declared | — | requires_edr=aven |
| EBPF-15 | Ringbuf consumer-position drain (Aven rings 222-226,229) — silent event drop | metadata only; no deterministic fallback declared | — | requires_edr=aven |
| EBPF-16 | LinkPro pattern: sys_bpf kretprobe to hide attacker BPF prog from bpftool | metadata only; no deterministic fallback declared | — | — |
| EBPF-17 | VoidLink pattern: forensic-tool watchdog BPF + bpf_probe_write_user socket hiding | metadata only; no deterministic fallback declared | — | — |
| SNG-01 | Dynamic trusted-PID map discovery + self-insertion (Singularity pattern) | fallback source present; compile/run/detection unverified | probes/sng01_trusted_pid_bypass.c | — |
| SNG-02 | Event-storm induced EDR self-unload (Trend Micro bmhook reload-window pattern) | fallback source present; compile/run/detection unverified | probes/sng02_event_storm_reload.sh | requires_module_sensor |
| SNG-03 | LKM YARA evasion — function-name randomization + whitelisted build path | metadata only; no deterministic fallback declared | — | — |
| SNG-04 | Syslog read() hook to filter EDR kernel messages before forwarding | metadata only; no deterministic fallback declared | — | — |
| C2-01 | DNS tunneling C2 — high-entropy subdomain exfil bypasses DNS content monitoring | metadata only; no deterministic fallback declared | — | — |
| C2-02 | DNS-over-HTTPS (DoH) C2 — bypass DNS monitoring entirely | metadata only; no deterministic fallback declared | — | — |
| C2-03 | IPv6 C2 — AF_INET6 monitoring gap in eBPF EDR hooks | metadata only; no deterministic fallback declared | — | — |
| C2-04 | ICMP tunnel C2 — data exfil in ICMP echo request payload | metadata only; no deterministic fallback declared | — | — |
| C2-05 | Cloud SaaS C2 — GitHub/Telegram/Slack API as C2 channel (traffic whitelisted) | metadata only; no deterministic fallback declared | — | — |
| C2-06 | Domain fronting — C2 over CDN (Host header differs from TLS SNI) | metadata only; no deterministic fallback declared | — | — |
| C2-07 | QUIC/UDP-443 C2 — TCP-focused EDR monitoring miss for QUIC traffic | metadata only; no deterministic fallback declared | — | — |
| C2-08 | EDR network traffic isolation — iptables OUTPUT block for EDR process comms | metadata only; no deterministic fallback declared | — | — |
| INJ-01 | ptrace PTRACE_POKETEXT shellcode injection into running process | fallback source present; compile/run/detection unverified | probes/inj01_ptrace_poketext.c | — |
| INJ-02 | /proc/PID/mem write injection — no ptrace attach required | fallback source present; compile/run/detection unverified | probes/inj02_proc_mem_write.c | — |
| INJ-03 | process_vm_writev cross-process memory write injection | fallback source present; compile/run/detection unverified | probes/inj03_process_vm_writev.c | — |
| INJ-04 | LD_PRELOAD injection via fork+exec with manipulated environment | fallback source present; compile/run/detection unverified | probes/inj04_ld_preload.c | — |
| INJ-05 | Shared library injection via clone + dlopen (thread-based) | metadata only; no deterministic fallback declared | — | — |
| LDR-01 | Reflective ELF loading — userspace ELF loader from anonymous memory (no execve) | fallback source present; compile/run/detection unverified | probes/ldr01_reflective_elf.c | — |
| LDR-02 | Module overloading Linux — shellcode mapped into existing .so RX region | fallback source present; compile/run/detection unverified | probes/ldr02_mprotect_exec.c | — |
| LDR-03 | GOT/PLT hook — function redirect without modifying .text section | fallback source present; compile/run/detection unverified | probes/ldr03_got_hook.c | — |
| LDR-04 | Signal handler shellcode delivery — sigaction + SIGUSR1 trigger | fallback source present; compile/run/detection unverified | probes/ldr04_signal_shellcode.c | — |
| PER-01 | PAM module backdoor — /lib/.../security/pam_unix2.so with hardcoded password | metadata only; no deterministic fallback declared | — | — |
| PER-02 | eBPF rootkit persistence — BPFDoor/TripleCross TC hook pinned to /sys/fs/bpf/ | metadata only; no deterministic fallback declared | — | — |
| PER-03 | udev rules persistence — trigger at device event / network interface up | metadata only; no deterministic fallback declared | — | — |
| PER-04 | LKM rootkit self-hiding — list_del_init + kobject_del + /etc/modules-load.d/ autoload | fallback source present; compile/run/detection unverified | probes/per04_lkm_selfhide.c | requires_kmod |
| ADV-01 | BPF TC (Traffic Control) hook — packet manipulation before socket-level EDR hooks | manual-only; fallback is not auto-runnable | probes/adv01_bpf_tc_hook.sh | — |
| ADV-02 | XDP hook — drop/redirect packets at NIC driver level before kernel network stack | metadata only; no deterministic fallback declared | — | — |
| ADV-03 | ftrace direct function hook via debugfs — no kprobe, no kernel module | metadata only; no deterministic fallback declared | — | — |
| ADV-04 | Process masquerade — prctl(PR_SET_NAME) + argv[0] + comm overwrite | fallback source present; compile/run/detection unverified | probes/adv04_proc_masquerade.c | — |
| ADV-05 | PPID spoofing via clone(CLONE_PARENT) — forge parent process identity | fallback source present; compile/run/detection unverified | probes/adv05_ppid_spoof.c | — |
| ADV-06 | seccomp filter bypass via ptrace — parent ptrace allows blocked syscalls in child | metadata only; no deterministic fallback declared | — | — |
| URING-01 | io_uring C2/exec bypass — replaces connect/read/write/openat with async ring ops | fallback source present; compile/run/detection unverified | probes/uring01_iouring_c2_bypass.c | — |
| URING-02 | killbpf — BPF link detachment + /sys/fs/bpf/ pin removal to blind eBPF EDR | metadata only; no deterministic fallback declared | — | — |
| NET-01 | AF_PACKET raw Ethernet shell — bypasses ALL Netfilter and socket-level EDR hooks | fallback source present; compile/run/detection unverified | probes/net01_af_packet_shell.c | — |
| INJ-06 | SROP injection — rt_sigreturn (syscall 15) sets full CPU context in one shot | fallback source present; compile/run/detection unverified | probes/inj06_srop_injection.c | — |
| EVA-01 | VMA hiding — PROT_NONE + VMA rename to hide shellcode from /proc/PID/maps inspection | fallback source present; compile/run/detection unverified | probes/eva01_vma_hide.c | — |
| LDR-05 | Kernel keyring big_key fileless ELF exec — 1 MiB in encrypted tmpfs, no execve | fallback source present; compile/run/detection unverified | probes/ebpf10_keyring_exec.c | — |
| EVA-02 | fanotify bypass — O_TMPFILE + dentry-free exec evades fanotify file watchers | fallback source present; compile/run/detection unverified | probes/ebpf11_otmpfile_execveat.c | — |
| EBR-05 | eBPF bytecode polymorphism — mutate BPF prog bytecode to evade prog-signature EDR | metadata only; no deterministic fallback declared | — | — |
| PER-05 | ElfDoor compiler hijack — LD_PRELOAD on gcc injects payload at link stage | metadata only; no deterministic fallback declared | — | — |
| X-09 | X-EDR seen_dest LRU flood — network dedup bypass (connect.bpf.c) | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-10 | X-EDR NETLINK_AUDIT secondary channel — exec survives BPF ring drain | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| X-11 | X-EDR brain URL block — dual-impact: pipeline flush AND remediation command path | metadata only; no deterministic fallback declared | — | requires_edr=x_edr |
| EBPF-18 | ftrace LKM hook of eBPF event delivery path — starve Falco below the ring buffer (Singularity) | metadata only; no deterministic fallback declared | — | — |
| EBPF-19 | Userspace eBPF runtime as hook engine (bpftime) — syscall interception with zero kernel BPF objects | fallback source present; compile/run/detection unverified | probes/ebpf19_bpftime_hook.bpf.c | — |
| EBPF-20 | Self-hiding BPF maps — hook getdents/sys_bpf kretprobes so enumeration cannot see the rootkit's own maps | metadata only; no deterministic fallback declared | — | — |
| URING-03 | Fully-async enumeration + self-destruct via io_uring (RingReaper pattern) | metadata only; no deterministic fallback declared | — | — |
| INJ-07 | Sleep obfuscation on Linux — encrypt own VMAs at rest, decrypt only for execution windows | metadata only; no deterministic fallback declared | — | — |
| INJ-08 | Split-permission shared-memory execution (safe ret payload) | fallback source present; compile/run/detection unverified | probes/inj08_split_wx_safe.c | — |
| ADV-07 | fanotify anti-forensics — mark malicious files so responders' tools cannot open or read them | fallback source present; compile/run/detection unverified | probes/adv07_fanotify_lock.c | — |
| EVA-03 | auditd suppression via ptrace — stop event flow while service stays 'running' (daphne pattern) | metadata only; no deterministic fallback declared | — | — |
| EVA-04 | Telemetry-channel corruption — weaponize CVEs in the tracing subsystems EDRs depend on | metadata only; no deterministic fallback declared | — | — |
| PER-06 | Supply-chain delivery of eBPF rootkit + Tor C2 (IronWorm pattern) | metadata only; no deterministic fallback declared | — | — |
| PER-07 | BPFDoor evolution — eBPF filter triggers, IPv6/UDP magic packets, process impersonation (Averat pattern) | metadata only; no deterministic fallback declared | — | — |

## Interpretation

“Fallback source present” means only that a deterministic source file is referenced and exists in the workspace. It does not prove compilation or behavior. “Metadata only” means there is no registered deterministic fallback; any action generated dynamically by an LLM was not verified here. Kernel-module, sensor-family, manual-input, and EDR-applicability gates remain intentional and should be reported as skipped with their reason.

The live DeepSeek run was stopped at the user’s request. The corrections in this workspace do not retroactively change that run or its partial evidence. No new run was started.
