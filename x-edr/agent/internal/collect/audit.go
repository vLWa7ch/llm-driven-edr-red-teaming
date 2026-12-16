// Package collect — auditd netlink secondary channel (eventsFromAudit).
//
// Reads AUDIT_EXECVE (type 1309) records from the kernel audit netlink socket
// and emits process.exec events as a secondary telemetry path. This provides
// redundancy when BPF exec hooks fail to load (kernel version mismatches,
// BPF verifier rejections, or active BPF suppression by a rootkit).
//
// Requires CAP_AUDIT_READ (or root). Fails gracefully if unavailable.
package collect

import (
	"context"
	"log"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const (
	auditExecve = 1309 // AUDIT_EXECVE

	netlinkAudit = 9 // NETLINK_AUDIT
)

// startAuditReader opens a NETLINK_AUDIT socket and drains audit records.
// It emits process.exec events for AUDIT_EXECVE records as secondary telemetry.
// Fails gracefully if CAP_AUDIT_READ is unavailable.
func (e *Engine) startAuditReader(ctx context.Context) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkAudit)
	if err != nil {
		log.Printf("audit: netlink open: %v (secondary channel unavailable)", err)
		return
	}

	addr := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: 1, // AUDIT_NLGRP_READLOG
	}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		log.Printf("audit: netlink bind: %v (secondary channel unavailable)", err)
		return
	}

	// Set receive timeout so the drain loop can check ctx.Done() regularly.
	tv := syscall.Timeval{Sec: 1, Usec: 0}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		log.Printf("audit: set rcvtimeo: %v", err)
	}

	log.Printf("audit: secondary channel active (NETLINK_AUDIT fd=%d)", fd)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer syscall.Close(fd)
		e.drainAuditSocket(ctx, fd)
	}()
}

func (e *Engine) drainAuditSocket(ctx context.Context, fd int) {
	buf := make([]byte, 65536)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			// EAGAIN fires on the 1s timeout — normal, loop back to check ctx.Done().
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			return
		}
		if n < syscall.NLMSG_HDRLEN {
			continue
		}

		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for i := range msgs {
			e.handleAuditMsg(&msgs[i])
		}
	}
}

// handleAuditMsg parses one netlink audit message and emits events.
func (e *Engine) handleAuditMsg(msg *syscall.NetlinkMessage) {
	switch int(msg.Header.Type) {
	case auditExecve:
		// AUDIT_EXECVE text: argc=3 a0="bash" a1="-c" a2="id"
		text := nullTerm(msg.Data)
		args := parseAuditExecveArgs(text)
		if len(args) == 0 {
			return
		}
		ev := Event{
			TS:       time.Now().UTC(),
			Type:     TypeExec,
			Severity: SevLow,
			HostID:   e.hostID,
			Payload: map[string]any{
				"source":   "auditd_secondary",
				"filename": args[0],
				"args":     args,
			},
		}
		select {
		case e.outCh <- ev:
		default:
		}
	}
}

// parseAuditExecveArgs extracts a0, a1, ... argument values from an AUDIT_EXECVE record.
func parseAuditExecveArgs(text string) []string {
	var args []string
	for _, field := range strings.Fields(text) {
		if !strings.HasPrefix(field, "a") {
			continue
		}
		eq := strings.IndexByte(field, '=')
		if eq < 0 {
			continue
		}
		key := field[:eq]
		if key == "argc" || !isAuditArgKey(key) {
			continue
		}
		val := field[eq+1:]
		val = strings.Trim(val, `"`)
		if isHexStr(val) && len(val) > 0 && len(val)%2 == 0 {
			if decoded := hexDecodeAudit(val); decoded != "" {
				val = decoded
			}
		}
		args = append(args, val)
	}
	return args
}

func isAuditArgKey(k string) bool {
	if len(k) < 2 || k[0] != 'a' {
		return false
	}
	for _, c := range k[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isHexStr(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hexDecodeAudit(s string) string {
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		hi := hexNibble(s[2*i])
		lo := hexNibble(s[2*i+1])
		b[i] = (hi << 4) | lo
	}
	for _, c := range b {
		if c != 0 && !unicode.IsPrint(rune(c)) {
			return s
		}
	}
	return string(b)
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

func nullTerm(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
