package main

import (
	"encoding/binary"
	"errors"
	"log/syslog"
	"net/netip"
	"time"
)

var errMalformedDNSPacket = errors.New("malformed DNS packet")

type dnsWireIssue struct {
	reason   string
	trailing int
}

// Check the wire envelope without decoding arbitrary RDATA or allocating
// per-name state on the common path. Unknown opcodes and extended label
// encodings remain the core's responsibility.
func checkDNSWire(msg []byte) dnsWireIssue {
	bad := func(reason string) dnsWireIssue { return dnsWireIssue{reason: reason} }
	if len(msg) < 12 {
		return bad("short_header")
	}
	if msg[2]&0xf8 != 0 { // QR or non-QUERY opcode
		return dnsWireIssue{}
	}
	questions := int(binary.BigEndian.Uint16(msg[4:6]))
	records := int(binary.BigEndian.Uint16(msg[6:8])) +
		int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	// A root question takes at least five bytes and a resource record
	// at least eleven, even with empty RDATA.
	if questions*5+records*11 > len(msg)-12 {
		return bad("counts_exceed_length")
	}
	if questions > 1 {
		return bad("multiple_questions")
	}

	off := 12
	for i := 0; i < questions+records; i++ {
		question := i < questions
		end, reason := dnsWireNameEnd(msg, off, question)
		if reason == "unchecked_extended_label" {
			return dnsWireIssue{} // do not reject an unrecognized encoding
		}
		if reason != "" {
			return bad(reason)
		}
		off = end
		if question {
			if len(msg)-off < 4 {
				return bad("truncated_question")
			}
			off += 4
			continue
		}
		if len(msg)-off < 10 {
			return bad("truncated_record_header")
		}
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if rdlen > len(msg)-off {
			return bad("truncated_rdata")
		}
		off += rdlen
	}
	if off != len(msg) {
		return dnsWireIssue{reason: "trailing_bytes", trailing: len(msg)-off}
	}
	return dnsWireIssue{}
}

// A first question has no earlier name to reference. For record owners,
// check that a pointer points backward into the DNS body. Do not attempt
// to validate arbitrary RDATA name targets or interpret record contents.
func dnsWireNameEnd(msg []byte, off int, question bool) (int, string) {
	expanded := 0
	for off < len(msg) {
		start := off
		n := int(msg[off])
		off++
		if n == 0 {
			return off, ""
		}
		switch n & 0xc0 {
		case 0xc0:
			if off >= len(msg) {
				return 0, "truncated_compression_pointer"
			}
			target := (n&0x3f)<<8 | int(msg[off])
			if question || target < 12 || target >= start {
				return 0, "invalid_compression_pointer"
			}
			return off + 1, ""
		case 0x40:
			return 0, "unchecked_extended_label"
		case 0x80:
			return 0, "reserved_label_type"
		}
		if n > len(msg)-off {
			return 0, "truncated_label"
		}
		expanded += n + 1
		if expanded > 254 {
			return 0, "name_too_long"
		}
		off += n
	}
	return 0, "truncated_name"
}

// Malformed traffic is not an upstream outage. Log it independently with
// a bounded rate per reason, without waking the forwarding health check.
func (p *policy) reportMalformedDNS(profile relayProfile, network string, src netip.Addr, msg []byte, issue dnsWireIssue) {
	now := time.Now()
	p.malformedMu.Lock()
	if p.malformedLogAt == nil {
		p.malformedLogAt = make(map[string]time.Time)
	}
	if now.Before(p.malformedLogAt[issue.reason]) {
		p.malformedMu.Unlock()
		return
	}
	p.malformedLogAt[issue.reason] = now.Add(5 * time.Second)
	p.malformedMu.Unlock()
	action := "drop"
	if network == "tcp" {
		action = "close"
	}
	relayLog(syslog.LOG_WARNING, "native DNS rejected malformed packet: profile %d %s source=%s packet_status=malformed packet_reason=%s trailing_bytes=%d action=%s %s",
		profile.Port, network, src, issue.reason, issue.trailing, action, inspectDNSQuestion(msg).String())
}
