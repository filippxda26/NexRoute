package main

import (
	"encoding/binary"
	"errors"
	"fmt"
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
// per-name state on the common path. Response packets are never requests.
// Non-QUERY opcodes and extended label encodings are handled separately.
func checkDNSWire(msg []byte) dnsWireIssue {
	bad := func(reason string) dnsWireIssue { return dnsWireIssue{reason: reason} }
	if len(msg) < 12 {
		return bad("short_header")
	}
	if msg[2]&0x80 != 0 {
		return bad("response_not_query")
	}
	opcode := (msg[2] >> 3) & 15
	// DSO has a TLV body rather than DNS sections. Unknown opcodes are
	// answered locally with NOTIMP, without reflecting their bodies.
	if opcode != 0 && opcode != 4 && opcode != 5 {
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
	if (opcode == 4 || opcode == 5) && questions != 1 {
		return bad("missing_zone_question")
	}

	off := 12
	for i := 0; i < questions+records; i++ {
		question := i < questions
		end, reason := dnsWireNameEnd(msg, off, question)
		if reason == "unchecked_extended_label" && opcode == 0 {
			return dnsWireIssue{} // preserve existing QUERY compatibility
		}
		if reason != "" {
			return bad(reason)
		}
		off = end
		if question {
			if len(msg)-off < 4 {
				return bad("truncated_question")
			}
			// UPDATE and NOTIFY carry a single SOA zone/question.
			if (opcode == 4 || opcode == 5) && binary.BigEndian.Uint16(msg[off:off+2]) != 6 {
				return bad("invalid_zone_type")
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

// Bound locally handled packet notices independently of upstream failures.
// Callers use a fixed set of reason/opcode keys, not client-controlled strings.
func (p *policy) allowLocalDNSNotice(key string) bool {
	now := time.Now()
	p.malformedMu.Lock()
	defer p.malformedMu.Unlock()
	if p.malformedLogAt == nil {
		p.malformedLogAt = make(map[string]time.Time)
	}
	if now.Before(p.malformedLogAt[key]) {
		return false
	}
	p.malformedLogAt[key] = now.Add(5 * time.Second)
	return true
}

// Malformed traffic is not an upstream outage.
func (p *policy) reportMalformedDNS(profile relayProfile, network string, src netip.Addr, msg []byte, issue dnsWireIssue) {
	if !p.allowLocalDNSNotice(issue.reason) {
		return
	}
	action := "drop"
	if network == "tcp" {
		action = "close"
	}
	relayLog(syslog.LOG_WARNING, "native DNS rejected malformed packet: profile %d %s source=%s packet_status=malformed packet_reason=%s trailing_bytes=%d action=%s %s",
		profile.Port, network, src, issue.reason, issue.trailing, action, inspectDNSQuestion(msg).String())
}

// IQUERY is obsolete (RFC 3425); STATUS is not implemented by this relay.
// RFC 8906 recommends NOTIMP for unimplemented or unknown opcodes.
// Preserve forwarding for QUERY, NOTIFY, UPDATE and DSO. Do not send an
// answer to a packet already marked as a response, or a truncated header.
func dnsOpcodeNotImplemented(msg []byte) []byte {
	if len(msg) < 12 || msg[2]&0x80 != 0 {
		return nil
	}
	opcode := (msg[2] >> 3) & 15
	switch opcode {
	case 0, 4, 5, 6:
		return nil
	}
	// The body of an unimplemented opcode need not follow QUERY layout.
	// Use a header-only answer with the original ID, opcode and RD bit.
	// Clear all counts and other flags; do not reflect untrusted payload.
	response := make([]byte, 12)
	copy(response[:2], msg[:2])
	response[2] = 0x80 | (msg[2] & 0x79)
	response[3] = 4 // NOTIMP
	return response
}

func (p *policy) reportUnsupportedDNSOpcode(profile relayProfile, network string, src netip.Addr, msg []byte) {
	opcode := (msg[2] >> 3) & 15
	if !p.allowLocalDNSNotice(fmt.Sprintf("notimp_opcode_%d", opcode)) {
		return
	}
	relayLog(syslog.LOG_INFO, "native DNS unsupported opcode answered locally: profile %d %s source=%s packet_status=unsupported action=notimp response_rcode=4 %s",
		profile.Port, network, src, inspectDNSQuestion(msg).String())
}
