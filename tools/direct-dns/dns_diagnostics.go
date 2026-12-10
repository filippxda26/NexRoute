package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Diagnostics inspect the header and question section only. They never decide
// whether a packet can use Direct, be retried, or receive a synthetic answer.
type dnsQuestionDiagnostic struct {
	status, reason, name string
	size, flags, questions, answers, authority, additional int
	typ, class uint16
	header, firstQuestion bool
}

func inspectDNSQuestion(msg []byte) dnsQuestionDiagnostic {
	d := dnsQuestionDiagnostic{status: "malformed", reason: "short_header", name: "<invalid>", size: len(msg)}
	if len(msg) < 12 {
		return d
	}
	d.header = true
	d.flags = int(binary.BigEndian.Uint16(msg[2:4]))
	d.questions = int(binary.BigEndian.Uint16(msg[4:6]))
	d.answers = int(binary.BigEndian.Uint16(msg[6:8]))
	d.authority = int(binary.BigEndian.Uint16(msg[8:10]))
	d.additional = int(binary.BigEndian.Uint16(msg[10:12]))
	unsupported := func(reason string) dnsQuestionDiagnostic {
		d.status, d.reason = "unsupported", reason
		return d
	}
	malformed := func(reason string) dnsQuestionDiagnostic {
		d.status, d.reason = "malformed", reason
		return d
	}
	if d.flags&0x8000 != 0 {
		return unsupported("response_not_query")
	}
	if d.flags&0x7800 != 0 {
		// Other opcodes can have a different message layout (for example DSO).
		return unsupported("non_query_opcode")
	}
	if d.questions == 0 {
		return unsupported("no_question")
	}

	// Compression may reference a previously parsed name suffix. Record its
	// expanded wire length, not raw label contents; this also rejects loops,
	// forward pointers and pointers into a label or DNS header.
	suffixes := make(map[int]int)
	off := 12
	for i := 0; i < d.questions; i++ {
		var starts []int
		var labels []string
		expanded, tail := 0, 0
		unsafeLabel, compressed := false, false
		for {
			if off >= len(msg) {
				return malformed("truncated_name")
			}
			start := off
			n := int(msg[off])
			off++
			if n == 0 {
				tail = 1
				suffixes[start] = tail
				break
			}
			switch n & 0xc0 {
			case 0xc0:
				if off >= len(msg) {
					return malformed("truncated_compression_pointer")
				}
				target := (n&0x3f)<<8 | int(msg[off])
				off++
				var ok bool
				tail, ok = suffixes[target]
				if !ok || target >= start {
					return malformed("invalid_compression_pointer")
				}
				suffixes[start] = tail
				compressed = true
			case 0x40:
				return unsupported("extended_label_type")
			case 0x80:
				return malformed("reserved_label_type")
			default:
				if off+n > len(msg) {
					return malformed("truncated_label")
				}
				expanded += n + 1
				if expanded > 254 {
					return malformed("name_too_long")
				}
				starts = append(starts, start)
				if i == 0 {
					label := msg[off : off+n]
					for _, b := range label {
						if b < 33 || b > 126 || b == '.' || b == '\\' {
							unsafeLabel = true
						}
					}
					if !unsafeLabel {
						labels = append(labels, string(label))
					}
				}
				off += n
				continue
			}
			break
		}
		if expanded+tail > 255 {
			return malformed("name_too_long")
		}
		for j := len(starts) - 1; j >= 0; j-- {
			start := starts[j]
			tail += int(msg[start]) + 1
			suffixes[start] = tail
		}
		if len(msg)-off < 4 {
			return malformed("truncated_question")
		}
		if i == 0 {
			d.typ = binary.BigEndian.Uint16(msg[off : off+2])
			d.class = binary.BigEndian.Uint16(msg[off+2 : off+4])
			d.firstQuestion = true
			switch {
			case compressed:
				d.reason = "compressed_question"
			case unsafeLabel:
				d.reason = "unsupported_label_characters"
			case len(labels) == 0:
				d.name, d.reason = ".", "root_name"
			default:
				d.name = strings.ToLower(strings.Join(labels, "."))
				d.reason = "none"
			}
			if d.reason == "none" && d.class != 1 {
				d.reason = "non_in_class"
			}
		}
		off += 4
	}
	if d.questions != 1 {
		// RFC 9619 limits standard QUERY messages to at most one question.
		return malformed("multiple_questions")
	}
	if d.reason != "none" {
		return unsupported(d.reason)
	}
	d.status = "standard"
	return d
}

func (d dnsQuestionDiagnostic) String() string {
	typ, class := "unknown", "unknown"
	if d.firstQuestion {
		typ, class = fmt.Sprint(d.typ), fmt.Sprint(d.class)
	}
	base := fmt.Sprintf("qtype=%s domain=%q qclass=%s question_status=%s reason=%s dns_len=%d",
		typ, d.name, class, d.status, d.reason, d.size)
	if !d.header {
		return base + " header=short"
	}
	return base + fmt.Sprintf(" flags=0x%04x qr=%d opcode=%d rcode=%d qdcount=%d ancount=%d nscount=%d arcount=%d",
		d.flags, (d.flags>>15)&1, (d.flags>>11)&15, d.flags&15, d.questions, d.answers, d.authority, d.additional)
}
