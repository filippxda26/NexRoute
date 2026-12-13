package main

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func diagnosticPacketCases() []struct {
	name string
	msg []byte
	status, reason string
} {
	change := func(index int, value byte) []byte {
		msg := query("example.test", 1)
		msg[index] = value
		return msg
	}
	multiple := change(5, 2)
	multiple = append(multiple, 0xc0, 12, 0, 28, 0, 1)
	root := append(query("example.test", 1)[:12], 0, 0, 2, 0, 1)
	nonIN := query("example.test", 1)
	nonIN[len(nonIN)-1] = 3
	unsafe := change(13, 0x01)
	loop := append(query("example.test", 1)[:12], 0xc0, 12, 0, 1, 0, 1)
	truncatedPointer := append(query("example.test", 1)[:12], 0xc0)
	truncatedLabel := append(query("example.test", 1)[:12], 5, 'a')
	truncatedName := append(query("example.test", 1)[:12], 1, 'a')
	truncatedQuestion := query("example.test", 1)
	tooLong := query(strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 63), 1)
	return []struct {
		name string
		msg []byte
		status, reason string
	}{
		{"normal", query("example.test", 1), "standard", "none"},
		{"AAAA", query("example.test", 28), "standard", "none"},
		{"HTTPS", query("example.test", 65), "standard", "none"},
		{"reserved qtype", query("example.test", 0), "standard", "none"},
		{"short header", []byte{1, 2}, "malformed", "short_header"},
		{"no question", change(5, 0)[:12], "unsupported", "no_question"},
		{"multiple compressed questions", multiple, "malformed", "multiple_questions"},
		{"multiple truncated", change(5, 2), "malformed", "truncated_name"},
		{"root", root, "unsupported", "root_name"},
		{"non IN", nonIN, "unsupported", "non_in_class"},
		{"response", change(2, 0x80), "unsupported", "response_not_query"},
		{"DSO", []byte{42, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "unsupported", "non_query_opcode"},
		{"unsafe label", unsafe, "unsupported", "unsupported_label_characters"},
		{"extended label", change(12, 0x41), "unsupported", "extended_label_type"},
		{"reserved label", change(12, 0x80), "malformed", "reserved_label_type"},
		{"pointer loop", loop, "malformed", "invalid_compression_pointer"},
		{"truncated pointer", truncatedPointer, "malformed", "truncated_compression_pointer"},
		{"truncated label", truncatedLabel, "malformed", "truncated_label"},
		{"truncated name", truncatedName, "malformed", "truncated_name"},
		{"truncated question", truncatedQuestion[:len(truncatedQuestion)-1], "malformed", "truncated_question"},
		{"long name", tooLong, "malformed", "name_too_long"},
	}
}

func TestDNSQuestionDiagnostic(t *testing.T) {
	for _, tc := range diagnosticPacketCases() {
		t.Run(tc.name, func(t *testing.T) {
			original := append([]byte(nil), tc.msg...)
			d := inspectDNSQuestion(tc.msg)
			if d.status != tc.status || d.reason != tc.reason {
				t.Fatalf("got %s, want %s/%s", d.String(), tc.status, tc.reason)
			}
			if _, ok := question(tc.msg); ok != (d.status == "standard") {
				t.Fatalf("diagnostic and Direct classifier disagree: %s", d.String())
			}
			if !bytes.Equal(original, tc.msg) {
				t.Fatal("diagnostics modified packet")
			}
		})
	}
}

func TestDNSDiagnosticHeaderAndUnknownType(t *testing.T) {
	msg := query("Example.Test", 65)
	msg[3], msg[11] = 0x10, 1
	d := inspectDNSQuestion(msg)
	for _, field := range []string{"qtype=65", "domain=\"example.test\"", "qclass=1", "flags=0x0110", "qr=0", "opcode=0", "qdcount=1", "arcount=1"} {
		if !strings.Contains(d.String(), field) {
			t.Fatalf("missing %s: %s", field, d.String())
		}
	}
	d = inspectDNSQuestion(msg[:12])
	if !strings.Contains(d.String(), "qtype=unknown") {
		t.Fatal(d.String())
	}
}

func TestUnusualDNSQuestionsStayInCore(t *testing.T) {
	for _, tc := range diagnosticPacketCases() {
		if tc.status == "standard" || checkDNSWire(tc.msg).reason != "" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			original := append([]byte(nil), tc.msg...)
			p := &policy{requestFailures: make(chan error, 1), rules: []compiledRule{{
				raw: object{"__native_direct": true, "action": "route", "server": "dnsmasq-server"}, valid: true,
			}}}
			for _, network := range []string{"udp", "tcp"} {
				calls := 0
				_, err := p.forwardWith(relayProfile{Port: 16100}, network, netip.MustParseAddr("192.0.2.1"), tc.msg,
					func(time.Duration) ([]byte, error) {
						t.Fatal("unsupported question reached system DNS")
						return nil, nil
					},
					func() ([]byte, error) {
						return retryDNSExchange(tc.msg, func(timeout time.Duration) ([]byte, error) {
							calls++
							if timeout != 10*time.Second {
								t.Fatalf("unexpected timeout: %s", timeout)
							}
							return nil, io.EOF
						})
					}, nil)
				if calls != 1 || !errors.Is(err, io.EOF) {
					t.Fatalf("fallback calls=%d err=%v", calls, err)
				}
				select {
				case failure := <-p.requestFailures:
					if !strings.Contains(failure.Error(), "reason="+tc.reason) {
						t.Fatal(failure)
					}
				default:
					t.Fatal("missing failure diagnostic")
				}
				if dnsServerFailure(tc.msg) != nil || !bytes.Equal(original, tc.msg) {
					t.Fatal("unsupported question was modified or answered locally")
				}
			}
		})
	}
}

func FuzzInspectDNSQuestion(f *testing.F) {
	for _, tc := range diagnosticPacketCases() {
		f.Add(tc.msg)
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		if len(msg) > 65535 {
			return
		}
		original := append([]byte(nil), msg...)
		d := inspectDNSQuestion(msg)
		_ = d.String()
		if _, ok := question(msg); ok != (d.status == "standard") {
			t.Fatalf("diagnostic and Direct classifier disagree: %s", d.String())
		}
		if !bytes.Equal(msg, original) {
			t.Fatal("diagnostics modified packet")
		}
	})
}
