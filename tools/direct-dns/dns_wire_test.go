package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func observedMalformedDNSPackets() (tcp, udp []byte) {
	// Reconstruct only the sizes and header fields seen in the log.
	// These are synthetic fixtures, not the original traffic.
	tcp = query("www.example.com", 1)
	tcp = append(tcp, make([]byte, 192-len(tcp))...)
	udp = make([]byte, 1280)
	for i, count := range []uint16{264, 4442, 8195, 13496} {
		binary.BigEndian.PutUint16(udp[4+2*i:], count)
	}
	udp[12] = 0x80
	return
}

func TestDNSWireObservedMalformedPackets(t *testing.T) {
	tcp, udp := observedMalformedDNSPackets()
	if issue := checkDNSWire(tcp); issue.reason != "trailing_bytes" || issue.trailing != 159 {
		t.Fatalf("TCP: %+v", issue)
	}
	if issue := checkDNSWire(udp); issue.reason != "counts_exceed_length" {
		t.Fatalf("UDP: %+v", issue)
	}
}

func TestWireGatePreservesUnsupportedQuestions(t *testing.T) {
	for _, tc := range diagnosticPacketCases() {
		t.Run(tc.name, func(t *testing.T) {
			issue := checkDNSWire(tc.msg)
			if (issue.reason != "") != (tc.status == "malformed" || tc.reason == "response_not_query") {
				t.Fatalf("question %s/%s: wire issue %+v", tc.status, tc.reason, issue)
			}
		})
	}
}

func TestDNSWireEnvelope(t *testing.T) {
	q := query("example.test", 1)
	withRecord := func(record []byte) []byte {
		msg := append([]byte(nil), q...)
		msg[11] = 1
		return append(msg, record...)
	}
	// OPT with a four-byte EDNS padding option and three padding bytes.
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 7, 0, 12, 0, 3, 0, 0, 0}
	compressed := []byte{0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0, 0, 2, 1, 'a'}
	badPointer := append([]byte(nil), compressed...)
	badPointer[1] = 0
	for _, tc := range []struct {
		name   string
		msg    []byte
		reason string
	}{
		{"plain", q, ""},
		{"root", append(append([]byte(nil), q[:12]...), 0, 0, 1, 0, 1), ""},
		{"EDNS padding", withRecord(opt), ""},
		{"compressed owner", withRecord(compressed), ""},
		{"truncated RDATA", withRecord(opt[:len(opt)-1]), "truncated_rdata"},
		{"bad owner pointer", withRecord(badPointer), "invalid_compression_pointer"},
		{"unannounced bytes", append(append([]byte(nil), q...), 0), "trailing_bytes"},
		{"short header", q[:11], "short_header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := append([]byte(nil), tc.msg...)
			if issue := checkDNSWire(tc.msg); issue.reason != tc.reason {
				t.Fatalf("got %+v, want %q", issue, tc.reason)
			}
			if !bytes.Equal(original, tc.msg) {
				t.Fatal("wire check changed packet")
			}
		})
	}
}

func TestMalformedDNSNeverReachesResolvers(t *testing.T) {
	tcp, udp := observedMalformedDNSPackets()
	p := &policy{requestFailures: make(chan error, 1), failures: make(chan error, 1)}
	for _, tc := range []struct {
		network string
		msg     []byte
	}{
		{"tcp", tcp},
		{"udp", udp},
	} {
		t.Run(tc.network, func(t *testing.T) {
			original := append([]byte(nil), tc.msg...)
			got, err := p.forwardWith(relayProfile{Port: 16100}, tc.network, netip.MustParseAddr("192.0.2.1"), tc.msg,
				func(time.Duration) ([]byte, error) {
					t.Fatal("malformed packet reached system DNS")
					return nil, nil
				},
				func() ([]byte, error) {
					t.Fatal("malformed packet reached core")
					return nil, nil
				},
				func(ipMatchRequest) ipMatchResult {
					t.Fatal("malformed packet reached matcher")
					return ipMatchResult{}
				})
			if got != nil || !errors.Is(err, errMalformedDNSPacket) || !bytes.Equal(original, tc.msg) {
				t.Fatalf("unexpected result: %v, %v", got, err)
			}
			if len(p.requestFailures) != 0 || len(p.failures) != 0 {
				t.Fatal("malformed packet triggered an outage check")
			}
		})
	}
	if len(p.malformedLogAt) != 2 {
		t.Fatal("distinct rejection reasons were not logged")
	}
}

func TestResponsePacketsNeverReachResolvers(t *testing.T) {
	p := &policy{requestFailures: make(chan error, 1), failures: make(chan error, 1)}
	for _, network := range []string{"udp", "tcp"} {
		for opcode := byte(0); opcode < 16; opcode++ {
			msg := query("example.test", 1)
			msg[2] = 0x80 | opcode<<3
			original := append([]byte(nil), msg...)
			if issue := checkDNSWire(msg); issue.reason != "response_not_query" {
				t.Fatalf("opcode %d: %+v", opcode, issue)
			}
			got, err := p.forwardWith(relayProfile{Port: 16100}, network, netip.MustParseAddr("192.0.2.1"), msg,
				func(time.Duration) ([]byte, error) { t.Fatal("response reached system DNS"); return nil, nil },
				func() ([]byte, error) { t.Fatal("response reached core"); return nil, nil },
				func(ipMatchRequest) ipMatchResult { t.Fatal("response reached matcher"); return ipMatchResult{} })
			if got != nil || !errors.Is(err, errMalformedDNSPacket) || !bytes.Equal(original, msg) {
				t.Fatalf("%s opcode %d: got %x, err %v", network, opcode, got, err)
			}
		}
	}
	if len(p.requestFailures) != 0 || len(p.failures) != 0 {
		t.Fatal("response packet triggered health check")
	}
}

func TestUpdateNotifyWireEnvelope(t *testing.T) {
	for _, opcode := range []byte{4, 5} {
		valid := query("example.test", 6)
		valid[2] = opcode << 3
		if issue := checkDNSWire(valid); issue.reason != "" {
			t.Fatalf("valid opcode %d: %+v", opcode, issue)
		}
		badCounts := make([]byte, 1281)
		badCounts[2] = opcode << 3
		binary.BigEndian.PutUint16(badCounts[4:6], 256)
		binary.BigEndian.PutUint16(badCounts[10:12], 4107)
		badType := query("example.test", 1)
		badType[2] = opcode << 3
		noZone := make([]byte, 12)
		noZone[2] = opcode << 3
		for _, tc := range []struct{ msg []byte; reason string }{
			{badCounts, "counts_exceed_length"},
			{badType, "invalid_zone_type"},
			{noZone, "missing_zone_question"},
			{append(append([]byte(nil), valid...), 0), "trailing_bytes"},
		} {
			if issue := checkDNSWire(tc.msg); issue.reason != tc.reason {
				t.Fatalf("opcode %d: got %+v, want %s", opcode, issue, tc.reason)
			}
			p := &policy{requestFailures: make(chan error, 1)}
			for _, network := range []string{"udp", "tcp"} {
				got, err := p.forwardWith(relayProfile{Port: 16100}, network, netip.MustParseAddr("192.0.2.1"), tc.msg, nil, nil, nil)
				if got != nil || !errors.Is(err, errMalformedDNSPacket) || len(p.requestFailures) != 0 {
					t.Fatalf("malformed opcode %d reached forwarding: %x %v", opcode, got, err)
				}
			}
		}
	}
}

func FuzzCheckDNSWire(f *testing.F) {
	tcp, udp := observedMalformedDNSPackets()
	f.Add(tcp)
	f.Add(udp)
	for _, tc := range diagnosticPacketCases() {
		f.Add(tc.msg)
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		if len(msg) > 65535 {
			return
		}
		original := append([]byte(nil), msg...)
		issue := checkDNSWire(msg)
		if issue.trailing < 0 || issue.trailing > len(msg) || !bytes.Equal(original, msg) {
			t.Fatalf("invalid check result: %+v", issue)
		}
	})
}
