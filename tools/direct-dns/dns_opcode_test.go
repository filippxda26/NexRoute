package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestDNSOpcodeNotImplemented(t *testing.T) {
	for opcode := 0; opcode < 16; opcode++ {
		for _, rd := range []byte{0, 1} {
			t.Run(fmt.Sprintf("opcode_%d_rd_%d", opcode, rd), func(t *testing.T) {
				msg := query("example.test", 1)
				msg[0], msg[1] = 0xab, 0xcd
				msg[2], msg[3] = byte(opcode<<3)|rd|6, 0x7f
				original := append([]byte(nil), msg...)
				got := dnsOpcodeNotImplemented(msg)
				switch opcode {
				case 0, 4, 5, 6:
					if got != nil {
						t.Fatalf("opcode %d must be forwarded", opcode)
					}
				default:
					want := []byte{0xab, 0xcd, 0x80 | byte(opcode<<3) | rd, 4, 0, 0, 0, 0, 0, 0, 0, 0}
					if !bytes.Equal(got, want) {
						t.Fatalf("got %x, want %x", got, want)
					}
				}
				if !bytes.Equal(original, msg) {
					t.Fatal("request was modified")
				}
				msg[2] |= 0x80
				if dnsOpcodeNotImplemented(msg) != nil {
					t.Fatal("generated response to a response")
				}
			})
		}
	}
	for n := 0; n < 12; n++ {
		if dnsOpcodeNotImplemented(make([]byte, n)) != nil {
			t.Fatal("answered truncated header")
		}
	}
}

// Reconstruct the observed DNS header/length combinations, not actual payload.
func TestObservedUnsupportedOpcodesAnsweredLocally(t *testing.T) {
	inverse := make([]byte, 36)
	inverse[0], inverse[1], inverse[2], inverse[7] = 0x12, 0x34, 0x09, 1
	status := query("google.com", 1)
	status[0], status[1], status[2] = 0x56, 0x78, 0x11

	p := &policy{
		requestFailures: make(chan error, 1),
		failures:        make(chan error, 1),
		// If routing is reached, the IP-match callback must not run.
		plan: relayPlan{IPMatch: &ipMatchPlan{}},
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, msg := range [][]byte{inverse, status} {
			t.Run(fmt.Sprintf("%s_opcode_%d", network, msg[2]>>3), func(t *testing.T) {
				original := append([]byte(nil), msg...)
				got, err := p.forwardWith(relayProfile{Port: 16100}, network, netip.MustParseAddr("192.0.2.1"), msg,
					func(time.Duration) ([]byte, error) {
						t.Fatal("unsupported opcode reached system DNS")
						return nil, nil
					},
					func() ([]byte, error) {
						t.Fatal("unsupported opcode reached core")
						return nil, nil
					},
					func(ipMatchRequest) ipMatchResult {
						t.Fatal("unsupported opcode reached matcher")
						return ipMatchResult{}
					})
				want := []byte{msg[0], msg[1], 0x80 | msg[2], 4, 0, 0, 0, 0, 0, 0, 0, 0}
				if err != nil || !bytes.Equal(got, want) || !bytes.Equal(msg, original) {
					t.Fatalf("got %x, err %v, want %x", got, err, want)
				}
				if len(p.requestFailures) != 0 || len(p.failures) != 0 {
					t.Fatal("local NOTIMP triggered a health check")
				}
			})
		}
	}
	if len(p.malformedLogAt) != 2 {
		t.Fatal("expected one notice key per rejected opcode")
	}
}

func TestAssignedDNSOpcodesRetainForwarding(t *testing.T) {
	for _, opcode := range []byte{0, 4, 5, 6} {
		for _, network := range []string{"udp", "tcp"} {
			t.Run(fmt.Sprintf("%s_opcode_%d", network, opcode), func(t *testing.T) {
				qtype := uint16(1)
				if opcode == 4 || opcode == 5 {
					qtype = 6
				}
				msg := query("example.test", qtype)
				msg[2] = opcode<<3 | 1
				p := &policy{}
				calls := 0
				want := append([]byte(nil), msg...)
				want[2] |= 0x80
				got, err := p.forwardWith(relayProfile{Port: 16100}, network, netip.MustParseAddr("192.0.2.1"), msg,
					func(time.Duration) ([]byte, error) {
						t.Fatal("unexpected system DNS")
						return nil, nil
					},
					func() ([]byte, error) {
						calls++
						return want, nil
					}, nil)
				if err != nil || calls != 1 || !bytes.Equal(got, want) || len(p.malformedLogAt) != 0 {
					t.Fatalf("calls=%d got=%x err=%v", calls, got, err)
				}
			})
		}
	}
}

func FuzzDNSOpcodeNotImplemented(f *testing.F) {
	for opcode := byte(0); opcode < 16; opcode++ {
		msg := query("example.test", 1)
		msg[2] = opcode << 3
		f.Add(msg)
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		original := append([]byte(nil), msg...)
		got := dnsOpcodeNotImplemented(msg)
		if !bytes.Equal(original, msg) {
			t.Fatal("request modified")
		}
		if got == nil {
			return
		}
		if len(msg) < 12 || len(got) != 12 || msg[2]&0x80 != 0 ||
			!bytes.Equal(got[:2], msg[:2]) || got[2] != 0x80|(msg[2]&0x79) ||
			got[3] != 4 || binary.BigEndian.Uint64(got[4:]) != 0 {
			t.Fatalf("invalid NOTIMP reply: %x", got)
		}
	})
}
