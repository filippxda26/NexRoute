package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeDNSMonitoring(t *testing.T) {
	var c nativeDNSCounters
	c.record(true, nil)
	c.record(true, nil)
	c.record(false, nil)
	c.record(true, errors.New("test error"))
	path := filepath.Join(t.TempDir(), "stats.json")
	c.publish(path)
	s, err := readObject(path)
	if err != nil {
		t.Fatal(err)
	}
	if s["direct"] != float64(2) || s["core"] != float64(1) || s["errors"] != float64(1) {
		t.Fatalf("unexpected DNS counters: %v", s)
	}
}

func monitorTestAnswer() ([]byte, []byte) {
	q := healthQuestion("example.com")
	response := append([]byte(nil), q...)
	response[2] = 0x81
	response[3] = 0x80
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 8, 8)
	return q, response
}

func TestNativeDNSHistoryAndHints(t *testing.T) {
	q, response := monitorTestAnswer()
	now := time.Now()
	hints := nativeAddressHints("example.com", response, now)
	if len(hints) != 1 || hints[0].Address != "8.8.8.8" || hints[0].Expires != now.Add(time.Minute).UnixMilli() {
		t.Fatalf("unexpected hints: %v", hints)
	}
	if h := nativeAddressHints("another.com", response, now); len(h) != 0 {
		t.Fatalf("unrelated answer attributed: %v", h)
	}
	for i := 0; i < len(response); i++ {
		_ = nativeAddressHints("example.com", response[:i], now)
	}
	var c nativeDNSCounters
	for i := 0; i < nativeDNSHistoryLimit+5; i++ {
		c.exchange(relayProfile{Inbound: clientInbound}, "udp", netip.MustParseAddr("192.168.1.5"), q, response, now)
	}
	if len(c.history) != nativeDNSHistoryLimit || c.history[0].Domain != "example.com" || c.history[0].Source != "192.168.1.5" {
		t.Fatalf("unexpected bounded history: %d", len(c.history))
	}
}
