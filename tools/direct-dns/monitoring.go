package main

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const nativeDNSHistoryLimit = 128

type nativeDNSEvent struct {
	ID       string           `json:"id"`
	Domain   string           `json:"domain"`
	Source   string           `json:"source"`
	Network  string           `json:"network"`
	System   bool             `json:"system"`
	QType    uint16           `json:"qtype"`
	Started  int64            `json:"started"`
	Ended    int64            `json:"ended"`
	Upload   int              `json:"upload"`
	Download int              `json:"download"`
	Answers  []dnsAddressHint `json:"answers,omitempty"`
}

// These are DNS exchanges, not HTTP connections or bytes on the WAN.
// A successful upstream exchange does not guarantee delivery to the client.
type nativeDNSCounters struct {
	direct   atomic.Uint64
	core     atomic.Uint64
	errors   atomic.Uint64
	sequence atomic.Uint64
	mu       sync.Mutex
	history  []nativeDNSEvent
}

func (c *nativeDNSCounters) record(direct bool, err error) {
	if err != nil {
		c.errors.Add(1)
	} else if direct {
		c.direct.Add(1)
	} else {
		c.core.Add(1)
	}
}

// Keep only completed native exchanges, not the queries forwarded to the core.
// No packet bodies or persistent history are retained.
func (c *nativeDNSCounters) exchange(profile relayProfile, network string, src netip.Addr, msg, response []byte, started time.Time) {
	name, ok := question(msg)
	if !ok || name == healthName {
		return
	}
	ended := time.Now()
	event := nativeDNSEvent{
		ID: fmt.Sprintf("%d-%d-%d", os.Getpid(), started.UnixNano(), c.sequence.Add(1)),
		Domain: name, Source: src.String(), Network: network,
		System: profile.Inbound == systemInbound, QType: qtype(msg),
		Started: started.UnixMilli(), Ended: ended.UnixMilli(),
		Upload: len(msg), Download: len(response),
		Answers: nativeAddressHints(name, response, ended),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.history) == nativeDNSHistoryLimit {
		copy(c.history, c.history[1:])
		c.history[len(c.history)-1] = event
	} else {
		c.history = append(c.history, event)
	}
}

func (c *nativeDNSCounters) publish(path string) {
	c.mu.Lock()
	events := append([]nativeDNSEvent{}, c.history...)
	c.mu.Unlock()
	// Monitoring is best effort; a failed write must never stop DNS or disarm capture.
	_ = jsonFile(path, map[string]any{
		"pid": os.Getpid(), "updated_at": time.Now().Unix(),
		"direct": c.direct.Load(), "core": c.core.Load(), "errors": c.errors.Load(),
		"events": events,
	})
}
