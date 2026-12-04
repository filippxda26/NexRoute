package main

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"
)

const dnsHistoryLimit = 128

type dnsHistoryEvent struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"`
	Source   string `json:"source"`
	Network  string `json:"network"`
	System   bool   `json:"system"`
	QType    uint16 `json:"qtype"`
	Started  int64  `json:"started"`
	Ended    int64  `json:"ended"`
	Upload   int    `json:"upload"`
	Download int    `json:"download"`
}

// Only successful native exchanges are retained; fallback requests belong to sing-box.
type dnsHistory struct {
	mu       sync.Mutex
	sequence uint64
	events   []dnsHistoryEvent
}

func (h *dnsHistory) record(profile relayProfile, network string, src netip.Addr, msg, response []byte, started time.Time) {
	name, ok := question(msg)
	if !ok || name == healthName {
		return
	}
	ended := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sequence++
	event := dnsHistoryEvent{
		ID: fmt.Sprintf("%d-%d-%d", os.Getpid(), started.UnixNano(), h.sequence),
		Domain: name, Source: src.Unmap().WithZone("").String(), Network: network,
		System: profile.Inbound == systemInbound, QType: qtype(msg),
		Started: started.UnixMilli(), Ended: ended.UnixMilli(),
		Upload: len(msg), Download: len(response),
	}
	if len(h.events) == dnsHistoryLimit {
		copy(h.events, h.events[1:])
		h.events[len(h.events)-1] = event
	} else {
		h.events = append(h.events, event)
	}
}

func (h *dnsHistory) publish(path string) {
	h.mu.Lock()
	events := append([]dnsHistoryEvent{}, h.events...)
	h.mu.Unlock()
	// Best effort, atomic and bounded, in the existing private runtime directory.
	_ = jsonFile(path, map[string]any{
		"pid": os.Getpid(), "updated_at": time.Now().Unix(), "events": events,
	})
}
