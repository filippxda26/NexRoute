package main

import (
	"encoding/json"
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
	IPMatch bool `json:"ipmatch,omitempty"`
	IPs []string `json:"ips,omitempty"`
	Rule string `json:"rule,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	ResolveMS int64 `json:"resolve_ms"`
	MatchUS int64 `json:"match_us"`
	ResolutionAttempted bool `json:"resolution_attempted,omitempty"`
}

// Track native exchanges only; fallback requests belong to sing-box.
type dnsHistory struct {
	mu       sync.Mutex
	sequence uint64
	events   []dnsHistoryEvent
	active   map[string]dnsHistoryEvent
	dirty    bool
}

// begin registers a real in-flight query before forwarding it to dnsmasq.
// The active list is bounded independently of completed history.
func (h *dnsHistory) begin(profile relayProfile, network string, src netip.Addr, msg []byte, started time.Time, ipmatch ...bool) dnsHistoryEvent {
	name, ok := question(msg)
	if !ok || name == healthName {
		return dnsHistoryEvent{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sequence++
	event := dnsHistoryEvent{
		ID: fmt.Sprintf("%d-%d-%d", os.Getpid(), started.UnixNano(), h.sequence),
		Domain: name, Source: src.Unmap().WithZone("").String(), Network: network,
		System: profile.Inbound == systemInbound, QType: qtype(msg),
		Started: started.UnixMilli(), Upload: len(msg),
	}
	if len(ipmatch)>0 && ipmatch[0] { event.IPMatch=true; event.Outcome="checking" }
	if len(h.active) < dnsHistoryLimit {
		if h.active == nil {
			h.active = make(map[string]dnsHistoryEvent)
		}
		h.active[event.ID] = event
		h.dirty = true
	}
	return event
}

func (h *dnsHistory) finish(event dnsHistoryEvent, response []byte, err error) {
	if event.ID == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.active, event.ID)
	h.dirty = true
	if err != nil {
		if !event.IPMatch { return }
		event.Outcome = "error"
	}
	// Keep the existing bounded history below its RPC size limit.
	if len(event.Rule) > 256 { event.Rule = event.Rule[:256] }
	if len(event.Detail) > 256 { event.Detail = event.Detail[:256] }
	event.Ended = max(event.Started, time.Now().UnixMilli())
	event.Download = len(response)
	if len(h.events) == dnsHistoryLimit {
		copy(h.events, h.events[1:])
		h.events[len(h.events)-1] = event
	} else {
		h.events = append(h.events, event)
	}
}

// Retain the completed-event helper used by existing history tests.
func (h *dnsHistory) record(profile relayProfile, network string, src netip.Addr, msg, response []byte, started time.Time) {
	h.finish(h.begin(profile, network, src, msg, started), response, nil)
}

// Restore only the bounded private runtime history, never a persistent log.
func (h *dnsHistory) restore(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() > 256*1024 {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var saved struct {
		Events []dnsHistoryEvent `json:"events"`
	}
	if json.Unmarshal(data, &saved) != nil || len(saved.Events) > dnsHistoryLimit {
		return
	}
	h.mu.Lock()
	h.events = saved.Events
	h.mu.Unlock()
}

func (h *dnsHistory) publishIfNeeded(path string) {
	h.mu.Lock()
	needed := h.dirty || len(h.active) != 0
	h.mu.Unlock()
	if needed {
		h.publish(path)
	}
}

func (h *dnsHistory) publish(path string) {
	h.mu.Lock()
	events := append([]dnsHistoryEvent{}, h.events...)
	active := make([]dnsHistoryEvent, 0, len(h.active))
	for _, event := range h.active {
		active = append(active, event)
	}
	h.dirty = false
	h.mu.Unlock()
	// Keep complete IP lists but trim oldest events to fit the existing RPC budget.
	budget := 128 << 10
	for i := len(events)-1; i>=0; i-- {
		b, _ := json.Marshal(events[i]); budget -= len(b)+1
		if budget < 0 { events = events[i+1:]; break }
	}
	// Atomic and bounded, in the existing private runtime directory.
	if err := jsonFile(path, map[string]any{
		"pid": os.Getpid(), "updated_at": time.Now().Unix(), "events": events, "active": active,
	}); err != nil {
		h.mu.Lock()
		h.dirty = true
		h.mu.Unlock()
	}
}
