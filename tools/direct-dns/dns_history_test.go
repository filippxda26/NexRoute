package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSHistory(t *testing.T) {
	var h dnsHistory
	src := netip.MustParseAddr("192.168.1.5")
	profile := relayProfile{Inbound: clientInbound}
	msg := healthQuestion("example.com")
	h.record(profile, "udp", src, healthQuestion(healthName), msg, time.Now())
	for i := 0; i < dnsHistoryLimit+1; i++ {
		h.record(profile, "udp", src, msg, msg, time.Now())
	}
	if len(h.events) != dnsHistoryLimit || h.events[0].Domain != "example.com" || h.events[0].ID == h.events[1].ID {
		t.Fatal("invalid bounded history")
	}
	path := filepath.Join(t.TempDir(), "history.json")
	h.publish(path)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		PID    int               `json:"pid"`
		Events []dnsHistoryEvent `json:"events"`
	}
	if err = json.Unmarshal(data, &saved); err != nil || saved.PID != os.Getpid() || len(saved.Events) != dnsHistoryLimit {
		t.Fatal("invalid snapshot", err)
	}
	if saved.Events[0].Source != src.String() || saved.Events[0].QType != 1 {
		t.Fatal("invalid DNS event", saved.Events[0])
	}
	var restarted dnsHistory
	restarted.restore(path)
	if len(restarted.events) != dnsHistoryLimit || restarted.events[0].ID != saved.Events[0].ID {
		t.Fatal("restart discarded completed DNS exchanges")
	}
	restarted.record(profile, "udp", src, msg, msg, time.Now())
	if len(restarted.events) != dnsHistoryLimit || restarted.events[0].ID != saved.Events[1].ID {
		t.Fatal("restored history did not remain bounded")
	}
}

func TestNativeDNSActiveLifecycle(t *testing.T) {
	var h dnsHistory
	src := netip.MustParseAddr("192.0.2.5")
	p := relayProfile{Inbound: clientInbound}
	msg := healthQuestion("example.com")
	path := filepath.Join(t.TempDir(), "history.json")
	e := h.begin(p, "udp", src, msg, time.Now())
	if e.ID == "" || len(h.active) != 1 || len(h.events) != 0 {
		t.Fatal("query not registered as in flight")
	}
	h.publishIfNeeded(path)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Active []dnsHistoryEvent `json:"active"`
		Events []dnsHistoryEvent `json:"events"`
	}
	if err = json.Unmarshal(b, &saved); err != nil || len(saved.Active) != 1 || saved.Active[0].ID != e.ID || saved.Active[0].Ended != 0 {
		t.Fatal("invalid active snapshot", err)
	}
	var restarted dnsHistory
	restarted.restore(path)
	if len(restarted.active) != 0 {
		t.Fatal("in-flight queries must never be restored")
	}
	h.finish(e, msg, nil)
	if len(h.active) != 0 || len(h.events) != 1 || h.events[0].ID != e.ID {
		t.Fatal("successful query did not transition to completed")
	}
	failed := h.begin(p, "tcp", src, msg, time.Now())
	h.finish(failed, nil, errors.New("timeout"))
	if len(h.active) != 0 || len(h.events) != 1 {
		t.Fatal("failed query remained active or was recorded as successful")
	}
	h.publishIfNeeded(path)
	b, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &saved) != nil || len(saved.Active) != 0 || len(saved.Events) != 1 {
		t.Fatal("completion not published")
	}
}
