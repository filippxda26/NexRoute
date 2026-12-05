package main

import (
	"encoding/json"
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
