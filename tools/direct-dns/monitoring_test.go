package main

import (
	"errors"
	"path/filepath"
	"testing"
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
