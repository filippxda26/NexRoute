package main

import (
	"os"
	"sync/atomic"
	"time"
)

// These are DNS exchanges, not HTTP connections or bytes on the WAN.
// A successful upstream exchange does not guarantee delivery to the client.
type nativeDNSCounters struct {
	direct atomic.Uint64
	core   atomic.Uint64
	errors atomic.Uint64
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

func (c *nativeDNSCounters) publish(path string) {
	// Monitoring is best effort; a failed write must never stop DNS or disarm capture.
	_ = jsonFile(path, map[string]any{
		"pid": os.Getpid(), "updated_at": time.Now().Unix(),
		"direct": c.direct.Load(), "core": c.core.Load(), "errors": c.errors.Load(),
	})
}
