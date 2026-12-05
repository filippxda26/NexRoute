package main

import (
	"fmt"
)

// Individual upstream errors are coalesced independently of fatal listener errors.
func (p *policy) reportRequestFailure(err error) {
	if err == nil {
		return
	}
	select {
	case p.requestFailures <- err:
	default:
	}
}

// A successful check, including a successful retry, rules out a confirmed
// forwarding-path outage. Keep the existing fail-open policy for two failures.
func confirmForwardingFailure(check func() error) error {
	first := check()
	if first == nil {
		return nil
	}
	if second := check(); second != nil {
		return fmt.Errorf("first probe: %v; retry: %w", first, second)
	}
	return nil
}
