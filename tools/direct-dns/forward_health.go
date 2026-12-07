package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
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

// Retry a standard DNS question once on the same core path. Do not retry
// successful DNS responses (including negative answers), malformed requests,
// or policy failures. The two attempts share the original ten-second budget.
func retryDNSExchange(msg []byte, exchange func(time.Duration) ([]byte, error)) ([]byte, error) {
	const budget = 10 * time.Second
	if _, ok := question(msg); !ok {
		return exchange(budget)
	}
	deadline := time.Now().Add(budget)
	response, err := exchange(budget / 2)
	if err == nil {
		return response, nil
	}
	var networkError net.Error
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) &&
		!errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.EPIPE) &&
		!(errors.As(err, &networkError) && networkError.Timeout()) {
		return nil, err
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, err
	}
	response, retryErr := exchange(remaining)
	if retryErr != nil {
		return nil, fmt.Errorf("first DNS exchange: %v; retry: %w", err, retryErr)
	}
	return response, nil
}
