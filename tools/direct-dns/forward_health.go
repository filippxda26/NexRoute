package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"net"
	"syscall"
	"time"
)

// Use the daemon facility for informational and warning events. On systems
// without a local syslog socket, keep the stderr fallback for procd.
func relayLog(priority syslog.Priority, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	if writer, err := syslog.New(syslog.LOG_DAEMON|priority, "nexroute-direct-dns"); err == nil {
		_, writeErr := writer.Write([]byte(message))
		_ = writer.Close()
		if writeErr == nil {
			return
		}
	}
	log.Print(message)
}

func requestFailure(profile relayProfile, network, path string, msg []byte, elapsed time.Duration, err error) error {
	name, ok := question(msg)
	if !ok {
		name = "<invalid>"
	}
	return fmt.Errorf("profile %d %s qtype=%d domain=%q path=%s elapsed_ms=%d: %w",
		profile.Port, network, qtype(msg), name, path, elapsed.Milliseconds(), err)
}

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
