package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	return fmt.Errorf("profile %d %s %s path=%s elapsed_ms=%d: %w",
		profile.Port, network, inspectDNSQuestion(msg).String(), path, elapsed.Milliseconds(), err)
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

type forwardingComponent struct {
	checked int
	failures []error
}

func (c forwardingComponent) String() string {
	if c.checked == 0 { return "not_checked" }
	if len(c.failures) == 0 { return fmt.Sprintf("ok(%d/%d)", c.checked, c.checked) }
	details := make([]string, len(c.failures))
	for i, err := range c.failures { details[i] = err.Error() }
	return fmt.Sprintf("failed(%d/%d): %s", len(c.failures), c.checked, strings.Join(details, "; "))
}

type forwardingHealth struct {
	dnsmasq, core forwardingComponent
}

func (h forwardingHealth) String() string {
	return fmt.Sprintf("dnsmasq=%s; sing-box=%s", h.dnsmasq, h.core)
}

func (h forwardingHealth) err() error {
	if len(h.dnsmasq.failures) == 0 && len(h.core.failures) == 0 { return nil }
	return errors.New(h.String())
}

// A transient failure in one component followed by a failure only in the
// other is not confirmation of the original outage. Keep the two checks
// independent, while preserving fail-open if either component stays broken.
func confirmForwardingHealth(check func() forwardingHealth) (first, retry forwardingHealth, confirmed bool) {
	first = check()
	if first.err() == nil { return }
	retry = check()
	confirmed = (len(first.dnsmasq.failures) > 0 && len(retry.dnsmasq.failures) > 0) ||
		(len(first.core.failures) > 0 && len(retry.core.failures) > 0)
	return
}

// Emit each failed probe separately so syslog message-size limits cannot
// silently discard the later failures. The full report is also saved on exit.
func logForwardingHealth(stage string, report forwardingHealth) {
	for _, group := range []struct { name string; component forwardingComponent }{
		{"dnsmasq", report.dnsmasq}, {"sing-box", report.core},
	} {
		c := group.component
		relayLog(syslog.LOG_INFO, "native DNS local health stage=%s component=%s checked=%d failed=%d external_dns_checked=false", stage, group.name, c.checked, len(c.failures))
		for _, err := range c.failures {
			relayLog(syslog.LOG_WARNING, "native DNS local health stage=%s component=%s failure=%v", stage, group.name, err)
		}
	}
}

// Store only the latest bounded snapshots in the private tmpfs directory.
// Do not overwrite the last runtime outage with a failed startup retry.
func saveRelayFailure(dir string, failOpen bool, cause error) error {
	message := cause.Error()
	if len(message) > 128<<10 { message = message[:128<<10] + " [truncated]" }
	record := map[string]any{"pid": os.Getpid(), "timestamp": time.Now().Unix(), "fail_open": failOpen, "error": message}
	first := jsonFile(filepath.Join(dir, "last-failure.json"), record)
	if failOpen {
		return errors.Join(first, jsonFile(filepath.Join(dir, "last-fail-open.json"), record))
	}
	return first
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
