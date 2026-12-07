package main

import (
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestRequestFailureDoesNotSignalFatalListener(t *testing.T) {
	p := &policy{failures: make(chan error, 1), requestFailures: make(chan error, 1)}
	err := errors.New("DNS query timed out")
	p.reportRequestFailure(err)
	p.reportRequestFailure(err)
	select {
	case <-p.failures:
		t.Fatal("a request error must not terminate the listener")
	default:
	}
	select {
	case got := <-p.requestFailures:
		if !errors.Is(got, err) {
			t.Fatal(got)
		}
	default:
		t.Fatal("request error was not reported for health checking")
	}
	if len(p.requestFailures) != 0 {
		t.Fatal("duplicate notifications were not coalesced")
	}
}

func TestConfirmForwardingFailure(t *testing.T) {
	unavailable := errors.New("probe failed")
	for _, tc := range []struct {
		name string
		results []error
		fatal bool
	}{
		{"healthy", []error{nil}, false},
		{"transient", []error{unavailable, nil}, false},
		{"confirmed outage", []error{unavailable, unavailable}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := confirmForwardingFailure(func() error {
				result := tc.results[calls]
				calls++
				return result
			})
			if (err != nil) != tc.fatal || calls != len(tc.results) {
				t.Fatalf("got %v after %d probes", err, calls)
			}
		})
	}
}

func TestRetryDNSExchange(t *testing.T) {
	msg := query("example.test", 28)
	negative := append([]byte(nil), msg...)
	negative[2] |= 0x80
	negative[3] = 3
	for _, tc := range []struct {
		name      string
		first     error
		wantCalls int
	}{
		{"timeout", os.ErrDeadlineExceeded, 2},
		{"EOF", io.EOF, 2},
		{"reset", syscall.ECONNRESET, 2},
		{"policy error", errors.New("invalid DNS response"), 1},
		{"negative answer", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := retryDNSExchange(msg, func(timeout time.Duration) ([]byte, error) {
				calls++
				if timeout <= 0 || timeout > 10*time.Second {
					t.Fatalf("invalid attempt budget: %s", timeout)
				}
				if calls == 1 && tc.first != nil {
					return nil, tc.first
				}
				return negative, nil
			})
			if calls != tc.wantCalls {
				t.Fatalf("attempts=%d, want %d", calls, tc.wantCalls)
			}
			if tc.first != nil && tc.wantCalls == 1 {
				if !errors.Is(err, tc.first) {
					t.Fatal(err)
				}
			} else if err != nil || len(got) < 12 || got[3] != 3 {
				t.Fatalf("response=%v, error=%v", got, err)
			}
		})
	}
}

func TestRetryDNSExchangeDoesNotRetryMalformedQuery(t *testing.T) {
	calls := 0
	_, err := retryDNSExchange([]byte{1, 2}, func(timeout time.Duration) ([]byte, error) {
		calls++
		if timeout != 10*time.Second {
			t.Fatal(timeout)
		}
		return nil, io.EOF
	})
	if calls != 1 || !errors.Is(err, io.EOF) {
		t.Fatalf("calls=%d, err=%v", calls, err)
	}
}

func TestRetryDNSExchangeStopsAfterSecondFailure(t *testing.T) {
	calls := 0
	_, err := retryDNSExchange(query("example.test", 1), func(time.Duration) ([]byte, error) {
		calls++
		return nil, io.EOF
	})
	if calls != 2 || !errors.Is(err, io.EOF) {
		t.Fatalf("calls=%d, err=%v", calls, err)
	}
}
