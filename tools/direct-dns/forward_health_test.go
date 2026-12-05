package main

import (
	"errors"
	"testing"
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
