package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRequestFailureIncludesDNSContext(t *testing.T) {
	cause := io.ErrUnexpectedEOF
	got := requestFailure(relayProfile{Port: 16100}, "udp", "core", query("example.test", 1), 5*time.Second, cause)
	want := "profile 16100 udp qtype=1 domain=\"example.test\" qclass=1 question_status=standard reason=none dns_len=30 flags=0x0100 qr=0 opcode=0 rcode=0 qdcount=1 ancount=0 nscount=0 arcount=0 path=core elapsed_ms=5000: unexpected EOF"
	if got.Error() != want || !errors.Is(got, cause) {
		t.Fatalf("unexpected error: %v", got)
	}
	got = requestFailure(relayProfile{Port: 16100}, "tcp", "system", nil, time.Millisecond, cause)
	if !errors.Is(got, cause) {
		t.Fatal(got)
	}
}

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

func TestIndependentForwardingHealth(t *testing.T) {
	ok := forwardingComponent{checked: 2}
	bad := forwardingComponent{checked: 2, failures: []error{errors.New("tcp timeout"), errors.New("udp timeout")}}
	healthy := forwardingHealth{dnsmasq: ok, core: ok}
	system := forwardingHealth{dnsmasq: bad, core: ok}
	core := forwardingHealth{dnsmasq: ok, core: bad}
	for _, tc := range []struct {
		first, retry forwardingHealth
		want bool
		calls int
	}{
		{healthy, healthy, false, 1},
		{system, healthy, false, 2},
		{system, core, false, 2},
		{system, system, true, 2},
		{core, core, true, 2},
	} {
		calls := 0
		_, _, confirmed := confirmForwardingHealth(func() forwardingHealth {
			calls++
			if calls == 1 { return tc.first }
			return tc.retry
		})
		if confirmed != tc.want || calls != tc.calls { t.Fatalf("confirmed=%v calls=%d", confirmed, calls) }
	}
	for _, part := range []string{"dnsmasq=failed(2/2)", "tcp timeout", "udp timeout", "sing-box=ok(2/2)"} {
		if !strings.Contains(system.String(), part) { t.Fatalf("missing %q: %s", part, system) }
	}
}

func TestLastFailOpenSurvivesStartupRetry(t *testing.T) {
	dir := t.TempDir()
	if err := saveRelayFailure(dir, true, errors.New("runtime outage")); err != nil { t.Fatal(err) }
	if err := saveRelayFailure(dir, false, errors.New("startup retry")); err != nil { t.Fatal(err) }
	for name, want := range map[string]string{"last-fail-open.json": "runtime outage", "last-failure.json": "startup retry"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !strings.Contains(string(data), want) { t.Fatalf("%s: %s %v", name, data, err) }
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

func TestDNSServerFailurePreservesQuestion(t *testing.T) {
	for _, typ := range []uint16{1, 28, 65} {
		msg := query("example.test", typ)
		msg[3] = 0x10
		original := append([]byte(nil), msg...)
		// Additional data must not be copied as an answer.
		msg[11] = 1
		msg = append(msg, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
		response := dnsServerFailure(msg)
		if len(response) != len(original) || response[0] != original[0] ||
			response[2] != 0x81 || response[3] != 0x92 || qtype(response) != typ {
			t.Fatalf("invalid SERVFAIL for type %d: %v", typ, response)
		}
		for i := 6; i < 12; i++ {
			if response[i] != 0 {
				t.Fatal("unexpected response section")
			}
		}
		if msg[11] != 1 {
			t.Fatal("request mutated")
		}
	}
	if dnsServerFailure([]byte{1, 2}) != nil {
		t.Fatal("malformed request accepted")
	}
}
