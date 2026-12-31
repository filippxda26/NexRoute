package main

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestDNSFlightsShareOnlyEquivalentRequests(t *testing.T) {
	profile := relayProfile{Port: 16100, Backend: 16200, Inbound: clientInbound}
	source := netip.MustParseAddr("192.0.2.1")
	first := query("google.com", 1)
	second := append([]byte(nil), first...)
	second[0] ^= 0xff
	key, ok := dnsFlightQueryKey(profile, "udp", source, first)
	if !ok {
		t.Fatal("plain A query not eligible")
	}
	secondKey, ok := dnsFlightQueryKey(profile, "udp", source, second)
	if !ok || key != secondKey {
		t.Fatal("transaction ID prevented coalescing")
	}
	for _, tc := range []struct {
		profile relayProfile
		network string
		source netip.Addr
		msg []byte
	}{
		{profile, "udp", netip.MustParseAddr("192.0.2.2"), first},
		{relayProfile{Port: 16101, Backend: 16201, Inbound: clientInbound}, "udp", source, first},
		{profile, "udp", source, query("google.com", 28)},
		{profile, "udp", source, query("other.test", 1)},
		{profile, "tcp", source, first},
		{profile, "udp", source, append(append([]byte(nil), first...), 0)},
	} {
		if other, ok := dnsFlightQueryKey(tc.profile, tc.network, tc.source, tc.msg); ok && other == key {
			t.Fatal("distinct or unsupported query shared a flight")
		}
	}
	signed := append([]byte(nil), first...)
	signed[11] = 1
	if _, ok := dnsFlightQueryKey(profile, "udp", source, signed); ok {
		t.Fatal("additional section was accepted")
	}

	var flights dnsFlights
	call, leader := flights.begin(key)
	if !leader {
		t.Fatal("first request not leader")
	}
	follower, leader := flights.begin(secondKey)
	if leader || follower != call {
		t.Fatal("duplicate did not share the active exchange")
	}
	response := ipTestReply(first, "192.0.2.55")
	flights.finish(key, call, response, nil)
	got, err := follower.result(second)
	if err != nil || !bytes.Equal(got[:2], second[:2]) || !bytes.Equal(got[2:], response[2:]) {
		t.Fatal("coalesced response did not preserve transaction ID and payload", err)
	}
	got[2] ^= 1
	again, _ := follower.result(second)
	if bytes.Equal(got, again) {
		t.Fatal("followers share mutable response buffers")
	}
	next, leader := flights.begin(key)
	if !leader || next == call {
		t.Fatal("finished response was cached")
	}
	failure := errors.New("upstream timeout")
	flights.finish(key, next, nil, failure)
	if _, err := next.result(second); !errors.Is(err, failure) {
		t.Fatal("upstream error was lost")
	}
	if len(flights.active) != 0 {
		t.Fatal("completed flights retained")
	}
}

func TestDNSFlightsDoNotReuseCompletedResponses(t *testing.T) {
	var flights dnsFlights
	profile := relayProfile{Port: 16100}
	source := netip.MustParseAddr("192.0.2.1")
	msg := query("example.test", 28)
	calls := 0
	run := func() ([]byte, error) {
		calls++
		return ipTestReply(msg, "2001:db8::1"), nil
	}
	for i := 0; i < 2; i++ {
		if _, err := flights.exchange(profile, "udp", source, msg, run); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatal("response was cached after completion")
	}
}
