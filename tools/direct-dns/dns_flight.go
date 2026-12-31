package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
)

// Coalesce only active, byte-identical requests (except the transaction ID).
// Source and profile are part of the key because the routing policy is source
// aware. No result is cached, and ingress admission still bounds waiters.
type dnsFlightKey struct {
	source netip.Addr
	port, backend int
	inbound, mac string
	wire string
}

type dnsFlight struct {
	done chan struct{}
	reply []byte
	err error
}

type dnsFlights struct {
	mu sync.Mutex
	active map[dnsFlightKey]*dnsFlight
}

func dnsFlightQueryKey(profile relayProfile, network string, source netip.Addr, msg []byte) (dnsFlightKey, bool) {
	// No EDNS, TSIG, extra questions or records: do not modify their semantics.
	// Limit the key size to the maximum size of a plain DNS question.
	if network != "udp" || len(msg) < 17 || len(msg) > 271 || msg[2]&0xf8 != 0 ||
		binary.BigEndian.Uint16(msg[4:6]) != 1 ||
		binary.BigEndian.Uint16(msg[6:8]) != 0 ||
		binary.BigEndian.Uint16(msg[8:10]) != 0 ||
		binary.BigEndian.Uint16(msg[10:12]) != 0 {
		return dnsFlightKey{}, false
	}
	if _, ok := question(msg); !ok {
		return dnsFlightKey{}, false
	}
	end, issue := dnsWireNameEnd(msg, 12, true)
	if issue != "" || end+4 != len(msg) {
		return dnsFlightKey{}, false
	}
	kind := binary.BigEndian.Uint16(msg[end:end+2])
	if kind != 1 && kind != 28 {
		return dnsFlightKey{}, false
	}
	return dnsFlightKey{source: source.Unmap(), port: profile.Port, backend: profile.Backend,
		inbound: profile.Inbound, mac: profile.MAC, wire: string(msg[2:])}, true
}

func (f *dnsFlights) begin(key dnsFlightKey) (*dnsFlight, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if call := f.active[key]; call != nil {
		return call, false
	}
	if f.active == nil {
		f.active = make(map[dnsFlightKey]*dnsFlight)
	}
	call := &dnsFlight{done: make(chan struct{})}
	f.active[key] = call
	return call, true
}

func (f *dnsFlights) finish(key dnsFlightKey, call *dnsFlight, reply []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// The leader owns its returned buffer, so followers use a separate copy.
	call.reply, call.err = append([]byte(nil), reply...), err
	delete(f.active, key)
	close(call.done)
}

func (call *dnsFlight) result(msg []byte) ([]byte, error) {
	<-call.done
	if call.err != nil {
		return nil, call.err
	}
	reply := append([]byte(nil), call.reply...)
	if len(reply) >= 2 {
		copy(reply[:2], msg[:2])
	}
	return reply, nil
}

func (f *dnsFlights) exchange(profile relayProfile, network string, source netip.Addr, msg []byte, run func() ([]byte, error)) ([]byte, error) {
	key, ok := dnsFlightQueryKey(profile, network, source, msg)
	if !ok {
		return run()
	}
	call, leader := f.begin(key)
	if !leader {
		return call.result(msg)
	}
	reply, err := run()
	f.finish(key, call, reply, err)
	return reply, err
}
