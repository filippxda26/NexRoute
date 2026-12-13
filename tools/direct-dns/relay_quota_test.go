package main

import (
	"net/netip"
	"testing"
)

func TestRelayQuotaIsSharedAcrossTransports(t *testing.T) {
	p := &policy{requestFailures: make(chan error, 1), failures: make(chan error, 1)}
	tcp, udp := make(chan struct{}, 64), make(chan struct{}, 192)
	peer := netip.MustParseAddr("192.0.2.1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	other := netip.MustParseAddr("192.0.2.2")
	for i := 0; i < relayPeerLimit; i++ {
		if !acquireRelaySlot(p, udp, peer, "udp") { t.Fatal("premature rejection") }
	}
	if acquireRelaySlot(p, tcp, mapped, "tcp") || len(tcp) != 0 { t.Fatal("peer exceeded shared quota") }
	if !acquireRelaySlot(p, tcp, other, "tcp") { t.Fatal("unrelated peer was blocked") }
	releaseRelaySlot(p, tcp, other)
	releaseRelaySlot(p, udp, peer)
	if !acquireRelaySlot(p, tcp, mapped, "tcp") { t.Fatal("released slot not reusable") }
	releaseRelaySlot(p, tcp, mapped)
	for i := 1; i < relayPeerLimit; i++ { releaseRelaySlot(p, udp, peer) }
	if len(p.quota.peers) != 0 || len(tcp) != 0 || len(udp) != 0 { t.Fatal("leaked quota") }
	if len(p.requestFailures) != 0 || len(p.failures) != 0 { t.Fatal("overload signalled outage") }
}

func TestTransportQuotaIsIndependent(t *testing.T) {
	p := &policy{}
	tcp, udp := make(chan struct{}, 1), make(chan struct{}, 1)
	peer := netip.MustParseAddr("192.0.2.1")
	if !acquireRelaySlot(p, tcp, peer, "tcp") || acquireRelaySlot(p, tcp, peer, "tcp") { t.Fatal("TCP capacity") }
	if !acquireRelaySlot(p, udp, peer, "udp") { t.Fatal("TCP blocked UDP") }
	releaseRelaySlot(p, tcp, peer)
	releaseRelaySlot(p, udp, peer)
	if len(p.quota.peers) != 0 { t.Fatal("leaked peer") }
}
