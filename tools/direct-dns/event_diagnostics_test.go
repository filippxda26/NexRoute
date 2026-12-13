package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestConntrackDestination(t *testing.T) {
	peer := netip.MustParseAddrPort("192.0.2.10:51283")
	row := "udp 17 29 src=192.0.2.10 dst=198.51.100.53 sport=51283 dport=53 src=192.0.2.1 dst=192.0.2.10 sport=16100 dport=51283 mark=0"
	for _, tc := range []struct{ input, dst, status string }{
		{row, "198.51.100.53:53", "ok"},
		{row + "\n" + strings.Replace(row, "198.51.100.53", "198.51.100.54", 1), "unknown", "ambiguous"},
		{strings.Replace(row, "sport=16100", "sport=16101", 1), "unknown", "not_found"},
		{"", "unknown", "not_found"},
	} {
		dst, status := conntrackDestination(tc.input, peer, 16100)
		if dst != tc.dst || status != tc.status {
			t.Fatalf("got %s/%s want %s/%s", dst, status, tc.dst, tc.status)
		}
	}
	v6 := "tcp 6 30 ESTABLISHED src=2001:db8::10 dst=2001:db8::53 sport=51283 dport=53 src=2001:db8::1 dst=2001:db8::10 sport=16100 dport=51283"
	if dst, status := conntrackDestination(v6, netip.MustParseAddrPort("[2001:db8::10]:51283"), 16100); dst != "[2001:db8::53]:53" || status != "ok" {
		t.Fatalf("IPv6: %s %s", dst, status)
	}
}

func TestCoreDiagnosticEvent(t *testing.T) {
	for _, tc := range []struct{ line, kind, tag string }{
		{"daemon.err sing-box[123]: ERROR[1] [123 322ms] dns: server dns-server: exchange failed for example.test. IN A: unexpected EOF", "core_dns_failure", "dns-server"},
		{"daemon.err sing-box[123]: ERROR[1] dns: server dns-server: 8 more exchanges failed in 10s, the last for example.test. IN AAAA: unexpected EOF", "core_dns_failure", "dns-server"},
		{"daemon.err sing-box[123]: ERROR[1] connection: connection upload closed: raw read: no route to host", "core_route_failure", ""},
		{"daemon.err sing-box[123]: ERROR[1] connection: raw read: network is unreachable", "core_route_failure", ""},
		{"daemon.info nexroute-direct-dns[123]: network event: dns_probe=unavailable", "", ""},
		{"daemon.info sing-box[123]: INFO[1] dns: server dns-server: exchange failed", "", ""},
	} {
		got, ok := coreDiagnosticEvent(tc.line)
		if ok != (tc.kind != "") || got.kind != tc.kind || got.tag != tc.tag {
			t.Fatalf("%q: got %+v %v", tc.line, got, ok)
		}
	}
}

func TestDiagnosticQueueBounded(t *testing.T) {
	d := newEventDiagnostics()
	for i := 0; i < 100; i++ {
		d.submit(diagnosticEvent{kind: "core_dns_failure"})
	}
	if len(d.events) != cap(d.events) {
		t.Fatal("queue did not remain bounded")
	}
}

func TestDiagnosticBufferBounded(t *testing.T) {
	var b diagnosticBuffer
	n, err := b.Write(make([]byte, 70*1024))
	if n != 70*1024 || err != nil || b.data.Len() != 64*1024 || !b.overflow {
		t.Fatal("unexpected buffer limit")
	}
}

func TestDiagnosticObservesOnlyAbnormalDNS(t *testing.T) {
	d := newEventDiagnostics()
	profile := relayProfile{Port: 16100}
	peer := netip.MustParseAddrPort("192.0.2.1:12345")
	msg := query("example.test", 1)
	d.observeDNS(profile, "udp", peer, msg, msg, nil)
	if len(d.events) != 0 {
		t.Fatal("ordinary packet generated diagnostic")
	}
	d.observeDNS(profile, "udp", peer, msg, nil, errMalformedDNSPacket)
	e := <-d.events
	if e.kind != "malformed" || e.peer != peer || e.port != 16100 {
		t.Fatalf("unexpected event: %+v", e)
	}
	msg[2] = 0x09
	d.observeDNS(profile, "tcp", peer, msg, dnsOpcodeNotImplemented(msg), nil)
	e = <-d.events
	if e.kind != "notimp" || e.network != "tcp" {
		t.Fatalf("unexpected event: %+v", e)
	}
}
