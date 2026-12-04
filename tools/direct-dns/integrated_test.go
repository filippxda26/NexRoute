package main

import (
	"fmt"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIntegratedPolicyAndMAC(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "input.json")
	core := filepath.Join(dir, "core.json")
	plan := filepath.Join(dir, "plan.json")
	set := filepath.Join(dir, "ru.json")
	os.WriteFile(set, []byte(`{"version":1,"rules":[{"domain_suffix":["yandex.net","tbank-online.com"]},{"ip_cidr":["2a00:56c0::/32"]}]}`), 0600)
	raw := object{"dns": object{"rules": []object{
		{"action": "reject", "query_type": "HTTPS"},
		{"action": "route", "server": "dns-server", "domain": []string{"exception.ru"}},
		{"__native_direct": true, "action": "route", "server": "dnsmasq-server", "inbound": clientInbound, "source_mac_address": []string{"02:00:00:00:00:12"}, "domain_regex": []string{`\.ru$`}},
		{"__native_direct": true, "action": "route", "server": "dnsmasq-server", "inbound": clientInbound, "source_mac_address": []string{"02:00:00:00:00:12"}, "rule_set": "ru", "rule_set_domain_only": true},
		{"__native_direct": true, "action": "route", "server": "dnsmasq-server", "inbound": clientInbound, "source_ip_cidr": "2001:db8::5", "domain_suffix": []string{"test.example"}},
		{"action": "route", "server": "dns-server", "inbound": []string{clientInbound, systemInbound}},
	}}, "route": object{"rules": []object{{"action": "sniff", "inbound": []string{clientInbound, systemInbound}}}, "rule_set": []object{{"type": "local", "format": "source", "tag": "ru", "path": set}}}, "inbounds": []object{}}
	if e := jsonFile(in, raw); e != nil {
		t.Fatal(e)
	}
	if e := prepareIntegrated(in, core, plan, filepath.Join(dir, "cache"), 0, true); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(plan)
	var p relayPlan
	if e := json.Unmarshal(b, &p); e != nil {
		t.Fatal(e)
	}
	pol, e := makePolicy(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Profiles) != 3 || p.Profiles[0].MAC != "02:00:00:00:00:12" {
		t.Fatal(p.Profiles)
	}
	src := netip.MustParseAddr("2001:db8::5")
	for _, tt := range []struct {
		name    string
		typ     uint16
		profile int
		want    bool
	}{{"ozon.ru", 1, 0, true}, {"api.lbs.yandex.net", 28, 0, true}, {"api-common.tbank-online.com", 1, 0, true}, {"ozon.ru", 65, 0, false}, {"exception.ru", 1, 0, false}, {"ozon.ru", 1, 1, false}, {"ozon.ru", 1, 2, false}, {"test.example", 1, 1, true}, {"youtube.com", 1, 0, false}} {
		if got := pol.direct(query(tt.name, tt.typ), src, p.Profiles[tt.profile]); got != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
	cfg, e := readObject(core)
	if e != nil {
		t.Fatal(e)
	}
	sets := objects(cfg["route"].(map[string]any)["rule_set"])
	if str(sets[0]["path"]) != p.Sets["ru"] {
		t.Fatal("core and relay use different snapshots")
	}
	found := false
	for _, r := range objects(cfg["dns"].(map[string]any)["rules"]) {
		if r["source_mac_address"] == nil && has(stringsOf(r["inbound"]), aliases(p.Profiles[0], true)[0]) && str(r["server"]) == "dnsmasq-server" && r["domain_regex"] != nil {
			found = true
			if has(stringsOf(r["inbound"]), aliases(p.Profiles[1], true)[0]) {
				t.Fatal("MAC rule widened")
			}
		}
	}
	if !found {
		t.Fatal("missing MAC rule clone")
	}
	if !strings.Contains(redirectPlan(p), "ether saddr 02:00:00:00:00:12") {
		t.Fatal("MAC redirect missing")
	}
}
func TestSnapshotRefreshAndLastGood(t *testing.T) {
	old := fetchRuleSet
	defer func() { fetchRuleSet = old }()
	fetchRuleSet = func(ctx context.Context, url string, _ int) ([]byte, error) { return downloadSet(ctx, url, 0) }
	body := `{"version":1,"rules":[{"domain_suffix":["old.example"]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
	defer srv.Close()
	dir := t.TempDir()
	rs := object{"type": "remote", "url": srv.URL, "http_client": object{"detour": "direct-out"}}
	ctx := context.Background()
	a, e := snapshot(ctx, dir, rs, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	body = `{"version":1,"rules":[{"domain_suffix":["new.example"]}]}`
	idx := filepath.Join(dir, "url-"+hash([]byte(srv.URL))+".ref")
	past := time.Now().Add(-2 * time.Hour)
	os.Chtimes(idx, past, past)
	b, e := snapshot(ctx, dir, rs, time.Hour)
	if e != nil || a == b {
		t.Fatal(a, b, e)
	}
	body = `{"version":1,"rules":[{"unknown":true}]}`
	os.Chtimes(idx, past, past)
	c, e := snapshot(ctx, dir, rs, time.Hour)
	if e != nil || c != b {
		t.Fatal("last good snapshot not preserved", c, e)
	}
}
func TestTransparentOriginalIP(t *testing.T) {
	if os.Getenv("NEXROUTE_TEST_NETNS") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	for _, pair := range [][2]string{{"127.0.0.1", "192.0.2.55"}, {"::1", "2001:db8:1::55"}, {"::1", "fe80::55%lo"}} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(network+pair[1], func(t *testing.T) {
				src := netip.MustParseAddr(pair[1])
				lc := net.ListenConfig{Control: socketControl(replyMark, false)}
				received := make(chan string, 1)
				var addr string
				if network == "tcp" {
					l, e := lc.Listen(context.Background(), network, net.JoinHostPort(pair[0], "0"))
					if e != nil {
						t.Fatal(e)
					}
					defer l.Close()
					addr = l.Addr().String()
					go func() {
						c, e := l.Accept()
						if e != nil {
							return
						}
						defer c.Close()
						received <- c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().WithZone("").String()
						b, e := readFrame(c)
						if e == nil {
							b[2] |= 128
							writeFrame(c, b)
						}
					}()
				} else {
					l, e := lc.ListenPacket(context.Background(), network, net.JoinHostPort(pair[0], "0"))
					if e != nil {
						t.Fatal(e)
					}
					defer l.Close()
					addr = l.LocalAddr().String()
					go func() {
						b := make([]byte, 4096)
						n, a, e := l.ReadFrom(b)
						if e == nil {
							received <- a.(*net.UDPAddr).AddrPort().Addr().WithZone("").String()
							b[2] |= 128
							l.WriteTo(b[:n], a)
						}
					}()
				}
				if _, e := exchangeMode(network, addr, src, relayMark, query("example.org", 1), true); e != nil {
					t.Fatal(e)
				}
				if got := <-received; got != src.WithZone("").String() {
					t.Fatal(got, src)
				}
			})
		}
	}
}

func TestRedirectPlanProtocolGate(t *testing.T) {
	p := relayPlan{IPv6: true, Profiles: []relayProfile{
		{MAC: "02:00:00:00:00:12", Inbound: clientInbound, Port: 16100, CaptureAll: true},
		{Inbound: clientInbound, Port: 16101, CaptureAll: true},
		{Inbound: systemInbound, Port: 16102, CaptureAll: true},
	}}
	script := redirectPlan(p)
	for _, chain := range []string{"direct_dns_client", "direct_dns_system"} {
		gate := "add rule inet NexRouteTable " + chain + " meta l4proto != @direct_dns_active return"
		start := strings.Index(script, "add rule inet NexRouteTable " + chain + " ")
		if start < 0 || !strings.HasPrefix(script[start:], gate+"\n") || strings.Count(script, gate) != 1 {
			t.Fatalf("missing first-rule gate in %s:\n%s", chain, script)
		}
	}
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "@direct_dns_active") && strings.Contains(line, "dport") {
			t.Fatalf("protocol lookup and transport header in one rule: %s", line)
		}
	}
	for _, fragment := range []string{
		"direct_dns_client ether saddr 02:00:00:00:00:12 tcp dport 53 counter redirect to :16100",
		"direct_dns_client ether saddr 02:00:00:00:00:12 udp dport 53 counter redirect to :16100",
		"direct_dns_client tcp dport 53 counter redirect to :16101",
		"direct_dns_client udp dport 53 counter redirect to :16101",
		"direct_dns_system tcp dport 53 counter redirect to :16102",
		"direct_dns_system udp dport 53 counter redirect to :16102",
	} {
		if !strings.Contains(script, fragment) {
			t.Fatalf("missing redirect %q", fragment)
		}
	}
	for _, selector := range []string{"direct_dns_client ether saddr 02:00:00:00:00:12", "direct_dns_client"} {
		port := 16101
		if strings.Contains(selector, "ether") {
			port = 16100
		}
		local := fmt.Sprintf("%s meta nfproto ipv6 fib daddr . iif type local udp dport 53 counter dnat to :%d", selector, port)
		fallback := fmt.Sprintf("%s udp dport 53 counter redirect to :%d", selector, port)
		if a, b := strings.Index(script, local), strings.Index(script, fallback); a < 0 || b < 0 || a >= b {
			t.Fatalf("missing ordered local IPv6 DNS rule: %s", local)
		}
	}
	p.IPv6 = false
	if strings.Contains(redirectPlan(p), "fib daddr") {
		t.Fatal("IPv4-only profile must not emit IPv6 DNAT")
	}
	// The ordinary unit test runs without root; CI also executes these exact
	// generated rules using real nft in a fresh network namespace.
	if os.Getenv("NEXROUTE_TEST_NFT") != "1" {
		t.Log("kernel nftables validation not requested")
		return
	}
	base := `add table inet NexRouteTable
add set inet NexRouteTable nexroute_interfaces { type ifname; flags interval; }
add set inet NexRouteTable localv4 { type ipv4_addr; flags interval; }
add set inet NexRouteTable localv6 { type ipv6_addr; flags interval; }
add set inet NexRouteTable nexroute_mon_forward { typeof ct id; flags dynamic,timeout; timeout 1d; size 16384; }
add chain inet NexRouteTable native_monitor_forward { type filter hook forward priority 1; policy accept; }
add rule inet NexRouteTable native_monitor_forward iifname @nexroute_interfaces ip daddr != @localv4 ip daddr != 198.18.0.0/16 meta l4proto { tcp, udp } ct direction original ct state { new, established, related } ct mark & 0x14000000 == 0 ct status & dnat == 0 update @nexroute_mon_forward { ct id }
add rule inet NexRouteTable native_monitor_forward iifname @nexroute_interfaces ip6 daddr != @localv6 ip6 daddr != 2001:2::/112 meta l4proto { tcp, udp } ct direction original ct state { new, established, related } ct mark & 0x14000000 == 0 ct status & dnat == 0 update @nexroute_mon_forward { ct id }
add set inet NexRouteTable direct_dns_active { type inet_proto; flags timeout; timeout 15s; }
add chain inet NexRouteTable direct_dns_client
add chain inet NexRouteTable direct_dns_system
add chain inet NexRouteTable direct_dns_profiles
add chain inet NexRouteTable dns_redirect { type nat hook prerouting priority -100; policy accept; }
add chain inet NexRouteTable system_dns_redirect { type nat hook output priority -100; policy accept; }
add chain inet NexRouteTable direct_dns_guard { type filter hook input priority -1; policy accept; }
add rule inet NexRouteTable dns_redirect meta l4proto { tcp, udp } th dport 53 jump direct_dns_client
add rule inet NexRouteTable system_dns_redirect ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 53 jump direct_dns_system
add rule inet NexRouteTable system_dns_redirect ip6 daddr ::1 meta l4proto { tcp, udp } th dport 53 jump direct_dns_system
add rule inet NexRouteTable direct_dns_guard iifname != "lo" meta l4proto { tcp, udp } th dport 16100-16163 ct status & dnat == 0 drop
add rule inet NexRouteTable direct_dns_guard iifname != "lo" meta l4proto { tcp, udp } th dport 16100-16163 ct original proto-dst != 53 drop
add rule inet NexRouteTable direct_dns_guard jump direct_dns_profiles
add chain inet NexRouteTable test_fw4_input { type filter hook input priority 0; policy accept; }
add rule inet NexRouteTable test_fw4_input ct status & dnat != 0 meta l4proto { tcp, udp } ct original proto-dst 53 th dport 16100-16163 counter accept
`
	cmd := exec.Command("sudo", "unshare", "-n", "sh", "-ec", "nft -f -; nft add element inet NexRouteTable direct_dns_active '{ tcp timeout 15s, udp timeout 15s }'; nft flush set inet NexRouteTable direct_dns_active")
	cmd.Stdin = strings.NewReader(base + script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kernel rejected generated rules: %v\n%s\n%s", err, out, script)
	}
}

func TestRedirectOnlyExplicitDirectDevices(t *testing.T) {
	p := relayPlan{IPv6: true, Profiles: []relayProfile{
		{MAC: "02:00:00:00:00:12", Inbound: clientInbound, Port: 16100, CaptureAll: true},
		{MAC: "02:00:00:00:00:34", Inbound: clientInbound, Port: 16101},
		{Inbound: clientInbound, Port: 16102, CaptureCIDRs: []string{"192.0.2.5/32", "2001:db8::5/128"}},
		{Inbound: systemInbound, Port: 16103},
	}}
	script := redirectPlan(p)
	for _, fragment := range []string{
		"ether saddr 02:00:00:00:00:12 tcp dport 53 counter redirect to :16100",
		"ip saddr 192.0.2.5/32 udp dport 53 counter redirect to :16102",
		"ip6 saddr 2001:db8::5/128 tcp dport 53 counter redirect to :16102",
		"ip6 saddr 2001:db8::5/128 meta nfproto ipv6 fib daddr . iif type local udp dport 53 counter dnat to :16102",
	} {
		if !strings.Contains(script, fragment) {
			t.Fatalf("missing scoped redirect: %s", fragment)
		}
	}
	for _, fragment := range []string{"redirect to :16101", "redirect to :16103", "dnat to :16101", "dnat to :16103", "ip saddr 192.0.2.5/32 meta nfproto ipv6", "direct_dns_client tcp dport 53", "direct_dns_client udp dport 53"} {
		if strings.Contains(script, fragment) {
			t.Fatalf("unexpected unscoped redirect: %s", fragment)
		}
	}
}

func TestHealthQuestion(t *testing.T) {
	msg := healthQuestion(healthName)
	name, ok := question(msg)
	if !ok || name != healthName || qtype(msg) != 1 {
		t.Fatal("invalid health query", name, ok)
	}
}
