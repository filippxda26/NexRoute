package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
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
		{"action": "route", "server": "dnsmasq-server", "inbound": clientInbound, "source_mac_address": []string{"02:00:00:00:00:12"}, "domain_regex": []string{`\.ru$`}},
		{"action": "route", "server": "dnsmasq-server", "inbound": clientInbound, "source_mac_address": []string{"02:00:00:00:00:12"}, "rule_set": "ru", "rule_set_domain_only": true},
		{"action": "route", "server": "dnsmasq-server", "source_ip_cidr": "2001:db8::5", "domain_suffix": []string{"test.example"}},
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
