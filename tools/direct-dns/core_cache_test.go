package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestCoreRuleSetPath(t *testing.T) {
	cfg := object{"experimental": object{"cache_file": object{
		"enabled": true, "path": "/tmp/sing-box/cache.db",
	}}}
	for tag, expected := range map[string]string{
		"inline-custom-6a32732b672b-ruleset": "inline-custom-6a32732b672b-ruleset-8dda1041",
		"inline-custom-eb79d785ace3-ruleset": "inline-custom-eb79d785ace3-ruleset-5efbb642",
	} {
		if got := coreRuleSetPath(cfg, tag); got != "/tmp/sing-box/cache.db.rule-sets/"+expected {
			t.Fatalf("path %s", got)
		}
	}
	cache := cfg["experimental"].(object)["cache_file"].(object)
	cache["cache_id"] = "test"
	tag := "a/b"
	if got := coreRuleSetPath(cfg, tag); got != "/tmp/sing-box/cache.db.rule-sets/a_b-"+hash([]byte("\x00test\x00"+tag))[:8] {
		t.Fatal(got)
	}
	cache["enabled"] = false
	if coreRuleSetPath(cfg, tag) != "" {
		t.Fatal("disabled cache must not be used")
	}
}

func TestRemoteCoreCacheRefresh(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache.db")
	remote := object{"type": "remote", "format": "auto", "tag": "ru", "url": "https://example.invalid/ru.srs",
		"http_client": object{"detour": "Germany"}, "update_interval": "10m"}
	geoip := object{"type": "remote", "format": "auto", "tag": "ip", "url": "https://example.invalid/ip.srs",
		"http_client": object{"detour": "Germany"}, "update_interval": "10m"}
	cfg := object{"experimental": object{"cache_file": object{"enabled": true, "path": cachePath}},
		"dns": object{"rules": []object{
			{"__native_direct": true, "action": "route", "server": "dnsmasq-server", "inbound": clientInbound,
				"source_mac_address": "02:00:00:00:00:12", "rule_set": []string{"ru", "ip"}, "rule_set_domain_only": true},
		}}, "route": object{"rules": []object{}, "rule_set": []object{remote, geoip}}, "inbounds": []object{}}
	input, core, plan := filepath.Join(dir, "input.json"), filepath.Join(dir, "core.json"), filepath.Join(dir, "plan.json")
	cache := filepath.Join(dir, "helper-cache")
	if err := jsonFile(input, cfg); err != nil {
		t.Fatal(err)
	}
	if err := prepareIntegrated(input, core, plan, cache, 10*time.Minute, true); err != nil {
		t.Fatal(err)
	}
	output, err := readObject(core)
	if err != nil {
		t.Fatal(err)
	}
	got := objects(output["route"].(object)["rule_set"])
	if !reflect.DeepEqual(got, []object{remote, geoip}) {
		t.Fatalf("core providers changed: %#v", got)
	}
	var p relayPlan
	b, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Sets) != 0 || len(p.CoreSets) != 2 {
		t.Fatalf("unexpected plan sets: %v %v", p.Sets, p.CoreSets)
	}
	pol, err := makePolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("192.0.2.1")
	match := func(domain string) bool { return pol.direct(query(domain, 1), src, p.Profiles[0]) }
	if match("old.example") {
		t.Fatal("unloaded provider matched")
	}
	if err := os.MkdirAll(cachePath+".rule-sets", 0700); err != nil {
		t.Fatal(err)
	}
	publish := func(tag, contents string) {
		t.Helper()
		if err := atomicFile(p.CoreSets[tag], []byte(contents)); err != nil {
			t.Fatal(err)
		}
	}
	states := make(map[string]coreSetState)
	refresh := func() {
		t.Helper()
		if err := pol.refreshCoreSets(context.Background(), cache, states); err != nil {
			t.Fatal(err)
		}
	}
	publish("ru", `{"version":5,"rules":[{"domain_suffix":"old.example"}]}`)
	publish("ip", `{"version":5,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`)
	refresh()
	if !match("old.example") || match("new.example") {
		t.Fatal("cached rules not used")
	}
	// A failed core download leaves the last successful file untouched.
	if err := os.WriteFile(p.CoreSets["ru"]+".new", []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	refresh()
	if !match("old.example") {
		t.Fatal("last good cache lost")
	}
	publish("ru", `{"version":5,"rules":[{"domain_suffix":["new.example"]}]}`)
	refresh()
	if match("old.example") || !match("new.example") {
		t.Fatal("updated cache not installed atomically")
	}
	if pol.direct(query("new.example", 1), src, p.Profiles[1]) {
		t.Fatal("MAC scope widened")
	}
	publish("ru", `{"version":5,"rules":[{"type":"logical","mode":"and","rules":[{"domain_suffix":["other.example"]}]}]}`)
	refresh()
	if match("new.example") || match("other.example") {
		t.Fatal("unsupported new provider must be evaluated by core")
	}
	publish("ru", `{"version":5,"rules":[{"domain":"recovered.example"}]}`)
	refresh()
	if !match("recovered.example") {
		t.Fatal("cache did not recover")
	}
}

func TestDecodeCoreSRS(t *testing.T) {
	dir := t.TempDir()
	// The production binary delegates SRS decoding to the installed sing-box.
	// Use a stand-in to assert that the immutable input bytes and output path
	// are passed correctly without requiring sing-box in the Go test runner.
	script := `#!/bin/sh
set -eu
[ "$1" = rule-set ] && [ "$2" = decompile ] && [ "$3" = -o ]
[ "$(cat "$5")" = SRS-test ]
printf '%s' '{"version":5,"rules":[{"domain_suffix":"decoded.example"}]}' > "$4"
`
	if err := os.WriteFile(filepath.Join(dir, "sing-box"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	d, err := readCoreDomains(context.Background(), dir, []byte("SRS-test"))
	if err != nil || len(d.Suffix) != 1 || d.Suffix[0] != "decoded.example" {
		t.Fatalf("SRS decode failed: %v, %v", d, err)
	}
}


func TestCoreCacheRetriesUnchangedFailedDecode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider.srs")
	helper := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(path, []byte("SRS-test"), 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil { t.Fatal(err) }
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	p, err := makePolicy(relayPlan{CoreSets:map[string]string{"geo":path}})
	if err != nil { t.Fatal(err) }
	states := map[string]coreSetState{}
	refresh := func() { t.Helper(); if err:=p.refreshCoreSets(context.Background(),dir,states);err!=nil{t.Fatal(err)} }
	refresh()
	failed:=states["geo"]
	if failed.valid || failed.retryAt.IsZero(){t.Fatal("failed decode not deferred")}
	if err:=os.WriteFile(helper,[]byte("#!/bin/sh\nprintf '%s' '{\"version\":5,\"rules\":[{\"domain\":\"recovered.example\"}]}' > \"$4\"\n"),0700);err!=nil{t.Fatal(err)}
	refresh()
	if states["geo"].valid || !states["geo"].retryAt.Equal(failed.retryAt){t.Fatal("retry backoff ignored")}
	failed.retryAt=time.Now().Add(-time.Second)
	states["geo"]=failed
	refresh()
	if !states["geo"].valid || len(states["geo"].data.Domain)!=1 || states["geo"].data.Domain[0]!="recovered.example"{t.Fatal("unchanged cache did not recover")}
}
