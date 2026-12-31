package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	clientInbound = "source-dns-in"
	systemInbound = "system-dns-in"
	relayMark     = 0x08000000
	replyMark     = 0x28000000
	firstPort     = 16100
	firstBackend  = 16200
	maxProfiles   = 64
	maxSetSize    = 16 << 20
)

type object = map[string]any
type relayProfile struct {
	MAC, Inbound  string
	Port, Backend int
	CaptureAll bool
	CaptureCIDRs []string
}
type relayPlan struct {
	Rules          []object
	Sets           map[string]string
	Profiles       []relayProfile
	IPv6           bool
	CoreSets       map[string]string // remote rule-set cache files owned by sing-box
	IPMatch *ipMatchPlan `json:",omitempty"`
}
type policy struct {
	plan  relayPlan
	rulesMu sync.RWMutex
	rules []compiledRule
	failures chan error
	requestFailures chan error
	malformedMu sync.Mutex
	malformedLogAt map[string]time.Time
	diagnostics *eventDiagnostics
	quota relayQuota
	tcpQuota relayQuota
	nativeRequests, coreRequests dnsPathQuota
	flights dnsFlights
	relayStats dnsRelayStats
	history dnsHistory
	ipmatch *ipmatchClient
	native *nativeBypass
}
type compiledRule struct {
	raw     object
	matcher rule
	valid   bool
	sets    []string
}

func array(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	if v != nil {
		return []any{v}
	}
	return nil
}
func stringsOf(v any) []string {
	var a []string
	for _, x := range array(v) {
		if s, ok := x.(string); ok {
			a = append(a, s)
		}
	}
	return a
}
func str(v any) string { s, _ := v.(string); return s }
func has(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func hasMAC(a []string, s string) bool {
	for _, v := range a {
		m, e := net.ParseMAC(v)
		if e == nil && m.String() == s {
			return true
		}
	}
	return false
}
func clone(o object) object {
	b := object{}
	for k, v := range o {
		b[k] = v
	}
	return b
}
func objects(v any) []object {
	var a []object
	for _, x := range array(v) {
		if o, ok := x.(map[string]any); ok {
			a = append(a, o)
		}
	}
	return a
}
func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func atomicFile(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".direct-dns-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func jsonFile(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return atomicFile(path, b)
}
func readObject(path string) (object, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	var o object
	e = json.Unmarshal(b, &o)
	return o, e
}
func loadSnapshot(path string) (domains, error) {
	var d domains
	if err := appendSet(&d, path); err != nil {
		return domains{}, err
	}
	r := rule{Action: "direct", domains: d}
	if err := r.prepare(); err != nil {
		return domains{}, err
	}
	return d, nil
}
func duration(s string) time.Duration {
	if strings.HasSuffix(s, "d") {
		var d int
		if _, e := fmt.Sscanf(s, "%dd", &d); e == nil && d > 0 && d <= 365 {
			return time.Duration(d) * 24 * time.Hour
		}
	}
	d, e := time.ParseDuration(s)
	if e != nil || d < time.Minute || d > 365*24*time.Hour {
		return 24 * time.Hour
	}
	return d
}
// Local rule sets keep their existing immutable snapshot shared with the core.
// Remote sets are never downloaded or rewritten by this helper.
func snapshot(ctx context.Context, cache string, rs object, _ time.Duration) (string, error) {
	if str(rs["type"]) != "local" {
		return "", errors.New("only local rule sets can be pinned")
	}
	path := str(rs["path"])
	if !filepath.IsAbs(path) {
		return "", errors.New("relative rule-set path")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := readSetBytes(f)
	if err != nil {
		return "", err
	}
	b, err = decodeSet(ctx, cache, b)
	if err != nil {
		return "", err
	}
	path = filepath.Join(cache, "set-"+hash(b)+".json")
	if err = atomicFile(path, b); err != nil {
		return "", err
	}
	if _, err = loadSnapshot(path); err != nil {
		return "", err
	}
	return path, nil
}
func ruleMatcher(o object) (rule, error) {
	r := rule{Action: "direct", domains: domains{Domain: stringsOf(o["domain"]), Suffix: stringsOf(o["domain_suffix"]), Keyword: stringsOf(o["domain_keyword"]), Regex: stringsOf(o["domain_regex"])}}
	for _, s := range stringsOf(o["source_ip_cidr"]) {
		p, e := netip.ParsePrefix(s)
		if e != nil {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return r, e
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		r.Source = append(r.Source, p)
	}
	return r, r.prepare()
}
func makePolicy(p relayPlan) (*policy, error) {
	rules, err := compilePolicyRules(p, nil)
	if err != nil {
		return nil, err
	}
	return &policy{plan: p, rules: rules}, nil
}

func compilePolicyRules(p relayPlan, coreSets map[string]domains) ([]compiledRule, error) {
	var out []compiledRule
	for _, o := range p.Rules {
		r, e := ruleMatcher(o)
		c := compiledRule{raw: o, matcher: r, valid: e == nil}
		for _, tag := range stringsOf(o["rule_set"]) {
			d, found := coreSets[tag]
			if !found {
				path := p.Sets[tag]
				if path == "" {
					c.sets = append(c.sets, "")
					continue
				}
				var err error
				d, err = loadSnapshot(path)
				if err != nil {
					return nil, err
				}
			}
			c.matcher.Domain = append(c.matcher.Domain, d.Domain...)
			c.matcher.Suffix = append(c.matcher.Suffix, d.Suffix...)
			c.matcher.Keyword = append(c.matcher.Keyword, d.Keyword...)
			for _, s := range d.Regex {
				re, e := regexp.Compile(s)
				if e != nil {
					return nil, e
				}
				c.matcher.compiled = append(c.matcher.compiled, re)
			}
			c.sets = append(c.sets, tag)
		}
		out = append(out, c)
	}
	return out, nil
}
func qtype(msg []byte) uint16 {
	off := 12
	for off < len(msg) {
		n := int(msg[off])
		off++
		if n == 0 {
			if off+4 <= len(msg) {
				return binary.BigEndian.Uint16(msg[off:])
			}
			break
		}
		off += n
	}
	return 0
}
func matchesType(v any, typ uint16) (bool, bool) {
	for _, x := range array(v) {
		switch a := x.(type) {
		case float64:
			if uint16(a) == typ {
				return true, true
			}
		case string:
			types := map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "SVCB": 64, "HTTPS": 65, "ANY": 255}
			n, ok := types[a]
			if !ok {
				return false, false
			}
			if n == typ {
				return true, true
			}
		default:
			return false, false
		}
	}
	return false, true
}

// Returns true only if the first deterministically matching DNS rule routes to the system resolver.
// A rule with unimplemented semantics must be processed by the original core, never widened.
func (p *policy) direct(msg []byte, src netip.Addr, profile relayProfile) bool {
	name, ok := question(msg)
	if !ok {
		return false
	}
	src = src.Unmap().WithZone("")
	p.rulesMu.RLock()
	defer p.rulesMu.RUnlock()
	for _, c := range p.rules {
		o := c.raw
		if o["match_response"] == true || str(o["match_response"]) != "" {
			continue
		}
		if v := stringsOf(o["inbound"]); len(v) > 0 && !has(v, profile.Inbound) {
			continue
		}
		if v := stringsOf(o["source_mac_address"]); len(v) > 0 && !hasMAC(v, profile.MAC) {
			continue
		}
		if !c.valid {
			return false
		}
		if len(c.matcher.Source) > 0 && !contains(c.matcher.Source, src) {
			continue
		}
		if o["query_type"] != nil {
			m, known := matchesType(o["query_type"], qtype(msg))
			if !known {
				return false
			}
			if !m {
				continue
			}
		}
		unknown := false
		for k := range o {
			switch k {
			case "__native_direct", "action", "server", "rewrite_ttl", "disable_cache", "disable_optimistic_cache", "timeout", "rcode", "answer", "ns", "extra", "inbound", "source_ip_cidr", "source_mac_address", "query_type", "domain", "domain_suffix", "domain_keyword", "domain_regex", "rule_set", "rule_set_domain_only", "match_response":
			default:
				unknown = true
			}
		}
		if unknown {
			return false
		}
		if len(c.sets) > 0 && o["rule_set_domain_only"] != true {
			return false
		}
		identity := o["domain"] != nil || o["domain_suffix"] != nil || o["domain_keyword"] != nil || o["domain_regex"] != nil || o["rule_set"] != nil
		if identity && !c.matcher.matches(name, src) {
			if has(c.sets, "") {
				return false
			}
			continue
		}
		return o["__native_direct"] == true && str(o["action"]) == "route" && str(o["server"]) == "dnsmasq-server"
	}
	return false
}
func aliases(p relayProfile, ipv6 bool) []string {
	a := []string{fmt.Sprintf("nexroute-dns-relay-%d-4", p.Port)}
	if ipv6 {
		a = append(a, fmt.Sprintf("nexroute-dns-relay-%d-6", p.Port))
	}
	return a
}
func expanded(o object, profiles []relayProfile, ipv6 bool) object {
	n := clone(o)
	if a := stringsOf(o["inbound"]); len(a) > 0 {
		for _, p := range profiles {
			if has(a, p.Inbound) {
				a = append(a, aliases(p, ipv6)...)
			}
		}
		n["inbound"] = a
	}
	if children := objects(o["rules"]); len(children) > 0 {
		var out []object
		for _, r := range children {
			out = append(out, expanded(r, profiles, ipv6))
		}
		n["rules"] = out
	}
	return n
}
func patchDNS(rules []object, profiles []relayProfile, ipv6 bool) ([]object, error) {
	var out []object
	for _, o := range rules {
		macs := stringsOf(o["source_mac_address"])
		if len(macs) == 0 {
			out = append(out, expanded(o, profiles, ipv6))
			continue
		}
		in := stringsOf(o["inbound"])
		if !has(in, clientInbound) {
			return nil, errors.New("unsupported unscoped MAC rule")
		}
		out = append(out, o)
		var a []string
		for _, p := range profiles {
			if has(in, p.Inbound) && hasMAC(macs, p.MAC) {
				a = append(a, aliases(p, ipv6)...)
			}
		}
		if len(a) > 0 {
			n := clone(o)
			n["inbound"] = a
			delete(n, "source_mac_address")
			out = append(out, n)
		}
	}
	return out, nil
}
func prepareIntegrated(input, output, planPath, cache string, period time.Duration, ipv6 bool) error {
	cfg, e := readObject(input)
	if e != nil {
		return e
	}
	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		return errors.New("missing DNS config")
	}
	route, ok := cfg["route"].(map[string]any)
	if !ok {
		return errors.New("missing route config")
	}
	rules := objects(dns["rules"])
	p := relayPlan{Rules: rules, Sets: map[string]string{}, CoreSets: map[string]string{}, IPv6: ipv6}
	if raw := cfg["__native_ipmatch"]; raw != nil {
		b, err := json.Marshal(raw)
		var plan ipMatchPlan
		if err == nil && json.Unmarshal(b, &plan) == nil && ipPlanHasCandidate(&plan) {
			// Keep every section for generation invalidation and source-scope checks.
			p.IPMatch = &plan
		}
		delete(cfg, "__native_ipmatch")
	}
	macs := []string{}
	wanted := map[string]bool{}
	last := -1
	for i, r := range rules {
		if r["__native_direct"] == true {
			last = i
		}
	}
	for i, r := range rules {
		if i <= last {
			for _, tag := range stringsOf(r["rule_set"]) {
				wanted[tag] = true
			}
		}
		for _, mac := range stringsOf(r["source_mac_address"]) {
			m, e := net.ParseMAC(mac)
			if e != nil || len(m) != 6 {
				return fmt.Errorf("invalid MAC %q", mac)
			}
			if !has(macs, m.String()) {
				macs = append(macs, m.String())
			}
		}
	}
	if p.IPMatch != nil {
		var badMAC bool
		ipRuleObjects(p.IPMatch, func(o object) {
			for _, tag := range stringsOf(o["rule_set"]) { wanted[tag] = true }
			for _, value := range stringsOf(o["source_mac_address"]) {
				m, err := net.ParseMAC(value)
				if err != nil || len(m) != 6 { badMAC = true; continue }
				if !has(macs, m.String()) { macs = append(macs, m.String()) }
			}
		})
		if badMAC { return errors.New("invalid IP match MAC") }
	}
	if len(macs) > maxProfiles-2 {
		return errors.New("too many device profiles")
	}
	for _, mac := range append(macs, "") {
		i := len(p.Profiles)
		p.Profiles = append(p.Profiles, relayProfile{MAC: mac, Inbound: clientInbound, Port: firstPort + i, Backend: firstBackend + i})
	}
	i := len(p.Profiles)
	p.Profiles = append(p.Profiles, relayProfile{Inbound: systemInbound, Port: firstPort + i, Backend: firstBackend + i})
	for i := range p.Profiles {
		pr := &p.Profiles[i]
		// Capture only sources eligible for opted-in IP rules.
		if p.IPMatch != nil {
			for _, section := range p.IPMatch.Sections {
				if section.Action != "direct" || !section.Enabled { continue }
				for _, r := range section.Route {
					applyIPMatchCapture(pr, r)
				}
			}
		}
		for _, r := range rules {
			if r["__native_direct"] != true || !has(stringsOf(r["inbound"]), pr.Inbound) {
				continue
			}
			if macs := stringsOf(r["source_mac_address"]); len(macs) > 0 {
				if hasMAC(macs, pr.MAC) {
					pr.CaptureAll = true
				}
				continue
			}
			if ips := stringsOf(r["source_ip_cidr"]); len(ips) > 0 {
				for _, ip := range ips {
					prefix, err := netip.ParsePrefix(ip)
					if err != nil {
						addr, err := netip.ParseAddr(ip)
						if err != nil {
							return fmt.Errorf("invalid Direct source: %s", ip)
						}
						prefix = netip.PrefixFrom(addr, addr.BitLen())
					}
					if !has(pr.CaptureCIDRs, prefix.Masked().String()) {
						pr.CaptureCIDRs = append(pr.CaptureCIDRs, prefix.Masked().String())
					}
				}
			} else if pr.Inbound == systemInbound {
				pr.CaptureAll = true
			}
		}
	}
	if e = os.MkdirAll(cache, 0700); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	sets := objects(route["rule_set"])
	for i, rs := range sets {
		tag := str(rs["tag"])
		if !wanted[tag] {
			continue
		}
		if str(rs["type"]) == "remote" {
			// Preserve the remote provider exactly, including its detour, format,
			// initial path and refresh interval. The core owns all HTTP requests.
			if path := coreRuleSetPath(cfg, tag); path != "" {
				p.CoreSets[tag] = path
			}
			continue
		}
		path, err := snapshot(ctx, cache, rs, period)
		if err != nil || path == "" {
			log.Printf("rule set %s stays in core: %v", tag, err)
			continue
		}
		p.Sets[tag] = path
		sets[i] = object{"type": "local", "tag": tag, "format": "source", "path": path}
	}
	route["rule_set"] = sets
	if _, e = makePolicy(p); e != nil {
		return e
	}
	var coreRules []object
	for _, r := range rules {
		clean := clone(r)
		delete(clean, "__native_direct")
		coreRules = append(coreRules, clean)
	}
	patched, e := patchDNS(coreRules, p.Profiles, ipv6)
	if e != nil {
		return e
	}
	var probeInbounds []string
	for _, pr := range p.Profiles {
		if pr.CaptureAll || len(pr.CaptureCIDRs) > 0 {
			probeInbounds = append(probeInbounds, aliases(pr, ipv6)...)
		}
	}
	if len(probeInbounds) > 0 {
		probe := object{"inbound": probeInbounds, "domain": []string{healthName}, "action": "predefined", "rcode": "REFUSED"}
		patched = append([]object{probe}, patched...)
	}
	dns["rules"] = patched
	var rr []object
	for _, r := range objects(route["rules"]) {
		rr = append(rr, expanded(r, p.Profiles, ipv6))
	}
	route["rules"] = rr
	in := objects(cfg["inbounds"])
	for _, pr := range p.Profiles {
		for j, tag := range aliases(pr, ipv6) {
			addr := "127.0.0.1"
			if j == 1 {
				addr = "::1"
			}
			in = append(in, object{"type": "direct", "tag": tag, "listen": addr, "listen_port": pr.Backend, "routing_mark": replyMark})
		}
	}
	cfg["inbounds"] = in
	if e = jsonFile(output, cfg); e != nil {
		return e
	}
	return jsonFile(planPath, p)
}
func (p *policy) forward(profile relayProfile, network string, src netip.Addr, msg []byte) ([]byte, error) {
	// Only identical, unsigned UDP address queries of the same client and
	// profile may share an active exchange. Each reply keeps its own ID.
	return p.flights.exchange(profile, network, src, msg, func() ([]byte, error) {
		return p.forwardOne(profile, network, src, msg)
	})
}

func (p *policy) forwardOne(profile relayProfile, network string, src netip.Addr, msg []byte) ([]byte, error) {
	return p.forwardWith(profile, network, src, msg,
		func(timeout time.Duration) ([]byte,error) {
			// The short IP-match probe must remain a single bounded attempt.
			if timeout < 10*time.Second {
				return exchangeModeTimeout(network, "127.0.0.1:53", netip.Addr{}, relayMark, msg, false, timeout)
			}
			return retryDNSExchange(msg, func(attempt time.Duration) ([]byte, error) {
				return exchangeModeTimeout(network, "127.0.0.1:53", netip.Addr{}, relayMark, msg, false, attempt)
			})
		},
		func() ([]byte,error) {
			src := src.Unmap()
			host := "127.0.0.1"
			if src.Is6() {
				host = "::1"
				if src.IsLinkLocalUnicast() { src=src.WithZone("lo") } else { src=src.WithZone("") }
			}
			target := net.JoinHostPort(host, fmt.Sprint(profile.Backend))
			return retryDNSExchange(msg, func(timeout time.Duration) ([]byte, error) {
				return exchangeModeTimeout(network, target, src, relayMark, msg, true, timeout)
			})
		}, p.ipmatch.check)
}

// An independently configured legacy DNS-only section keeps its DNS path
// even while another section opts into native transport.
func (p *policy) legacyDirectSection(name string) bool {
	if p.plan.IPMatch == nil || name == "" { return false }
	for _, s := range p.plan.IPMatch.Sections {
		if s.Name == name { return s.Action == "direct" && !s.Enabled }
	}
	return false
}

// The marked resolver and transparent fallback stay owned by the relay.
// Dependencies permit genuine loopback DNS exchange tests without nft privileges.
func (p *policy) forwardWith(profile relayProfile, network string, src netip.Addr, msg []byte,
	resolve func(time.Duration)([]byte,error), fallback func()([]byte,error), check func(ipMatchRequest)ipMatchResult) (response []byte, err error) {
	if issue := checkDNSWire(msg); issue.reason != "" {
		p.reportMalformedDNS(profile, network, src, msg, issue)
		return nil, errMalformedDNSPacket
	}
	if local := dnsOpcodeNotImplemented(msg); local != nil {
		p.reportUnsupportedDNSOpcode(profile, network, src, msg)
		return local, nil
	}
	started := time.Now()
	path := "core"
	defer func() {
		if err != nil && !errors.Is(err,errDNSOverload) {
			p.reportRequestFailure(requestFailure(profile, network, path, msg, time.Since(started), err))
		}
	}()
	// Admission stays bounded at ingress. Only actual resolver work holds a
	// path slot; never retain the Native slot during a core exchange.
	nativeHeld:=false
	var nativeAcquired time.Time
	takeNative:=func()bool{
		if nativeHeld{return true}
		nativeHeld=p.acquirePath("native",network,src)
		if nativeHeld { nativeAcquired=time.Now() }
		return nativeHeld
	}
	releaseNative:=func(){
		if nativeHeld{
			elapsed:=time.Since(nativeAcquired)
			p.releasePath("native",network,src)
			nativeHeld=false
			p.relayStats.recordNativeTiming(elapsed)
		}
	}
	defer releaseNative()
	// The explicit full-bypass mode uses the ordered matcher for both domain
	// and IP hits. Retain the old DNS-only path when no full plan is enabled.
	if (p.native == nil || qtype(msg) != 1 && qtype(msg) != 28) && p.direct(msg, src, profile) {
		path = "system"
		if !takeNative(){return nil,errDNSOverload}
		event := p.history.begin(profile, network, src, msg, time.Now())
		response, err = resolve(10*time.Second)
		releaseNative()
		p.history.finish(event, response, err)
		return response, err
	}
	var ipEvent dnsHistoryEvent
	var fallbackSection string
	if p.plan.IPMatch != nil && (qtype(msg) == 1 || qtype(msg) == 28) {
		ipEvent = p.history.begin(profile, network, src, msg, time.Now(), true)
		req := ipMatchRequest{Probe: true, Profile: profile, Source: src, Query: msg}
		generation := uint64(0)
		if p.native != nil { generation = p.native.before() }
		match := check(req)
		ipEvent.MatchUS = match.MatchUS
		if p.native != nil && !match.Probe &&
			(match.Reason == "section_dns_rule" || match.Reason == "section_route_rule") &&
			p.legacyDirectSection(match.Rule) && p.direct(msg, src, profile) {
			ipEvent.IPMatch = false
			ipEvent.Outcome = ""
			ipEvent.MatchUS = 0
			path = "system"
			if !takeNative(){
				p.history.finish(ipEvent,nil,errDNSOverload)
				return nil,errDNSOverload
			}
			response, err = resolve(10*time.Second)
			releaseNative()
			if err == nil { p.native.observeFallback(profile, src, msg, response) }
			p.history.finish(ipEvent, response, err)
			return response, err
		}
		if match.Probe && p.native!=nil && generation==0 {
			match=ipMatchResult{Reason:"transport_inactive"}
		}
		if match.Probe && !takeNative(){
			// A candidate is not yet a Direct verdict. Core must still be
			// able to evaluate it when the speculative resolver is busy.
			match=ipMatchResult{Reason:"native_overload"}
		}
		if match.Probe {
			ipEvent.ResolutionAttempted = true
			start := time.Now()
			real, probeErr := resolve(1500*time.Millisecond)
			ipEvent.ResolveMS = time.Since(start).Milliseconds()
			// Ingress still bounds pending matching and nft work. Do not
			// count them as in-flight DNS resolver exchanges.
			releaseNative()
			if probeErr == nil {
				req.Probe, req.Reply = false, real
				match = check(req)
				ipEvent.MatchUS += match.MatchUS
				if match.Direct && p.native != nil {
					if reason,detail:=p.native.installReasonDetail(generation,profile,src,msg,real,match.Section);reason!=""{
						match.Direct=false
						match.Reason=reason
						match.Detail=detail
					}
				}
				if match.Direct {
					ipEvent.Outcome, ipEvent.Rule, ipEvent.Reason = "direct", match.Rule, match.Reason
					ipEvent.IPs = match.IPs
					p.history.finish(ipEvent, real, nil)
					return real, nil
				}
			} else { match = ipMatchResult{Reason: "resolver_failed"} }
		}
		ipEvent.Outcome, ipEvent.Rule, ipEvent.Reason = "fallback", match.Rule, match.Reason
		fallbackSection = match.Section
		ipEvent.Detail = match.Detail
		ipEvent.IPs = match.IPs
		defer func(){ p.history.finish(ipEvent, response, err) }()
	}
	releaseNative()
	if !p.acquirePath("core",network,src){return nil,errDNSOverload}
	if ipEvent.IPMatch{p.noteFallback(network,ipEvent,fallbackSection)}
	// Always release the core resolver slot before local lease accounting.
	func() {
		defer p.releasePath("core",network,src)
		response, err = fallback()
	}()
	if p.native != nil && err == nil {
		p.native.observeFallback(profile, src, msg, response)
	}
	return response, err
}
const healthName = "nexroute-relay-health.invalid"

func healthQuestion(name string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg, 0x4e52)
	msg[2] = 1
	msg[5] = 1
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, []byte(label)...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

// Check the real marked, transparent return path, not just listener readiness.
// The reserved health name is answered locally by the alias-only core rule.
func checkForwarding(p relayPlan) error {
	return inspectForwarding(p).err()
}

func inspectForwarding(p relayPlan) forwardingHealth {
	type probe struct {
		network, target string
		source netip.Addr
		core bool
	}
	var probes []probe
	for _, network := range []string{"tcp", "udp"} {
		probes = append(probes, probe{network: network, target: "127.0.0.1:53"})
		for _, pr := range p.Profiles {
			if !pr.CaptureAll && len(pr.CaptureCIDRs) == 0 {
				continue
			}
			probes = append(probes, probe{network: network, target: net.JoinHostPort("127.0.0.1", fmt.Sprint(pr.Backend)), source: netip.MustParseAddr("192.0.2.253"), core: true})
			if p.IPv6 {
				probes = append(probes, probe{network: network, target: net.JoinHostPort("::1", fmt.Sprint(pr.Backend)), source: netip.MustParseAddr("2001:db8::253"), core: true})
			}
		}
	}
	// Keep all failures, in probe order, with independent component status.
	type probeResult struct { index int; err error }
	results := make(chan probeResult, len(probes))
	for i, q := range probes {
		go func(i int, q probe) {
			name := "localhost"
			if q.core {
				name = healthName
			}
			response, err := exchangeModeTimeout(q.network, q.target, q.source, relayMark, healthQuestion(name), q.core, 1500*time.Millisecond)
			if err == nil && q.core && response[3]&15 != 5 {
				err = errors.New("unexpected health response")
			}
			if err != nil {
				err = fmt.Errorf("DNS preflight %s %s: %w", q.network, q.target, err)
			}
			results <- probeResult{i, err}
		}(i, q)
	}
	ordered := make([]error, len(probes))
	for range probes {
		result := <-results
		ordered[result.index] = result.err
	}
	var report forwardingHealth
	for i, q := range probes {
		component := &report.dnsmasq
		if q.core { component = &report.core }
		component.checked++
		if ordered[i] != nil { component.failures = append(component.failures, ordered[i]) }
	}
	return report
}

func clearRelayConnections(p relayPlan) {
	for _, pr := range p.Profiles {
		if !pr.CaptureAll && len(pr.CaptureCIDRs) == 0 {
			continue
		}
		for _, family := range []string{"ipv4", "ipv6"} {
			for _, network := range []string{"tcp", "udp"} {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = exec.CommandContext(ctx, "conntrack", "-D", "-f", family, "-p", network, "--dport", "53", "--reply-port-src", fmt.Sprint(pr.Port)).Run()
				cancel()
			}
		}
	}
}

func nftScript(s string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(s)
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("nft: %s: %w", out, e)
	}
	return nil
}

const activeSet = "inet NexRouteTable direct_dns_active"

func disarm() { _ = nftScript("flush set " + activeSet + "\n") }
func arm() error {
	return nftScript("flush set " + activeSet + "\nadd element " + activeSet + " { tcp timeout 15s, udp timeout 15s }\n")
}
func redirectPlan(p relayPlan) string {
	var b bytes.Buffer
	fmt.Fprintln(&b, "flush chain inet NexRouteTable direct_dns_client\nflush chain inet NexRouteTable direct_dns_system\nflush chain inet NexRouteTable direct_dns_profiles")
	// Keep the dynamic protocol lookup in a separate rule: nft cannot infer
	// a concrete TCP/UDP header from an inet_proto set lookup in the same rule.
	for _, chain := range []string{"direct_dns_client", "direct_dns_system"} {
		fmt.Fprintf(&b, "add rule inet NexRouteTable %s meta l4proto != @direct_dns_active return\n", chain)
	}
	// Keep the destination address of router-local IPv6 UDP DNS. REDIRECT
	// otherwise may choose an address different from the UDP reply source.
	addRedirect := func(chain, selectors, proto string, port int, ipv6 bool) {
		if chain == "direct_dns_client" && ipv6 && proto == "udp" {
			fmt.Fprintf(&b, "add rule inet NexRouteTable %s%s meta nfproto ipv6 fib daddr . iif type local udp dport 53 counter dnat to :%d\n", chain, selectors, port)
		}
		fmt.Fprintf(&b, "add rule inet NexRouteTable %s%s %s dport 53 counter redirect to :%d\n", chain, selectors, proto, port)
	}
	var macs []string
	for _, pr := range p.Profiles {
		if pr.MAC != "" {
			macs = append(macs, pr.MAC)
		}
	}
	for _, pr := range p.Profiles {
		chain := "direct_dns_client"
		if pr.Inbound == systemInbound {
			chain = "direct_dns_system"
		}
		if pr.Inbound == systemInbound {
			fmt.Fprintf(&b, "add rule inet NexRouteTable direct_dns_profiles iifname != \"lo\" meta l4proto { tcp, udp } th dport %d drop\n", pr.Port)
		} else if pr.MAC != "" {
			fmt.Fprintf(&b, "add rule inet NexRouteTable direct_dns_profiles iifname != \"lo\" meta l4proto { tcp, udp } th dport %d ether saddr != %s drop\n", pr.Port, pr.MAC)
		} else if len(macs) > 0 {
			fmt.Fprintf(&b, "add rule inet NexRouteTable direct_dns_profiles iifname != \"lo\" meta l4proto { tcp, udp } th dport %d ether saddr { %s } drop\n", pr.Port, strings.Join(macs, ", "))
		}
		for _, proto := range []string{"tcp", "udp"} {
			mac := ""
			if pr.MAC != "" {
				mac = " ether saddr " + pr.MAC
			}
			if pr.CaptureAll {
				addRedirect(chain, mac, proto, pr.Port, p.IPv6)
				continue
			}
			for _, cidr := range pr.CaptureCIDRs {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					continue
				}
				family := "ip"
				if prefix.Addr().Is6() {
					if !p.IPv6 {
						continue
					}
					family = "ip6"
				}
				addRedirect(chain, fmt.Sprintf("%s %s saddr %s", mac, family, prefix), proto, pr.Port, p.IPv6 && family == "ip6")
			}
		}
	}
	return b.String()
}
func runIntegrated(planPath, pidPath string) (resultErr error) {
	captureActive := false
	// Keep bounded failure metadata independently of the worker PID and DNS
	// history. Startup retry failures must not erase the last runtime fail-open.
	defer func() {
		if resultErr != nil {
			if err := saveRelayFailure(filepath.Dir(pidPath), captureActive, resultErr); err != nil {
				relayLog(syslog.LOG_WARNING, "native DNS could not save failure diagnostics: %v", err)
			}
			relayLog(syslog.LOG_ERR, "native DNS worker failed: %v", resultErr)
		}
	}()
	b, e := os.ReadFile(planPath)
	if e != nil {
		return e
	}
	var p relayPlan
	if e = json.Unmarshal(b, &p); e != nil {
		return e
	}
	domainPlan := p
	if p.IPMatch != nil {
		domainPlan.Sets, domainPlan.CoreSets = map[string]string{}, map[string]string{}
		last := -1
		for i,r := range p.Rules { if r["__native_direct"]==true { last=i } }
		for i,r := range p.Rules {
			if i>last {break}
			for _,tag:=range stringsOf(r["rule_set"]){
				if path:=p.Sets[tag];path!=""{domainPlan.Sets[tag]=path}
				if path:=p.CoreSets[tag];path!=""{domainPlan.CoreSets[tag]=path}
			}
		}
	}
	pol, e := makePolicy(domainPlan)
	if e != nil {
		return e
	}
	if len(p.Profiles) < 2 || len(p.Profiles) > maxProfiles {
		return errors.New("invalid profile count")
	}
	pol.failures = make(chan error, 1)
	pol.requestFailures = make(chan error, 1)
	pol.diagnostics = newEventDiagnostics()
	if p.IPMatch != nil {
		client, stop := launchIPMatcher(planPath)
		pol.ipmatch = client
		defer stop()
		pol.native = newNativeBypass(p, nftScript)
	}
	historyPath := filepath.Join(filepath.Dir(pidPath), "dns-history.json")
	pol.history.restore(historyPath)
	// Keep TCP idle connections and UDP bursts from exhausting each other.
	tcpSlots := make(chan struct{}, 64)
	udpSlots := make(chan struct{}, 192)
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			c.Close()
		}
	}()
	for i, pr := range p.Profiles {
		if pr.Port != firstPort+i || pr.Backend != firstBackend+i {
			return errors.New("invalid profile ports")
		}
		if pr.MAC != "" {
			m, e := net.ParseMAC(pr.MAC)
			if e != nil || m.String() != pr.MAC {
				return errors.New("invalid profile MAC")
			}
		}
		host := "0.0.0.0"
		if p.IPv6 {
			host = "::"
		}
		addr, e := net.ResolveTCPAddr("tcp", net.JoinHostPort(host, fmt.Sprint(pr.Port)))
		if e != nil {
			return e
		}
		t, e := net.ListenTCP("tcp", addr)
		if e != nil {
			return e
		}
		closers = append(closers, t)
		prf := profile{Allowed: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, integrated: pol, relay: pr}
		go serveTCP(t, prf, relayMark, tcpSlots)
		u4, e := listenRelayUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: addr.Port})
		if e != nil {
			return e
		}
		closers = append(closers, u4)
		go serveUDP(u4, prf, relayMark, udpSlots)
		if p.IPv6 {
			u6, e := listenRelayUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: addr.Port})
			if e != nil {
				return e
			}
			closers = append(closers, u6)
			go serveUDP(u6, prf, relayMark, udpSlots)
		}
	}
	disarm()
	defer disarm()
	if e = nftScript(redirectPlan(p)); e != nil {
		return e
	}
	if report := inspectForwarding(p); report.err() != nil {
		logForwardingHealth("preflight", report)
		return fmt.Errorf("native DNS preflight failed: %s", report)
	}
	if pol.native != nil {
		pol.native.start()
		defer pol.native.stop()
	}
	if e = arm(); e != nil {
		return e
	}
	captureActive = true
	defer func() { disarm(); clearRelayConnections(p) }()
	relayLog(syslog.LOG_INFO, "Native Direct DNS preflight passed; scoped capture active")
	if e = atomicFile(pidPath, []byte(fmt.Sprint(os.Getpid())+"\n")); e != nil {
		return e
	}
	defer os.Remove(pidPath)
	pol.history.publish(historyPath)
	// Preserve completed exchanges on clean shutdown and on fail-open.
	defer pol.history.publish(historyPath)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go pol.diagnostics.run(ctx)
	go pol.diagnostics.watchCoreLog(ctx)
	go pol.runFallbackLogs(ctx)
	defer pol.flushFallbackLogs()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	historyTick := time.NewTicker(500 * time.Millisecond)
	defer historyTick.Stop()
	if len(pol.plan.CoreSets) > 0 {
		// Decompilation and file polling must never block the nft capture lease
		// or the DNS health-check loop.
		go pol.watchCoreSets(ctx, filepath.Join(filepath.Dir(planPath), "cache"))
	}
	var nextHealthCheck time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-pol.failures:
			return fmt.Errorf("native DNS listener failed; restoring original capture: %w", err)
		case err := <-pol.requestFailures:
			if time.Now().Before(nextHealthCheck) {
				continue
			}
			// A refused or timed-out individual query is not proof of a broken relay.
			// The existing preflight probes run concurrently and each is bounded
			// to 1.5 seconds, so even two checks fit within the capture lease.
			first, retry, confirmed := confirmForwardingHealth(func() forwardingHealth { return inspectForwarding(p) })
			if first.err() != nil {
				logForwardingHealth("first", first)
				logForwardingHealth("retry", retry)
			}
			if confirmed {
				return fmt.Errorf("native DNS forwarding health check failed; restoring original capture: first [%s]; retry [%s]", first, retry)
			}
			nextHealthCheck = time.Now().Add(5 * time.Second)
			if first.err() != nil {
				relayLog(syslog.LOG_WARNING, "native DNS health check inconclusive or recovered; first [%s]; retry [%s]; external DNS not checked: %v", first, retry, err)
			} else {
				relayLog(syslog.LOG_WARNING, "native DNS request failed; local forwarding health check passed [%s] (external DNS not checked): %v", first, err)
			}
		case <-tick.C:
			if pol.native != nil { pol.native.renew() }
			if e = arm(); e != nil {
				return e
			}
		case <-historyTick.C:
			if pol.native != nil { pol.native.checkGeneration() }
			pol.history.publishIfNeeded(historyPath)
		}
	}
}
func integratedMain(args []string) error {
	if len(args)==1 && args[0]=="ipmatch-version" { printlnProtocolVersion(); return nil }
	if len(args) == 7 && args[0] == "prepare" {
		period := time.Duration(0)
		if args[5] != "off" {
			period = duration(args[5])
		}
		return prepareIntegrated(args[1], args[2], args[3], args[4], period, args[6] == "1")
	}
	if len(args) == 3 && args[0] == "run" {
		return runIntegrated(args[1], args[2])
	}
	return errors.New("integrated prepare INPUT CORE PLAN CACHE INTERVAL IPV6 | integrated run PLAN PID")
}
