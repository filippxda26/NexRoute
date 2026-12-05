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
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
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
	RefreshSeconds int64
}
type policy struct {
	plan  relayPlan
	rules []compiledRule
	failures chan error
	requestFailures chan error
	history dnsHistory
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
func loadSnapshot(path string) (domains, error) { var d domains; e := appendSet(&d, path); return d, e }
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
func downloadSet(ctx context.Context, url string, mark int) ([]byte, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	if mark != 0 {
		d.Control = socketControl(mark, false)
	}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 4 || r.URL.Scheme != "https" {
			return errors.New("unsafe rule-set redirect")
		}
		return nil
	}}
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return nil, e
	}
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return nil, errors.New("unsupported rule-set URL")
	}
	r, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, maxSetSize+1))
	if e == nil && len(b) > maxSetSize {
		e = errors.New("rule-set too large")
	}
	return b, e
}

var fetchRuleSet = downloadSet

func snapshot(ctx context.Context, cache string, rs object, period time.Duration) (string, error) {
	kind := str(rs["type"])
	var b []byte
	var e error
	var index string
	var old string
	if kind == "remote" {
		hc, _ := rs["http_client"].(map[string]any)
		if d := str(hc["detour"]); d != "" && d != "direct-out" {
			return "", errors.New("configured download detour is not supported by pre-router")
		}
		url := str(rs["url"])
		index = filepath.Join(cache, "url-"+hash([]byte(url))+".ref")
		if data, err := os.ReadFile(index); err == nil {
			old = strings.TrimSpace(string(data))
			if !strings.HasPrefix(old, cache+string(os.PathSeparator)) {
				old = ""
			}
			if st, err := os.Stat(index); err == nil && old != "" && (period == 0 || time.Since(st.ModTime()) < period) {
				if _, err = loadSnapshot(old); err == nil {
					return old, nil
				}
			}
		}
		b, e = fetchRuleSet(ctx, url, relayMark)
	} else if kind == "local" {
		p := str(rs["path"])
		if !filepath.IsAbs(p) {
			return "", errors.New("relative rule-set path")
		}
		f, err := os.Open(p)
		if err != nil {
			return "", err
		}
		b, e = io.ReadAll(io.LimitReader(f, maxSetSize+1))
		f.Close()
	} else {
		return "", errors.New("unsupported rule-set type")
	}
	if e == nil && len(b) > maxSetSize {
		e = errors.New("rule-set too large")
	}
	if e == nil && !json.Valid(b) {
		f, err := os.CreateTemp(cache, "source-*.srs")
		if err != nil {
			return "", err
		}
		path := f.Name()
		defer os.Remove(path)
		defer os.Remove(path + ".json")
		_, e = f.Write(b)
		f.Close()
		if e == nil {
			cmd := exec.CommandContext(ctx, "sing-box", "rule-set", "decompile", "-o", path+".json", path)
			if out, err := cmd.CombinedOutput(); err != nil {
				e = fmt.Errorf("SRS decompile: %s: %w", out, err)
			} else {
				b, e = os.ReadFile(path + ".json")
			}
		}
	}
	if e == nil && len(b) > maxSetSize {
		e = errors.New("decoded rule-set too large")
	}
	if e == nil {
		path := filepath.Join(cache, "set-"+hash(b)+".json")
		if e = atomicFile(path, b); e == nil {
			_, e = loadSnapshot(path)
			if e == nil {
				if index != "" {
					e = atomicFile(index, []byte(path))
				}
				if e == nil {
					return path, nil
				}
			}
		}
	}
	if old != "" {
		if _, err := loadSnapshot(old); err == nil {
			log.Printf("keeping previous rule-set snapshot: %v", e)
			return old, nil
		}
	}
	return "", e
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
	out := &policy{plan: p}
	for _, o := range p.Rules {
		r, e := ruleMatcher(o)
		c := compiledRule{raw: o, matcher: r, valid: e == nil}
		for _, tag := range stringsOf(o["rule_set"]) {
			path := p.Sets[tag]
			if path == "" {
				c.sets = append(c.sets, "")
				continue
			}
			d, e := loadSnapshot(path)
			if e != nil {
				return nil, e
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
		out.rules = append(out.rules, c)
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
	p := relayPlan{Rules: rules, Sets: map[string]string{}, IPv6: ipv6}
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
		if str(rs["type"]) == "remote" && period > 0 {
			p.RefreshSeconds = int64(min(period, time.Hour) / time.Second)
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
func (p *policy) forward(profile relayProfile, network string, src netip.Addr, msg []byte) (response []byte, err error) {
	defer func() {
		if err != nil {
			p.reportRequestFailure(fmt.Errorf("profile %d %s: %w", profile.Port, network, err))
		}
	}()
	if p.direct(msg, src, profile) {
		started := time.Now()
		response, err = exchange(network, "127.0.0.1:53", netip.Addr{}, relayMark, msg)
		if err == nil {
			p.history.record(profile, network, src, msg, response, started)
		}
		return response, err
	}
	src = src.Unmap()
	host := "127.0.0.1"
	if src.Is6() {
		host = "::1"
		if src.IsLinkLocalUnicast() {
			src = src.WithZone("lo")
		} else {
			src = src.WithZone("")
		}
	}
	return exchangeMode(network, net.JoinHostPort(host, fmt.Sprint(profile.Backend)), src, relayMark, msg, true)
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
	results := make(chan error, len(probes))
	for _, q := range probes {
		go func(q probe) {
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
			results <- err
		}(q)
	}
	var first error
	for range probes {
		if err := <-results; err != nil && first == nil {
			first = err
		}
	}
	return first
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
func runIntegrated(planPath, pidPath string) error {
	b, e := os.ReadFile(planPath)
	if e != nil {
		return e
	}
	var p relayPlan
	if e = json.Unmarshal(b, &p); e != nil {
		return e
	}
	pol, e := makePolicy(p)
	if e != nil {
		return e
	}
	if len(p.Profiles) < 2 || len(p.Profiles) > maxProfiles {
		return errors.New("invalid profile count")
	}
	pol.failures = make(chan error, 1)
	pol.requestFailures = make(chan error, 1)
	historyPath := filepath.Join(filepath.Dir(pidPath), "dns-history.json")
	pol.history.restore(historyPath)
	slots := make(chan struct{}, 256)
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
		go serveTCP(t, prf, relayMark, slots)
		u4, e := listenRelayUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: addr.Port})
		if e != nil {
			return e
		}
		closers = append(closers, u4)
		go serveUDP(u4, prf, relayMark, slots)
		if p.IPv6 {
			u6, e := listenRelayUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: addr.Port})
			if e != nil {
				return e
			}
			closers = append(closers, u6)
			go serveUDP(u6, prf, relayMark, slots)
		}
	}
	disarm()
	defer disarm()
	if e = nftScript(redirectPlan(p)); e != nil {
		return e
	}
	if e = checkForwarding(p); e != nil {
		return e
	}
	if e = arm(); e != nil {
		return e
	}
	defer func() { disarm(); clearRelayConnections(p) }()
	log.Print("Native Direct DNS preflight passed; scoped capture active")
	if e = atomicFile(pidPath, []byte(fmt.Sprint(os.Getpid())+"\n")); e != nil {
		return e
	}
	defer os.Remove(pidPath)
	pol.history.publish(historyPath)
	// Preserve completed exchanges on clean shutdown and on fail-open.
	defer pol.history.publish(historyPath)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var refresh <-chan time.Time
	if p.RefreshSeconds > 0 {
		t := time.NewTicker(time.Duration(p.RefreshSeconds) * time.Second)
		defer t.Stop()
		refresh = t.C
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
			if failure := confirmForwardingFailure(func() error { return checkForwarding(p) }); failure != nil {
				return fmt.Errorf("native DNS forwarding health check failed; restoring original capture: %w", failure)
			}
			nextHealthCheck = time.Now().Add(5 * time.Second)
			log.Printf("native DNS request failed; forwarding health check passed: %v", err)
		case <-tick.C:
			if e = arm(); e != nil {
				return e
			}
			pol.history.publish(historyPath)
		case <-refresh:
			cmd := exec.Command("/etc/init.d/nexroute", "reload", "on_config_change")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if e = cmd.Start(); e == nil {
				go cmd.Wait()
			} else {
				log.Printf("refresh: %v", e)
			}
		}
	}
}
func integratedMain(args []string) error {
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
