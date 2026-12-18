package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/syslog"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type diagnosticEvent struct {
	kind, network, tag string
	peer               netip.AddrPort
	port               int
}

type eventDiagnostics struct {
	events chan diagnosticEvent
}

func newEventDiagnostics() *eventDiagnostics {
	return &eventDiagnostics{events: make(chan diagnosticEvent, 8)}
}

func (d *eventDiagnostics) submit(e diagnosticEvent) {
	select {
	case d.events <- e:
	default: // never hold a relay slot waiting for diagnostics
	}
}

func (d *eventDiagnostics) observeDNS(profile relayProfile, network string, peer netip.AddrPort, msg, response []byte, err error) {
	kind := ""
	switch {
	case errors.Is(err, errDNSOverload):
		return // separately counted by admission; never probe external DNS for overload
	case errors.Is(err, errMalformedDNSPacket):
		kind = "malformed"
	case err != nil:
		kind = "forward_failure"
	case len(response) == 12 && len(msg) >= 12 && msg[2]&0x78 != 0 &&
		response[2]&0x80 != 0 && response[3]&15 == 4 && dnsOpcodeNotImplemented(msg) != nil:
		kind = "notimp"
	}
	if kind != "" {
		d.submit(diagnosticEvent{kind: kind, network: network, peer: peer, port: profile.Port})
	}
}

// Bound output in memory even if a command unexpectedly produces many rows.
type diagnosticBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *diagnosticBuffer) Write(p []byte) (int, error) {
	n := len(p)
	left := 64*1024 - b.data.Len()
	if n > left {
		b.overflow = true
		p = p[:left]
	}
	_, _ = b.data.Write(p)
	return n, nil
}

func diagnosticCommand(ctx context.Context, budget time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var out diagnosticBuffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if out.overflow {
		return "", errors.New("diagnostic output limit exceeded")
	}
	return out.data.String(), nil
}

// Parse only matching original and reply tuples. Never guess a destination
// when two different conntrack entries match the client's socket.
func conntrackDestination(output string, peer netip.AddrPort, port int) (string, string) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap().WithZone(""), peer.Port())
	var found netip.AddrPort
	for _, line := range strings.Split(output, "\n") {
		var src, dst, sport, dport []string
		for _, field := range strings.Fields(line) {
			key, value, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			switch key {
			case "src":
				src = append(src, value)
			case "dst":
				dst = append(dst, value)
			case "sport":
				sport = append(sport, value)
			case "dport":
				dport = append(dport, value)
			}
		}
		if len(src) != 2 || len(dst) != 2 || len(sport) != 2 || len(dport) != 2 {
			continue
		}
		s, err := netip.ParseAddr(src[0])
		r, rerr := netip.ParseAddr(dst[1])
		target, terr := netip.ParseAddr(dst[0])
		if err != nil || rerr != nil || terr != nil ||
			s.Unmap() != peer.Addr() || r.Unmap() != peer.Addr() ||
			sport[0] != strconv.Itoa(int(peer.Port())) || dport[0] != "53" ||
			sport[1] != strconv.Itoa(port) || dport[1] != sport[0] {
			continue
		}
		ap := netip.AddrPortFrom(target.Unmap(), 53)
		if found.IsValid() && found != ap {
			return "unknown", "ambiguous"
		}
		found = ap
	}
	if !found.IsValid() {
		return "unknown", "not_found"
	}
	return found.String(), "ok"
}

func originalDNSDestination(ctx context.Context, e diagnosticEvent) (string, string) {
	if _, err := exec.LookPath("conntrack"); err != nil {
		return "unknown", "unavailable"
	}
	family := "ipv4"
	src := e.peer.Addr().Unmap().WithZone("")
	if src.Is6() {
		family = "ipv6"
	}
	out, err := diagnosticCommand(ctx, 2*time.Second, "conntrack", "-L", "-f", family, "-p", e.network,
		"--orig-src", src.String(), "--sport", strconv.Itoa(int(e.peer.Port())),
		"--dport", "53", "--reply-port-src", strconv.Itoa(e.port))
	if err != nil {
		return "unknown", "failed"
	}
	return conntrackDestination(out, e.peer, e.port)
}

var coreLogPrefix = regexp.MustCompile(`\bsing-box\[[0-9]+\]:\s*`)

func coreDiagnosticEvent(line string) (diagnosticEvent, bool) {
	loc := coreLogPrefix.FindStringIndex(line)
	if loc == nil {
		return diagnosticEvent{}, false
	}
	body := line[loc[1]:]
	if !strings.HasPrefix(body, "ERROR[") {
		return diagnosticEvent{}, false
	}
	if i := strings.Index(body, "dns: server "); i >= 0 {
		tag, rest, ok := strings.Cut(body[i+len("dns: server "):], ": ")
		if ok && (strings.Contains(rest, "exchange failed") || strings.Contains(rest, "exchanges failed")) {
			// A tag is metadata only; never copy the query name or raw error.
			if len(tag) > 128 || strings.ContainsAny(tag, "\r\n\t") {
				tag = ""
			}
			return diagnosticEvent{kind: "core_dns_failure", tag: tag}, true
		}
	}
	if strings.Contains(body, "network is unreachable") || strings.Contains(body, "no route to host") {
		return diagnosticEvent{kind: "core_route_failure"}, true
	}
	return diagnosticEvent{}, false
}

// Follow the existing log stream, not packets. A dead logread must not
// affect the relay. Retry slowly and terminate the child on shutdown.
func (d *eventDiagnostics) watchCoreLog(ctx context.Context) {
	var nextNotice time.Time
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "logread", "-f", "-l", "1")
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			scanner := bufio.NewScanner(out)
			scanner.Buffer(make([]byte, 4096), 64*1024)
			for scanner.Scan() {
				if e, ok := coreDiagnosticEvent(scanner.Text()); ok {
					d.submit(e)
				}
			}
			// Scanner can stop on an oversized log line while logread is
			// still alive. Ensure the child is reaped before retrying.
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if ctx.Err() == nil && time.Now().After(nextNotice) {
			relayLog(syslog.LOG_WARNING, "network event: core log watcher interrupted; retrying")
			nextNotice = time.Now().Add(5 * time.Minute)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30*time.Second):
		}
	}
}

func defaultRouteState(ctx context.Context, family string) string {
	out, err := diagnosticCommand(ctx, 2*time.Second, "ip", family, "route", "show", "default")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "default ") {
			return "present"
		}
	}
	return "absent"
}

func (d *eventDiagnostics) run(ctx context.Context) {
	// All keys are fixed classes, never addresses or domain names.
	next := make(map[string]time.Time)
	allow := func(key string, interval time.Duration) bool {
		now := time.Now()
		if now.Before(next[key]) {
			return false
		}
		next[key] = now.Add(interval)
		return true
	}
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-d.events:
			if ctx.Err() != nil {
				return
			}
			if e.peer.IsValid() && allow("tuple_"+e.kind, 10*time.Second) {
				dst, status := originalDNSDestination(ctx, e)
				relayLog(syslog.LOG_INFO, "native DNS event: kind=%s profile=%d protocol=%s peer=%s original_dst=%s lookup=%s",
					e.kind, e.port, e.network, e.peer, dst, status)
			}
			if e.kind == "forward_failure" || e.kind == "core_dns_failure" || e.kind == "core_route_failure" {
				if allow("routes", 60*time.Second) {
					v4, v6 := defaultRouteState(ctx, "-4"), defaultRouteState(ctx, "-6")
					relayLog(syslog.LOG_INFO, "network event: trigger=%s main_default_ipv4=%s main_default_ipv6=%s", e.kind, v4, v6)
				}
			}
			// Resolution probes are diagnostic only. They never enter the
			// local forwarding lease/fail-open loop.
			if (e.kind == "core_dns_failure" || e.kind == "forward_failure") && allow("dns_probe", 60*time.Second) {
				library := "/usr/lib/nexroute"
				_, err := diagnosticCommand(ctx, 12*time.Second, "ucode", "-L", library, library+"/service/connection_quality.uc", "event-dns", e.tag)
				if err != nil && ctx.Err() == nil {
					relayLog(syslog.LOG_INFO, "network event: dns_probe=unavailable tag=%q", e.tag)
				}
			}
		}
	}
}
