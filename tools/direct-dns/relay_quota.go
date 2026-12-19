package main

import (
	"context"
	"errors"
	"log/syslog"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const relayPeerLimit = 32

// The execution budgets add up to the previous transport and per-peer limits.
// TCP socket admission is separate from execution and cannot exhaust UDP.
const (
	relayNativeTCP = 16
	relayNativeUDP = 64
	relayNativePeer = 8
	relayCoreTCP = 48
	relayCoreUDP = 128
	relayCorePeer = 24
)

var errDNSOverload = errors.New("DNS execution capacity exhausted")

// The map contains only currently admitted peers, so its size is bounded by
// the sum of the transport slot capacities, not by the number of source IPs.
type relayQuota struct {
	mu sync.Mutex
	peers map[netip.Addr]int
	droppedTCP atomic.Uint64
	droppedUDP atomic.Uint64
}

func (q *relayQuota) acquire(src netip.Addr) bool {
	src = src.Unmap().WithZone("")
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.peers[src] >= relayPeerLimit { return false }
	if q.peers == nil { q.peers = make(map[netip.Addr]int) }
	q.peers[src]++
	return true
}

func (q *relayQuota) release(src netip.Addr) {
	src = src.Unmap().WithZone("")
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.peers[src] <= 1 { delete(q.peers, src) } else { q.peers[src]-- }
}

// Execution quota: one request, not one socket. Native and core have
// independent counts, including a peer budget shared across TCP and UDP.
type dnsPathQuota struct {
	mu sync.Mutex
	peers map[netip.Addr]int
	tcp, udp int
}

func (q *dnsPathQuota) acquire(src netip.Addr, network string, tcpLimit, udpLimit, peerLimit int) string {
	src=src.Unmap().WithZone("")
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.peers[src]>=peerLimit{return "peer_limit"}
	if (network=="tcp" && q.tcp>=tcpLimit)||(network!="tcp" && q.udp>=udpLimit){return "transport_limit"}
	if q.peers==nil{q.peers=make(map[netip.Addr]int)}
	q.peers[src]++
	if network=="tcp"{q.tcp++}else{q.udp++}
	return ""
}

func (q *dnsPathQuota) release(src netip.Addr, network string) {
	src=src.Unmap().WithZone("")
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.peers[src]<=1{delete(q.peers,src)}else{q.peers[src]--}
	if network=="tcp"{q.tcp--}else{q.udp--}
}

type dnsRelayStats struct {
	mu sync.Mutex
	overloads map[string]uint64
	fallbacks map[string]uint64
	fallbackPending map[string]dnsFallbackBatch
	nativeTiming dnsNativeTiming
}

func (p *policy) ingressQuota(network string) *relayQuota {
	if network=="tcp"{return &p.tcpQuota}
	return &p.quota
}

func (p *policy) noteOverloadAt(network,stage,reason string) {
	var count uint64
	if network=="tcp"{count=p.quota.droppedTCP.Add(1)}else{count=p.quota.droppedUDP.Add(1)}
	key:=network+"_"+stage+"_"+reason
	p.relayStats.mu.Lock()
	if p.relayStats.overloads==nil{p.relayStats.overloads=make(map[string]uint64)}
	p.relayStats.overloads[key]++
	stageCount:=p.relayStats.overloads[key]
	p.relayStats.mu.Unlock()
	if p.allowLocalDNSNotice("overload_"+key){
		action:="drop_or_close"
		if stage=="native"{action="fallback_or_servfail"}else if stage=="core"{action="servfail"}
		relayLog(syslog.LOG_WARNING,"native DNS overload: protocol=%s stage=%s reason=%s rejected_total=%d stage_rejected_total=%d action=%s; no health check triggered",network,stage,reason,count,stageCount,action)
	}
}

// A fixed reason vocabulary bounds statistics and rate-limit keys, even if an
// incompatible matcher returns arbitrary text.
const fallbackLogInterval = time.Minute

type dnsNativeTiming struct {
	count uint64
	total, longest time.Duration
}
func (s *dnsRelayStats) recordNativeTiming(elapsed time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nativeTiming.count++
	s.nativeTiming.total += elapsed
	if elapsed > s.nativeTiming.longest { s.nativeTiming.longest = elapsed }
}
func (s *dnsRelayStats) takeNativeTiming() dnsNativeTiming {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.nativeTiming
	s.nativeTiming = dnsNativeTiming{}
	return out
}

// A batch contains just one representative event (the latest), not an
// unbounded set of queried names or a copy of the full DNS history.
type dnsFallbackBatch struct {
	protocol, reason string
	domain, rule, section, action, detail string
	qtype uint16
	resolveMS int64
	resolutionAttempted bool
	total, delta uint64
}

func fallbackLogReason(reason string) string {
	switch reason {
	case "unsupported_question","local_zone","reserved_or_static_dns","section_dns_rule","section_route_rule",
		"unknown_rule","no_ip_candidate","unsupported_dns_response","fakeip_answer","higher_priority_rule","no_match",
		"mixed_sections","generation_changed","ipmatch_unavailable","resolver_failed","native_overload","transport_inactive",
		"transport_section_unavailable","transport_invalid_answer","transport_short_ttl","transport_scope_unavailable",
		"transport_generation_changed","transport_nonpublic_address","transport_conflict","transport_lease_limit","transport_nft_error":
		return reason
	default:
		return "other"
	}
}

func boundedFallbackText(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}

func (p *policy) noteFallback(network string, event dnsHistoryEvent, section string) {
	if network != "tcp" && network != "udp" {
		network = "other"
	}
	reason := fallbackLogReason(event.Reason)
	// For a rejected match the existing Rule field is the section ID;
	// for a verified match that failed installation, use its explicit Section.
	// An absent or unknown ID must not be reported as a matching section.
	if section == "" {
		section = event.Rule
	}
	var sectionID, action string
	if p.plan.IPMatch != nil && section != "" {
		for _, s := range p.plan.IPMatch.Sections {
			if s.Name == section {
				sectionID, action = s.Name, s.Action
				break
			}
		}
	}
	sample := dnsFallbackBatch{
		protocol: network, reason: reason,
		domain: boundedFallbackText(event.Domain, 253), qtype: event.QType,
		rule: boundedFallbackText(event.Rule, 256),
		section: boundedFallbackText(sectionID, 128),
		action: boundedFallbackText(action, 32),
		detail: boundedFallbackText(event.Detail, 256),
		resolveMS: event.ResolveMS,
		resolutionAttempted: event.ResolutionAttempted,
	}
	key := network + "_" + reason
	stats := &p.relayStats
	stats.mu.Lock()
	defer stats.mu.Unlock()
	if stats.fallbacks == nil {
		stats.fallbacks = make(map[string]uint64)
	}
	if stats.fallbackPending == nil {
		stats.fallbackPending = make(map[string]dnsFallbackBatch)
	}
	stats.fallbacks[key]++
	sample.total = stats.fallbacks[key]
	sample.delta = stats.fallbackPending[key].delta + 1
	stats.fallbackPending[key] = sample
}

// Drain only the current interval. Cumulative counters survive every drain;
// no logging or other I/O is performed while holding the statistics mutex.
func (s *dnsRelayStats) takeFallbackBatches() []dnsFallbackBatch {
	s.mu.Lock()
	pending := s.fallbackPending
	s.fallbackPending = nil
	s.mu.Unlock()
	keys := make([]string, 0, len(pending))
	for key := range pending {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	batches := make([]dnsFallbackBatch, 0, len(keys))
	for _, key := range keys {
		batches = append(batches, pending[key])
	}
	return batches
}

func (p *policy) flushFallbackLogs() {
	if timing := p.relayStats.takeNativeTiming(); timing.count > 0 {
		relayLog(syslog.LOG_INFO, "native DNS resolver summary: completed=%d mean_slot_ms=%d max_slot_ms=%d", timing.count, (timing.total/time.Duration(timing.count)).Milliseconds(), timing.longest.Milliseconds())
	}
	for _, b := range p.relayStats.takeFallbackBatches() {
		relayLog(syslog.LOG_INFO, "native DNS fallback summary: protocol=%s reason=%s fallback_delta=%d fallback_total=%d sample_domain=%q sample_qtype=%d sample_section=%q sample_section_action=%q sample_rule=%q sample_detail=%q sample_resolution_attempted=%t sample_resolve_ms=%d path=core",
			b.protocol, b.reason, b.delta, b.total, b.domain, b.qtype, b.section, b.action, b.rule, b.detail, b.resolutionAttempted, b.resolveMS)
	}
}

// A separate worker avoids blocking DNS execution or nft gate renewal on
// log I/O. Empty intervals emit nothing.
func (p *policy) runFallbackLogs(ctx context.Context) {
	tick := time.NewTicker(fallbackLogInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.flushFallbackLogs()
		}
	}
}

func (p *policy) acquirePath(path, network string, src netip.Addr) bool {
	var reason string
	if path=="native"{reason=p.nativeRequests.acquire(src,network,relayNativeTCP,relayNativeUDP,relayNativePeer)}else{reason=p.coreRequests.acquire(src,network,relayCoreTCP,relayCoreUDP,relayCorePeer)}
	if reason!=""{p.noteOverloadAt(network,path,reason);return false}
	return true
}
func (p *policy) releasePath(path,network string,src netip.Addr) {
	if path=="native"{p.nativeRequests.release(src,network)}else{p.coreRequests.release(src,network)}
}

// Bounded admission before inspecting a packet or reading a TCP frame.
// Long-lived TCP sockets have their own quota, independent of UDP requests.
func acquireRelaySlot(p *policy, slots chan struct{}, src netip.Addr, network string) bool {
	select {
	case slots <- struct{}{}:
	default:
		if p != nil { p.noteOverloadAt(network,"ingress","transport_limit") }
		return false
	}
	if p != nil && !p.ingressQuota(network).acquire(src) {
		<-slots
		p.noteOverloadAt(network,"ingress","peer_limit")
		return false
	}
	return true
}

func releaseRelaySlot(p *policy, slots chan struct{}, src netip.Addr, network string) {
	if p != nil { p.ingressQuota(network).release(src) }
	<-slots
}
