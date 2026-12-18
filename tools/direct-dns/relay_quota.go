package main

import (
	"errors"
	"log/syslog"
	"net/netip"
	"sync"
	"sync/atomic"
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
func (p *policy) noteFallback(network, reason string) {
	switch reason {
	case "unsupported_question","local_zone","reserved_or_static_dns","section_dns_rule","section_route_rule",
		"unknown_rule","no_ip_candidate","unsupported_dns_response","fakeip_answer","higher_priority_rule","no_match",
		"mixed_sections","generation_changed","ipmatch_unavailable","resolver_failed","native_overload","transport_inactive",
		"transport_section_unavailable","transport_invalid_answer","transport_short_ttl","transport_scope_unavailable",
		"transport_generation_changed","transport_nonpublic_address","transport_conflict","transport_lease_limit","transport_nft_error":
	default:
		reason="other"
	}
	key:=network+"_"+reason
	p.relayStats.mu.Lock()
	if p.relayStats.fallbacks==nil{p.relayStats.fallbacks=make(map[string]uint64)}
	p.relayStats.fallbacks[key]++
	count:=p.relayStats.fallbacks[key]
	p.relayStats.mu.Unlock()
	if p.allowLocalDNSNotice("fallback_"+key){
		relayLog(syslog.LOG_INFO,"native DNS fallback: protocol=%s reason=%s fallback_total=%d",network,reason,count)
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
