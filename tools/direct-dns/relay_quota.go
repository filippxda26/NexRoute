package main

import (
	"log/syslog"
	"net/netip"
	"sync"
	"sync/atomic"
)

const relayPeerLimit = 32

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

func (p *policy) noteOverload(network string) {
	var count uint64
	if network == "tcp" { count = p.quota.droppedTCP.Add(1) } else { count = p.quota.droppedUDP.Add(1) }
	if p.allowLocalDNSNotice("overload_" + network) {
		relayLog(syslog.LOG_WARNING, "native DNS overload: protocol=%s rejected_total=%d action=drop_or_close; no health check triggered", network, count)
	}
}

// A rejected request never consumes a resolver slot or schedules a health check.
func acquireRelaySlot(p *policy, slots chan struct{}, src netip.Addr, network string) bool {
	select {
	case slots <- struct{}{}:
	default:
		if p != nil { p.noteOverload(network) }
		return false
	}
	if p != nil && !p.quota.acquire(src) {
		<-slots
		p.noteOverload(network)
		return false
	}
	return true
}

func releaseRelaySlot(p *policy, slots chan struct{}, src netip.Addr) {
	if p != nil { p.quota.release(src) }
	<-slots
}
