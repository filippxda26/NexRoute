package main

// Full Direct leases belong to a verified section and client. Install them
// before delivering the real DNS answer; on failure the original query goes
// to the core. The nft transport gate expires even after an unclean exit.
import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const transportGate = "inet NexRouteTable direct_transport_active"
const nativeLeaseLimit = 4096
const nativeTTLMax = 300
const nativeLeaseMargin = 4*time.Second
const nativeRecoveryInterval = 30*time.Second

var nativeSectionName = regexp.MustCompile("^[A-Za-z0-9_]{1,64}$")

type nativeLease struct {
	set, element, domain string
	scope nativeScope
	address netip.Addr
	expires time.Time
}

type nativeBypass struct {
	mu sync.Mutex
	script func(string) error
	sections map[string]bool
	sets []string
	paths map[string]os.FileInfo
	sourceCIDRs bool
	leases map[string]nativeLease
	conflicts map[string]time.Time
	generation uint64
	active bool
	running bool
	blocked bool // conflict tracking exceeded its safe memory bound
	retryAt time.Time
}

func newNativeBypass(p relayPlan, script func(string) error) *nativeBypass {
	n := &nativeBypass{script: script, sections: map[string]bool{}, paths: map[string]os.FileInfo{},
		leases: map[string]nativeLease{}, conflicts: map[string]time.Time{}, generation: 1}
	for _, s := range p.IPMatch.Sections {
		if s.Action != "direct" || !s.Enabled || !nativeSectionName.MatchString(s.Name) { continue }
		n.sections[s.Name] = true
		for _, suffix := range []string{"dns4","dns6","dns_mac4","dns_mac6","dns_srcmac4","dns_srcmac6","dns_sys4","dns_sys6"} {
			n.sets = append(n.sets, "nexroute_rule_"+s.Name+"_"+suffix)
		}
	}
	sort.Strings(n.sets)
	for _, path := range p.Sets { n.paths[path], _ = os.Stat(path) }
	for _, path := range p.CoreSets { n.paths[path], _ = os.Stat(path) }
	ipRuleObjects(p.IPMatch, func(o object) {
		if o["source_ip_cidr"] != nil { n.sourceCIDRs = true }
	})
	return n
}

func (n *nativeBypass) clearScript() string {
	var b strings.Builder
	fmt.Fprintf(&b,"flush set %s\n",transportGate)
	for _, set := range n.sets { fmt.Fprintf(&b,"flush set inet NexRouteTable %s\n",set) }
	return b.String()
}

func (n *nativeBypass) disableLocked(err error) {
	n.active = false
	n.generation++
	now := time.Now()
	n.pruneLocked(now)
	// Do not re-arm stale leases or forget outstanding conflicting answers.
	// Previously delivered answers can still live in client caches.
	for _, l := range n.leases { n.quarantine(l.scope,l.address,l.expires) }
	n.leases = map[string]nativeLease{}
	if len(n.conflicts)>nativeLeaseLimit { n.blocked=true }
	if n.blocked { n.conflicts=map[string]time.Time{} }
	n.retryAt=now.Add(nativeRecoveryInterval)
	if err != nil { log.Printf("native Direct transport disabled: recoverable=%t: %v", !n.blocked, err) }
	_ = n.script("flush set "+transportGate+"\n")
}

// Reset and arm atomically; old leases are never replayed after an nft error.
func (n *nativeBypass) armLocked() bool {
	if err := n.script(n.clearScript()+"add element "+transportGate+" { tcp timeout 15s, udp timeout 15s }\n"); err != nil {
		n.disableLocked(err); return false
	}
	n.generation++
	n.leases=map[string]nativeLease{}
	n.active=true
	n.retryAt=time.Time{}
	for path := range n.paths { n.paths[path],_ = os.Stat(path) }
	return true
}
func (n *nativeBypass) start() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.sets)==0 { return }
	n.running=true
	n.armLocked()
}

func (n *nativeBypass) stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.running = false
	n.active = false
	_ = n.script(n.clearScript())
}

func (n *nativeBypass) refreshLocked() bool {
	if !n.active { return false }
	changed := false
	for path, old := range n.paths {
		current, _ := os.Stat(path)
		if (old == nil) != (current == nil) || (old != nil && current != nil && !sameSetFile(old,current)) { changed = true }
		n.paths[path] = current
	}
	if changed {
		n.generation++
		// A provider change invalidates the verdict, not the DNS answer
		// already cached by the client. Retain its safety barrier.
		n.pruneLocked(time.Now())
		for _, l := range n.leases { n.quarantine(l.scope, l.address, l.expires) }
		if len(n.conflicts) > nativeLeaseLimit {
			n.blocked = true
			n.disableLocked(fmt.Errorf("too many conflicting addresses after rule-set change"))
			return false
		}
		n.leases = map[string]nativeLease{}
		if err := n.script(n.clearScript()+"add element "+transportGate+" { tcp timeout 15s, udp timeout 15s }\n"); err != nil {
			n.disableLocked(err); return false
		}
	}
	return true
}
func (n *nativeBypass) checkGeneration() {
	n.mu.Lock(); defer n.mu.Unlock()
	n.refreshLocked()
}
func (n *nativeBypass) before() uint64 {
	n.mu.Lock(); defer n.mu.Unlock()
	if !n.refreshLocked() { return 0 }
	return n.generation
}
func (n *nativeBypass) renew() {
	n.mu.Lock(); defer n.mu.Unlock()
	if !n.running || n.blocked { return }
	if !n.active {
		n.pruneLocked(time.Now())
		if !time.Now().Before(n.retryAt) && n.armLocked() {
			log.Printf("native Direct transport recovered; stale leases discarded")
		}
		return
	}
	if !n.refreshLocked() { return }
	if err:=n.script("flush set "+transportGate+"\nadd element "+transportGate+" { tcp timeout 15s, udp timeout 15s }\n"); err!=nil {
		n.disableLocked(err)
	}
}

func nativeMAC(s string) string {
	m, err := net.ParseMAC(s)
	if err != nil || len(m)!=6 || m[0]&1!=0 { return "" }
	return m.String()
}

// A DNS query may use IPv4 while asking for AAAA. When there are no source-IP
// restrictions, a known LAN MAC is a stable cross-family scope. If the
// neighbor cannot be determined unambiguously, retain source-IP scoping.
func nativeNeighbor(src netip.Addr) string {
	if !src.IsValid() || src.IsLoopback() { return "" }
	family := "-4"
	if src.Is6() { family="-6" }
	ctx,cancel:=context.WithTimeout(context.Background(),250*time.Millisecond)
	defer cancel()
	out,err:=exec.CommandContext(ctx,"ip",family,"neigh","show","to",src.String()).Output()
	if err!=nil { return "" }
	found,dev:="",""
	for _,line:=range strings.Split(string(out),"\n"){
		f:=strings.Fields(line)
		if len(f)<5 { continue }
		addr,e:=netip.ParseAddr(f[0]); if e!=nil || addr.Unmap()!=src { continue }
		m,d:="",""
		for i:=1;i+1<len(f);i++ {
			if f[i]=="lladdr" { m=nativeMAC(f[i+1]) }
			if f[i]=="dev" { d=f[i+1] }
		}
		if m=="" || d=="" || has(f,"FAILED") || has(f,"INCOMPLETE") { continue }
		if found!="" && (found!=m || dev!=d) { return "" }
		found,dev=m,d
	}
	return found
}

type nativeScope struct { mac string; src netip.Addr; system bool; macOnly bool }
func (n *nativeBypass) scope(profile relayProfile, src netip.Addr) nativeScope {
	src=src.Unmap().WithZone("")
	if profile.Inbound==systemInbound {
		// The output socket's source address need not be the DNS loopback IP.
		if n.sourceCIDRs { return nativeScope{} }
		return nativeScope{system:true}
	}
	if profile.Inbound!=clientInbound || !src.IsValid() || src.IsLoopback() { return nativeScope{} }
	mac:=nativeMAC(profile.MAC)
	if mac=="" { mac=nativeNeighbor(src) }
	return nativeScope{src:src,mac:mac,macOnly:mac!=""&&!n.sourceCIDRs}
}
func (s nativeScope) aliases() []string {
	if s.system { return []string{"system"} }
	if !s.src.IsValid(){return nil}
	keys:=[]string{"ip:"+s.src.String()}
	if s.mac!=""{keys=append(keys,"mac:"+s.mac)}
	return keys
}
func sameNativeClient(a,b nativeScope)bool{
	if a.system||b.system{return a.system&&b.system}
	return a.src.IsValid()&&b.src.IsValid()&&(a.src==b.src||a.mac!=""&&a.mac==b.mac)
}
func (s nativeScope) key(section string, address netip.Addr) (string,string) {
	family:="4"
	if address.Is6(){family="6"}
	prefix:="nexroute_rule_"+section+"_dns"
	if s.system { return prefix+"_sys"+family,address.String() }
	if s.macOnly { return prefix+"_mac"+family,s.mac+" . "+address.String() }
	if !s.src.IsValid() || s.src.BitLen()!=address.BitLen(){return "",""}
	if s.mac!="" { return prefix+"_srcmac"+family,s.mac+" . "+s.src.String()+" . "+address.String() }
	return prefix+family,s.src.String()+" . "+address.String()
}

// Reuse the strict DNS answer parser. Return the minimum TTL across every
// record and its byte positions. Clamp the delivered TTL to the installed
// kernel lease, never advertise a lifetime longer than the rule.
func nativeAnswer(query,reply []byte)([]netip.Addr,time.Duration,[]int,error){
	ips,err:=ipAnswerIPs(query,reply)
	if err!=nil{return nil,0,nil,err}
	_,off,err:=ipReadName(reply,12,true)
	if err!=nil{return nil,0,nil,err}
	off+=4
	ttl:=^uint32(0)
	var offsets []int
	for i:=0;i<int(ipU16(reply,6));i++{
		_,next,e:=ipReadName(reply,off,true)
		if e!=nil || next+10>len(reply){return nil,0,nil,fmt.Errorf("invalid answer TTL")}
		t:=binary.BigEndian.Uint32(reply[next+4:next+8])
		if t<ttl{ttl=t}
		offsets=append(offsets,next+4)
		off=next+10+int(ipU16(reply,next+8))
	}
	return ips,time.Duration(ttl)*time.Second,offsets,nil
}
func nativePublic(a netip.Addr) bool {
	return a.IsGlobalUnicast()&&!a.IsPrivate()&&!a.IsLoopback()&&!a.IsLinkLocalUnicast()&&
		!fakeIP4Prefix.Contains(a)&&!fakeIP6Prefix.Contains(a)
}
func nativeConflictKey(client string,a netip.Addr)string{return client+"|"+a.String()}
func (n *nativeBypass) pruneLocked(now time.Time) {
	for k,l:=range n.leases{if !l.expires.After(now){delete(n.leases,k)}}
	for k,t:=range n.conflicts{if !t.After(now){delete(n.conflicts,k)}}
}
func (n *nativeBypass) quarantine(scope nativeScope,a netip.Addr,until time.Time) {
	for _,client:=range scope.aliases(){
		k:=nativeConflictKey(client,a)
		if n.conflicts[k].Before(until){n.conflicts[k]=until}
	}
}

// Rebuild only touched sets in one atomic transaction. Each lease covers
// the longest still-valid answer independently verified for that tuple.
func (n *nativeBypass) commitLocked(touched map[string]bool) bool {
	now:=time.Now()
	var sets []string
	for set:=range touched{sets=append(sets,set)}
	sort.Strings(sets)
	var b strings.Builder
	for _,set:=range sets{
		fmt.Fprintf(&b,"flush set inet NexRouteTable %s\n",set)
		var entries []string
		for _,l:=range n.leases {
			if l.set!=set{continue}
			seconds:=int((l.expires.Sub(now)-nativeLeaseMargin)/time.Second)
			if seconds>0{entries=append(entries,fmt.Sprintf("%s timeout %ds",l.element,seconds))}
		}
		sort.Strings(entries)
		if len(entries)>0{fmt.Fprintf(&b,"add element inet NexRouteTable %s { %s }\n",set,strings.Join(entries,", "))}
	}
	if b.Len()==0{return true}
	if err:=n.script(b.String());err!=nil{n.disableLocked(err);return false}
	return true
}

func (n *nativeBypass) install(gen uint64,profile relayProfile,src netip.Addr,query,reply []byte,section string)bool{
	return n.installReason(gen,profile,src,query,reply,section)==""
}

// Empty reason means the real answer is backed by an installed lease.
func (n *nativeBypass) installReason(gen uint64,profile relayProfile,src netip.Addr,query,reply []byte,section string) string {
	reason, _ := n.installReasonDetail(gen, profile, src, query, reply, section)
	return reason
}

func (n *nativeBypass) installReasonDetail(gen uint64,profile relayProfile,src netip.Addr,query,reply []byte,section string)(string,string){
	if gen==0 {return "transport_inactive", ""}
	if !n.sections[section] {return "transport_section_unavailable", ""}
	answerAt:=time.Now()
	ips,ttl,offsets,err:=nativeAnswer(query,reply)
	if err!=nil{return "transport_invalid_answer", ""}
	if ttl<nativeLeaseMargin+3*time.Second{return "transport_short_ttl", ""}
	if ttl>nativeTTLMax*time.Second{ttl=nativeTTLMax*time.Second}
	scope:=n.scope(profile,src)
	domain,ok:=question(query)
	if !ok||len(scope.aliases())==0{return "transport_scope_unavailable", ""}
	n.mu.Lock();defer n.mu.Unlock()
	if !n.refreshLocked(){return "transport_inactive", ""}
	if gen!=n.generation{return "transport_generation_changed", ""}
	now:=time.Now()
	n.pruneLocked(now)
	touched:=map[string]bool{}
	var pending []nativeLease
	minExpires:=answerAt.Add(ttl)
	for _,a:=range ips{
		if !nativePublic(a){return "transport_nonpublic_address", ""}
		for _,client:=range scope.aliases(){
			if until := n.conflicts[nativeConflictKey(client,a)]; until.After(now) {
				return "transport_conflict", fmt.Sprintf("address=%s kind=address_quarantine remaining_ms=%d", a, until.Sub(now).Milliseconds())
			}
			if until := n.conflicts[client+"|*"]; until.After(now) {
				return "transport_conflict", fmt.Sprintf("address=%s kind=client_wildcard remaining_ms=%d", a, until.Sub(now).Milliseconds())
			}
		}
		set,element:=scope.key(section,a)
		if set==""{return "transport_scope_unavailable", ""}
		expires:=answerAt.Add(ttl)
		for _,old:=range n.leases{
			if !sameNativeClient(old.scope,scope)||old.address!=a{continue}
			if old.set!=set || old.element!=element{
				// Different scope or section: revoke and quarantine this tuple.
				// Multiple domains verified in the same section and scope are safe.
				n.quarantine(scope,a,now.Add(ttl))
				for k,l:=range n.leases{
					if sameNativeClient(l.scope,scope)&&l.address==a{
						n.quarantine(l.scope,a,l.expires)
						touched[l.set]=true;delete(n.leases,k)
					}
				}
				if len(n.conflicts)>nativeLeaseLimit {
					n.blocked=true
					n.disableLocked(fmt.Errorf("too many conflicting addresses"))
					return "transport_lease_limit", ""
				}
				if !n.commitLocked(touched){return "transport_nft_error", ""}
				return "transport_conflict", fmt.Sprintf("address=%s kind=section_or_scope_conflict old_set=%s requested_set=%s", a, old.set, set)
			}
			// A new reply must not shorten a still-cached earlier Direct answer.
			if old.expires.After(expires){expires=old.expires}
		}
		if expires.Sub(now)<nativeLeaseMargin+3*time.Second{return "transport_short_ttl", ""}
		if expires.Before(minExpires){minExpires=expires}
		pending=append(pending,nativeLease{set:set,element:element,scope:scope,domain:domain,address:a,expires:expires})
	}
	newKeys:=map[string]bool{}
	for _,l:=range pending{key:=l.set+"|"+l.element;if _,exists:=n.leases[key];!exists{newKeys[key]=true}}
	if len(n.leases)+len(newKeys)>nativeLeaseLimit || len(n.conflicts)>nativeLeaseLimit{return "transport_lease_limit", ""}
	previous:=map[string]nativeLease{}
	for _,l:=range pending{
		key:=l.set+"|"+l.element
		if old,exists:=n.leases[key];exists{previous[key]=old}
		n.leases[key]=l;touched[l.set]=true
	}
	if !n.commitLocked(touched){return "transport_nft_error", ""}
	remaining:=int((time.Until(minExpires)-nativeLeaseMargin)/time.Second)-1
	if remaining<1{
		for _,l:=range pending{delete(n.leases,l.set+"|"+l.element)}
		for key,old:=range previous{n.leases[key]=old}
		n.commitLocked(touched)
		return "transport_short_ttl", ""
	}
	for _,offset:=range offsets{
		if binary.BigEndian.Uint32(reply[offset:offset+4])>uint32(remaining){
			binary.BigEndian.PutUint32(reply[offset:offset+4],uint32(remaining))
		}
	}
	return "", ""
}

// Observe non-Direct real DNS answers even before a Direct lease exists.
// A client cannot inherit a learned exception for a conflicting destination.
// FakeIP cannot match the transport sets. For unsupported positive replies,
// revoke existing leases for that client rather than inventing a route.
func (n *nativeBypass) observeFallback(profile relayProfile,src netip.Addr,query,reply []byte){
	if qtype(query)!=1&&qtype(query)!=28{return}
	scope:=n.scope(profile,src)
	if len(scope.aliases())==0{return}
	answerAt:=time.Now()
	ips,ttl,offsets,err:=nativeAnswer(query,reply)
	if err != nil {
		if len(reply) < 12 || ipU16(reply,6) == 0 { return }
		// A validated CNAME chain ending in NODATA contains no destination
		// address. It must not revoke unrelated leases for this client.
		if ipCNAMEOnlyReply(query, reply) { return }
	}
	// A conflict must last as long as any of the unmodified core records.
	for _,offset:=range offsets{
		t:=time.Duration(binary.BigEndian.Uint32(reply[offset:offset+4]))*time.Second
		if t>ttl{ttl=t}
	}
	n.mu.Lock();defer n.mu.Unlock()
	if !n.running||n.blocked{return}
	// Track answers even during a recoverable outage: otherwise re-arming
	// could create a Direct exception for an address still cached via core.
	if n.active {n.refreshLocked()}
	if n.blocked{return}
	now:=time.Now()
	n.pruneLocked(now)
	touched:=map[string]bool{}
	if err!=nil{
		// Unknown positive answer: conservatively suspend new leases for
		// this client. Read bounded record TTLs when possible.
		ttl=nativeTTLMax*time.Second
		if _,off,e:=ipReadName(reply,12,true);e==nil&&off+4<=len(reply){
			off+=4
			for i:=0;i<int(ipU16(reply,6))&&i<128;i++{
				_,next,e:=ipReadName(reply,off,true)
				if e!=nil||next+10>len(reply){break}
				t:=time.Duration(binary.BigEndian.Uint32(reply[next+4:next+8]))*time.Second
				if t>ttl{ttl=t}
				off=next+10+int(ipU16(reply,next+8))
				if off>len(reply){break}
			}
		}
		for _,client:=range scope.aliases(){
			key:=client+"|*"
			until:=answerAt.Add(ttl)
			if n.conflicts[key].Before(until){n.conflicts[key]=until}
		}
	}
	for _,a:=range ips{if nativePublic(a){n.quarantine(scope,a,answerAt.Add(ttl))}}
	for k,l:=range n.leases{
		if !sameNativeClient(l.scope,scope){continue}
		matches:=err!=nil
		for _,a:=range ips{if a==l.address{matches=true}}
		if !matches{continue}
		touched[l.set]=true
		delete(n.leases,k)
		until:=answerAt.Add(ttl)
		if l.expires.After(until){until=l.expires}
		n.quarantine(l.scope,l.address,until)
		n.quarantine(scope,l.address,until)
	}
	if len(n.conflicts)>nativeLeaseLimit{n.blocked=true;n.disableLocked(fmt.Errorf("too many conflicting addresses"));return}
	n.commitLocked(touched)
}
