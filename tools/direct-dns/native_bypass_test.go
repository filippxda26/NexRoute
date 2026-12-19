package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeBypassLeaseAndConflict(t *testing.T) {
	p:=ipTestPlan(ipTestSection("direct","direct",object{"domain_suffix":"example.test"}))
	var scripts []string
	n:=newNativeBypass(p,func(s string)error{scripts=append(scripts,s);return nil})
	n.start()
	profile:=relayProfile{Inbound:clientInbound,MAC:"02:00:00:00:00:12"}
	src:=netip.MustParseAddr("192.168.1.5")
	q:=query("example.test",28)
	answer:=ipTestReply(q,"2606:4700::1111")
	if !n.install(n.before(),profile,src,q,answer,"direct"){t.Fatal("valid cross-family lease rejected")}
	last:=scripts[len(scripts)-1]
	if !strings.Contains(last,"nexroute_rule_direct_dns_mac6 { 02:00:00:00:00:12 . 2606:4700::1111 timeout ") {t.Fatal(last)}
	_,ttl,_,e:=nativeAnswer(q,answer)
	if e!=nil||ttl>=60*time.Second||ttl<time.Second{t.Fatal("DNS TTL not clamped",ttl,e)}
	other:=query("other.test",28)
	n.observeFallback(profile,src,other,ipTestReply(other,"2606:4700::1111"))
	if len(n.leases)!=0 || n.install(n.before(),profile,src,q,ipTestReply(q,"2606:4700::1111"),"direct"){t.Fatal("conflicting core answer did not revoke lease")}
	// Conflict learned before the Direct query is also a barrier.
	n.observeFallback(profile,src,other,ipTestReply(other,"2606:4700::1001"))
	if n.install(n.before(),profile,src,q,ipTestReply(q,"2606:4700::1001"),"direct"){t.Fatal("previous real core answer ignored")}
	// A different client can receive its own lease.
	profile.MAC="02:00:00:00:00:13"
	src=netip.MustParseAddr("192.168.1.6")
	if !n.install(n.before(),profile,src,q,ipTestReply(q,"2606:4700::1111"),"direct"){t.Fatal("client isolation lost")}
	n.stop()
}

func TestNativeBypassTTLAndFailure(t *testing.T) {
	p:=ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"8.8.8.0/24","source_ip_cidr":"192.168.1.0/24"}))
	fail:=false
	n:=newNativeBypass(p,func(s string)error{if fail{return errors.New("nft failure")};return nil})
	n.start()
	profile:=relayProfile{Inbound:clientInbound,MAC:"02:00:00:00:00:12"}
	src:=netip.MustParseAddr("192.168.1.5")
	q:=query("example.test",1)
	r:=ipTestReply(q,"8.8.8.8")
	_,ttl,_,e:=nativeAnswer(q,r)
	if e!=nil||ttl!=60*time.Second{t.Fatal(ttl,e)}
	zero:=append([]byte(nil),r...)
	binary.BigEndian.PutUint32(zero[len(q)+6:len(q)+10],0)
	if n.install(n.before(),profile,src,q,zero,"direct"){t.Fatal("zero TTL installed")}
	if n.install(n.before(),profile,src,q,ipTestReply(q,"198.18.0.1"),"direct"){t.Fatal("FakeIP installed")}
	fail=true
	if n.install(n.before(),profile,src,q,r,"direct")||n.active{t.Fatal("failed transaction did not disable native gate")}
}

func TestNativeBypassProviderGeneration(t *testing.T) {
	p:=ipTestPlan(ipTestSection("direct","direct",object{"rule_set":"geo"}))
	path:=filepath.Join(t.TempDir(),"provider")
	if e:=os.WriteFile(path,[]byte("first"),0600);e!=nil{t.Fatal(e)}
	p.CoreSets=map[string]string{"geo":path}
	n:=newNativeBypass(p,func(string)error{return nil})
	n.start()
	old:=n.before()
	profile:=relayProfile{Inbound:systemInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	q:=query("example.test",1)
	if !n.install(old,profile,src,q,ipTestReply(q,"8.8.8.8"),"direct"){t.Fatal("lease rejected")}
	if e:=os.WriteFile(path,[]byte("changed size"),0600);e!=nil{t.Fatal(e)}
	n.checkGeneration()
	if len(n.leases)!=0||n.before()==old{t.Fatal("provider change did not invalidate leases")}
	if n.install(old,profile,src,q,ipTestReply(q,"8.8.8.8"),"direct"){t.Fatal("stale generation accepted")}
	if n.install(n.before(),profile,src,q,ipTestReply(q,"8.8.8.8"),"direct"){t.Fatal("provider change discarded outstanding cached-answer barrier")}
	if !n.install(n.before(),profile,src,q,ipTestReply(q,"8.8.4.4"),"direct"){t.Fatal("provider change blocked unrelated address")}
}


func TestNativeBypassOnlyOptedInSection(t *testing.T) {
	legacy:=ipTestSection("legacy","direct",object{"domain":"legacy.test"})
	legacy.Enabled=false
	legacy.DNS=[]object{{"domain":"legacy.test","action":"route","server":"dnsmasq-server"}}
	selected:=ipTestSection("selected","direct",object{"domain":"selected.test"})
	p:=ipTestPlan(legacy,selected)
	p.Rules=[]object{{"__native_direct":true,"domain":"legacy.test","action":"route","server":"dnsmasq-server"}}
	pol,e:=makePolicy(p)
	if e!=nil{t.Fatal(e)}
	n:=newNativeBypass(p,func(string)error{return nil})
	n.start()
	pol.native=n
	m:=ipTestMatcher(t,p)
	check:=func(r ipMatchRequest)ipMatchResult{r.Version=ipmatchProtocol;return m.decision(r)}
	profile:=relayProfile{Inbound:systemInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	for _,name:=range []string{"legacy.test","selected.test","unmatched.test"}{
		q:=query(name,1)
		ip:="8.8.4.4"
		if name=="selected.test"{ip="8.8.8.8"}
		resolve:=func(time.Duration)([]byte,error){return ipTestReply(q,ip),nil}
		fallback:=func()([]byte,error){return ipTestReply(q,"198.18.0.1"),nil}
		r,e:=pol.forwardWith(profile,"udp",src,q,resolve,fallback,check)
		if e!=nil{t.Fatal(e)}
		ips,e:=ipAnswerIPs(q,r)
		if e!=nil||len(ips)!=1{t.Fatal(ips,e)}
		want:=ip
		if name=="unmatched.test"{want="198.18.0.1"}
		if ips[0].String()!=want{t.Fatal(name,ips)}
		if name=="legacy.test"&&len(n.leases)!=0{t.Fatal("legacy DNS-only section changed transport")}
	}
	if len(n.leases)!=1{t.Fatal("unexpected leases",n.leases)}
	for _,l:=range n.leases{if !strings.Contains(l.set,"_selected_"){t.Fatal(l)}}
}


func TestNativeTransportRecoversWithoutReplayingLeases(t *testing.T) {
	p:=ipTestPlan(ipTestSection("direct","direct",object{"domain_suffix":"example.test"}))
	fail:=false
	var scripts []string
	n:=newNativeBypass(p,func(s string)error{scripts=append(scripts,s);if fail{return errors.New("temporary nft failure")};return nil})
	n.start()
	profile:=relayProfile{Inbound:systemInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	q:=query("example.test",1)
	gen:=n.before()
	if !n.install(gen,profile,src,q,ipTestReply(q,"185.73.193.68"),"direct"){t.Fatal("initial lease")}
	fail=true
	n.renew()
	if n.active||len(n.leases)!=0{t.Fatal("failed gate not disabled")}
	fail=false
	count:=len(scripts)
	n.renew()
	if n.active||len(scripts)!=count{t.Fatal("retry backoff ignored")}
	other:=query("other.test",1)
	n.observeFallback(profile,src,other,ipTestReply(other,"185.73.194.82"))
	n.retryAt=time.Now().Add(-time.Second)
	n.renew()
	if !n.active||len(n.leases)!=0||n.before()==gen{t.Fatal("recovery failed or replayed leases")}
	if n.install(gen,profile,src,q,ipTestReply(q,"185.73.195.117"),"direct"){t.Fatal("old generation accepted")}
	if n.install(n.before(),profile,src,q,ipTestReply(q,"185.73.194.82"),"direct"){t.Fatal("fallback during outage forgotten")}
	if !n.install(n.before(),profile,src,q,ipTestReply(q,"185.73.195.117"),"direct"){t.Fatal("fresh verified lease rejected")}
	n.stop()
	n.renew()
	if n.active{t.Fatal("stopped transport recovered")}
}

func TestNativeSharedIPSameSectionAndScope(t *testing.T) {
	p:=ipTestPlan(ipTestSection("direct","direct",object{"domain_suffix":"example.test"}),ipTestSection("different","direct",object{"domain_suffix":"other.test"}))
	n:=newNativeBypass(p,func(string)error{return nil})
	n.start()
	profile:=relayProfile{Inbound:systemInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	first:=query("www.example.test",1)
	if !n.install(n.before(),profile,src,first,ipTestReply(first,"185.73.193.68"),"direct"){t.Fatal("initial lease")}
	var originalExpiry time.Time
	for _,l:=range n.leases{originalExpiry=l.expires}
	second:=query("api.example.test",1)
	short:=ipTestReply(second,"185.73.193.68")
	binary.BigEndian.PutUint32(short[len(second)+6:len(second)+10],15)
	if !n.install(n.before(),profile,src,second,short,"direct"){t.Fatal("same-section address rejected")}
	if len(n.leases)!=1||len(n.conflicts)!=0{t.Fatal("shared address treated as conflict")}
	for _,l:=range n.leases{if l.expires.Before(originalExpiry){t.Fatal("existing lease shortened")}}
	_,ttl,_,err:=nativeAnswer(second,short)
	if err!=nil||ttl<=0||ttl>15*time.Second{t.Fatal("new reply TTL exceeds its own lifetime",ttl,err)}
	q:=query("other.test",1)
	if n.install(n.before(),profile,src,q,ipTestReply(q,"185.73.193.68"),"different")||len(n.leases)!=0{t.Fatal("different section did not revoke ambiguous lease")}
}


// A CNAME without a terminal address is a valid NODATA-style response,
// not an unknown address requiring a client-wide quarantine.
func testCNAMEOnlyReply(q []byte, withSOA bool) []byte {
	r:=append([]byte(nil),q...)
	r[2],r[3]=0x81,0x80
	binary.BigEndian.PutUint16(r[6:8],1)
	target:=[]byte{5,'a','l','i','a','s',4,'t','e','s','t',0}
	r=append(r,0xc0,0x0c,0,5,0,1,0,0,0,60,0,byte(len(target)))
	r=append(r,target...)
	if withSOA {
		binary.BigEndian.PutUint16(r[8:10],1)
		r=append(r,0xc0,0x0c,0,6,0,1,0,0,0,60,0,22,0,0)
		r=append(r,make([]byte,20)...)
	}
	return r
}
func TestNativeCNAMEOnlyFallbackDoesNotRevokeLeases(t *testing.T) {
	n:=newNativeBypass(ipTestPlan(ipTestSection("direct","direct",object{"domain_suffix":"example.test"})),func(string)error{return nil})
	n.start()
	profile:=relayProfile{Inbound:systemInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	q:=query("www.example.test",1)
	if !n.install(n.before(),profile,src,q,ipTestReply(q,"185.73.193.68"),"direct"){t.Fatal("initial lease")}
	other:=query("other.test",28)
	for _,soa:=range []bool{false,true}{
		reply:=testCNAMEOnlyReply(other,soa)
		if !ipCNAMEOnlyReply(other,reply){t.Fatal("valid CNAME-only reply rejected",soa)}
		if _,err:=ipAnswerIPs(other,reply);err==nil||err.Error()!="cname_only_nodata"{t.Fatal("unexpected Direct eligibility or diagnostic",err)}
		n.observeFallback(profile,src,other,reply)
		if len(n.leases)!=1||len(n.conflicts)!=0{t.Fatal("addressless answer poisoned client",soa)}
	}
	// A malformed positive reply must still fail closed.
	bad:=testCNAMEOnlyReply(other,false)
	bad=bad[:len(bad)-1]
	if ipCNAMEOnlyReply(other,bad){t.Fatal("truncated CNAME accepted")}
	n.observeFallback(profile,src,other,bad)
	if len(n.leases)!=0{t.Fatal("ambiguous response retained lease")}
	reason,detail:=n.installReasonDetail(n.before(),profile,src,q,ipTestReply(q,"185.73.194.82"),"direct")
	if reason!="transport_conflict"||!strings.Contains(detail,"kind=client_wildcard")||!strings.Contains(detail,"185.73.194.82"){t.Fatal(reason,detail)}
}

func TestNativeConflictDetailsForKnownAddressAndSection(t *testing.T) {
	n:=newNativeBypass(ipTestPlan(ipTestSection("one","direct",object{"domain_suffix":"example.test"}),ipTestSection("two","direct",object{"domain_suffix":"other.test"})),func(string)error{return nil})
	n.start()
	profile:=relayProfile{Inbound:systemInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	q:=query("www.example.test",1)
	other:=query("other.test",1)
	n.observeFallback(profile,src,other,ipTestReply(other,"185.73.193.68"))
	reason,detail:=n.installReasonDetail(n.before(),profile,src,q,ipTestReply(q,"185.73.193.68"),"one")
	if reason!="transport_conflict"||!strings.Contains(detail,"kind=address_quarantine")||!strings.Contains(detail,"185.73.193.68"){t.Fatal(reason,detail)}
	if !n.install(n.before(),profile,src,q,ipTestReply(q,"185.73.194.82"),"one"){t.Fatal("unrelated address blocked")}
	reason,detail=n.installReasonDetail(n.before(),profile,src,other,ipTestReply(other,"185.73.194.82"),"two")
	if reason!="transport_conflict"||!strings.Contains(detail,"kind=section_or_scope_conflict"){t.Fatal(reason,detail)}
}
