package main

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestRelayIngressQuotaIsIndependentAcrossTransports(t *testing.T) {
	p:=&policy{requestFailures:make(chan error,1),failures:make(chan error,1)}
	tcp,udp:=make(chan struct{},64),make(chan struct{},192)
	peer:=netip.MustParseAddr("192.0.2.1")
	mapped:=netip.MustParseAddr("::ffff:192.0.2.1")
	other:=netip.MustParseAddr("192.0.2.2")
	for j:=0;j<relayPeerLimit;j++{if !acquireRelaySlot(p,udp,peer,"udp"){t.Fatal("premature UDP rejection")}}
	if acquireRelaySlot(p,udp,mapped,"udp"){t.Fatal("mapped peer exceeded quota")}
	if !acquireRelaySlot(p,tcp,mapped,"tcp"){t.Fatal("UDP blocked TCP")}
	if !acquireRelaySlot(p,udp,other,"udp"){t.Fatal("unrelated peer blocked")}
	releaseRelaySlot(p,udp,other,"udp")
	releaseRelaySlot(p,tcp,mapped,"tcp")
	for j:=0;j<relayPeerLimit;j++{releaseRelaySlot(p,udp,peer,"udp")}
	if len(p.quota.peers)!=0||len(p.tcpQuota.peers)!=0||len(tcp)!=0||len(udp)!=0{t.Fatal("leaked admission quota")}
	if len(p.requestFailures)!=0||len(p.failures)!=0{t.Fatal("overload signalled outage")}
}

func TestTransportQuotaIsIndependent(t *testing.T) {
	p:=&policy{}
	tcp,udp:=make(chan struct{},1),make(chan struct{},1)
	peer:=netip.MustParseAddr("192.0.2.1")
	if !acquireRelaySlot(p,tcp,peer,"tcp")||acquireRelaySlot(p,tcp,peer,"tcp"){t.Fatal("TCP capacity")}
	if !acquireRelaySlot(p,udp,peer,"udp"){t.Fatal("TCP blocked UDP")}
	releaseRelaySlot(p,tcp,peer,"tcp")
	releaseRelaySlot(p,udp,peer,"udp")
	if len(p.quota.peers)!=0||len(p.tcpQuota.peers)!=0{t.Fatal("leaked peer")}
}

func TestDNSPathQuotaIsolation(t *testing.T) {
	p,err:=makePolicy(relayPlan{Rules:[]object{{"__native_direct":true,"action":"route","server":"dnsmasq-server","domain":"direct.test"}}})
	if err!=nil{t.Fatal(err)}
	p.requestFailures=make(chan error,1)
	src:=netip.MustParseAddr("192.0.2.1")
	profile:=relayProfile{Inbound:clientInbound}
	for _,tc:=range []struct{blocked,other string;count int}{
		{"core.test","direct.test",relayCorePeer},{"direct.test","core.test",relayNativePeer},
	}{
		t.Run(tc.blocked,func(t *testing.T){
			entered:=make(chan struct{},tc.count)
			release:=make(chan struct{})
			var wg sync.WaitGroup
			defer func(){close(release);wg.Wait()}()
			for j:=0;j<tc.count;j++{
				wg.Add(1)
				go func(){
					defer wg.Done()
					msg:=query(tc.blocked,1)
					block:=func()([]byte,error){entered<-struct{}{};<-release;return ipTestReply(msg,"185.73.193.68"),nil}
					_,e:=p.forwardWith(profile,"udp",src,msg,func(time.Duration)([]byte,error){return block()},block,nil)
					if e!=nil{t.Error(e)}
				}()
			}
			for j:=0;j<tc.count;j++{select{case <-entered:case <-time.After(5*time.Second):t.Fatal("requests did not enter blocked path")}}
			msg:=query(tc.other,1)
			answer:=func()([]byte,error){return ipTestReply(msg,"185.73.194.82"),nil}
			if _,e:=p.forwardWith(profile,"udp",src,msg,func(time.Duration)([]byte,error){return answer()},answer,nil);e!=nil{t.Fatal("other path blocked",e)}
			msg=query(tc.blocked,1)
			never:=func()([]byte,error){t.Fatal("overloaded resolver invoked");return nil,nil}
			if _,e:=p.forwardWith(profile,"tcp",src,msg,func(time.Duration)([]byte,error){return never()},never,nil);!errors.Is(e,errDNSOverload){t.Fatal("expected path overload",e)}
			if len(p.requestFailures)!=0{t.Fatal("overload triggered health check")}
		})
	}
	if p.nativeRequests.tcp!=0||p.nativeRequests.udp!=0||p.coreRequests.tcp!=0||p.coreRequests.udp!=0||len(p.nativeRequests.peers)!=0||len(p.coreRequests.peers)!=0{t.Fatal("execution quota leaked")}
}

func TestIPMatchFallbackReleasesNativeQuota(t *testing.T){
	p,err:=makePolicy(ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"185.73.192.0/22"})))
	if err!=nil{t.Fatal(err)}
	src:=netip.MustParseAddr("192.0.2.1")
	msg:=query("example.test",1)
	profile:=relayProfile{Inbound:clientInbound}
	_,err=p.forwardWith(profile,"udp",src,msg,
		func(time.Duration)([]byte,error){if p.nativeRequests.udp!=1{t.Fatal("probe not admitted")};return ipTestReply(msg,"203.0.113.1"),nil},
		func()([]byte,error){if p.nativeRequests.udp!=0||p.coreRequests.udp!=1{t.Fatal("fallback retained native slot")};return ipTestReply(msg,"198.18.0.1"),nil},
		func(req ipMatchRequest)ipMatchResult{if req.Probe{return ipMatchResult{Probe:true}};return ipMatchResult{Reason:"no_match"}},
	)
	if err!=nil||p.nativeRequests.udp!=0||p.coreRequests.udp!=0||p.relayStats.fallbacks["udp_no_match"]!=1{t.Fatal("fallback accounting",err)}
}


func TestIPMatchProbeOverloadPreservesCoreEvaluation(t *testing.T) {
	p,err:=makePolicy(ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"185.73.192.0/22"})))
	if err!=nil{t.Fatal(err)}
	src:=netip.MustParseAddr("192.0.2.1")
	for i:=0;i<relayNativePeer;i++{if !p.acquirePath("native","udp",src){t.Fatal("premature native rejection")}}
	defer func(){for i:=0;i<relayNativePeer;i++{p.releasePath("native","udp",src)}}()
	msg:=query("example.test",1)
	got,err:=p.forwardWith(relayProfile{Inbound:clientInbound},"udp",src,msg,
		func(time.Duration)([]byte,error){t.Fatal("native resolver used despite full quota");return nil,nil},
		func()([]byte,error){return ipTestReply(msg,"198.18.0.1"),nil},
		func(ipMatchRequest)ipMatchResult{return ipMatchResult{Probe:true}},
	)
	if err!=nil||len(got)==0||p.relayStats.fallbacks["udp_native_overload"]!=1{t.Fatal("core fallback unavailable",err)}
}


func TestFallbackSummaryKeepsCountsAndLatestContext(t *testing.T) {
	p, err := makePolicy(ipTestPlan(
		ipTestSection("vpn", "connection", object{"domain": "example.test"}),
		ipTestSection("ru", "direct", object{"ip_cidr": "185.73.192.0/22"}),
	))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		p.noteFallback("udp", dnsHistoryEvent{Domain: "old.example.test", QType: 1, Rule: "vpn", Reason: "higher_priority_rule"}, "")
	}
	p.noteFallback("udp", dnsHistoryEvent{Domain: "latest.example.test", QType: 28, Rule: "vpn", Reason: "higher_priority_rule"}, "")
	p.noteFallback("tcp", dnsHistoryEvent{Domain: "www.example.test", QType: 1, Rule: "ru/geo", Reason: "transport_nft_error"}, "ru")
	p.noteFallback("udp", dnsHistoryEvent{Domain: "unmatched.example.test", QType: 1, Reason: "unsupported_dns_response"}, "")
	batches := p.relayStats.takeFallbackBatches()
	if len(batches) != 3 {
		t.Fatal("expected one record per protocol and reason", batches)
	}
	b := batches[0]
	if b.protocol != "tcp" || b.section != "ru" || b.action != "direct" || b.rule != "ru/geo" || b.delta != 1 {
		t.Fatal("verified section context lost", b)
	}
	b = batches[1]
	if b.protocol != "udp" || b.reason != "higher_priority_rule" || b.delta != 11 || b.total != 11 ||
		b.domain != "latest.example.test" || b.qtype != 28 || b.section != "vpn" || b.action != "connection" {
		t.Fatal("wrong aggregate or sample", b)
	}
	if batches[2].section != "" || batches[2].action != "" {
		t.Fatal("unmatched response claimed a section", batches[2])
	}
	if len(p.relayStats.takeFallbackBatches()) != 0 {
		t.Fatal("empty interval repeated old messages")
	}
	p.noteFallback("udp", dnsHistoryEvent{Domain: "next.example.test", Rule: "vpn", Reason: "higher_priority_rule"}, "")
	batches = p.relayStats.takeFallbackBatches()
	if len(batches) != 1 || batches[0].delta != 1 || batches[0].total != 12 {
		t.Fatal("cumulative counter reset", batches)
	}
}

func TestFallbackSummaryBoundsUnknownReasons(t *testing.T) {
	p := &policy{}
	for i := 0; i < 100; i++ {
		p.noteFallback("unexpected", dnsHistoryEvent{Reason: string(rune(i + 100)), Rule: "unknown"}, "")
	}
	batches := p.relayStats.takeFallbackBatches()
	if len(batches) != 1 || batches[0].protocol != "other" || batches[0].reason != "other" || batches[0].delta != 100 {
		t.Fatal("unbounded diagnostic keys", batches)
	}
}

func TestFallbackSummaryUsesRealIPMatchDecision(t *testing.T) {
	plan := ipTestPlan(
		ipTestSection("connection", "connection", object{"ip_cidr": "192.0.2.0/24"}),
		ipTestSection("direct", "direct", object{"ip_cidr": "185.73.192.0/22"}),
	)
	p, err := makePolicy(plan)
	if err != nil {
		t.Fatal(err)
	}
	m := ipTestMatcher(t, plan)
	msg := query("example.test", 1)
	src := netip.MustParseAddr("192.0.2.1")
	_, err = p.forwardWith(relayProfile{Inbound: clientInbound}, "udp", src, msg,
		func(time.Duration) ([]byte, error) { return ipTestReply(msg, "192.0.2.10"), nil },
		func() ([]byte, error) { return ipTestReply(msg, "198.18.0.1"), nil },
		func(req ipMatchRequest) ipMatchResult { req.Version = ipmatchProtocol; return m.decision(req) },
	)
	if err != nil {
		t.Fatal(err)
	}
	batches := p.relayStats.takeFallbackBatches()
	if len(batches) != 1 || batches[0].reason != "higher_priority_rule" ||
		batches[0].domain != "example.test" || batches[0].section != "connection" || batches[0].action != "connection" {
		t.Fatal("real matching context missing", batches)
	}
}


func TestNativeResolverQuotaReleasedBeforeFinalMatch(t *testing.T) {
	p,err:=makePolicy(ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"185.73.192.0/22"})))
	if err!=nil{t.Fatal(err)}
	src:=netip.MustParseAddr("192.0.2.1")
	msg:=query("example.test",1)
	_,err=p.forwardWith(relayProfile{Inbound:clientInbound},"udp",src,msg,
		func(time.Duration)([]byte,error){
			if p.nativeRequests.udp!=1{t.Fatal("resolver not charged")}
			return ipTestReply(msg,"185.73.193.68"),nil
		},
		func()([]byte,error){t.Fatal("unexpected fallback");return nil,nil},
		func(req ipMatchRequest)ipMatchResult{
			if req.Probe{return ipMatchResult{Probe:true}}
			if p.nativeRequests.udp!=0{t.Fatal("matching retained resolver quota")}
			return ipMatchResult{Direct:true,Section:"direct"}
		})
	if err!=nil{t.Fatal(err)}
	if timing:=p.relayStats.takeNativeTiming();timing.count!=1{t.Fatal("missing timing",timing)}
	if timing:=p.relayStats.takeNativeTiming();timing.count!=0{t.Fatal("timing did not reset",timing)}
}
