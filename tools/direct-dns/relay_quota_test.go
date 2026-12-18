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
