package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func ipTestReply(q []byte, values ...string) []byte {
	r:=append([]byte(nil),q...)
	r[2],r[3]=0x81,0x80
	binary.BigEndian.PutUint16(r[6:8],uint16(len(values)))
	for _,v:=range values{
		a:=netip.MustParseAddr(v)
		data:=a.AsSlice()
		r=append(r,0xc0,0x0c,0,byte(qtype(q)),0,1,0,0,0,60,0,byte(len(data)))
		r=append(r,data...)
	}
	return r
}
func ipTestSection(name,action string,rules ...object)ipMatchSection{
	return ipMatchSection{Name:name,Action:action,Enabled:action=="direct",Route:rules}
}
func ipTestPlan(sections ...ipMatchSection)relayPlan{
	return relayPlan{IPMatch:&ipMatchPlan{Version:ipmatchProtocol,LocalDomain:"home",Sections:sections}}
}
func ipTestRequest(name string,typ uint16,ips ...string)ipMatchRequest{
	q:=query(name,typ)
	r:=ipMatchRequest{Version:ipmatchProtocol,Profile:relayProfile{Inbound:clientInbound,MAC:"02:00:00:00:00:12"},Source:netip.MustParseAddr("192.168.1.5"),Query:q,Probe:len(ips)==0}
	if !r.Probe{r.Reply=ipTestReply(q,ips...)}
	return r
}
func ipTestMatcher(t testing.TB,p relayPlan)*ipMatcher{
	t.Helper()
	m,e:=newIPMatcher(p);if e!=nil{t.Fatal(e)}
	return m
}
func TestIPMatchCIDRAndPriority(t *testing.T){
	d:=ipTestSection("direct","direct",object{"ip_cidr":[]any{"192.0.2.0/24","2001:db8:1::/48"}})
	m:=ipTestMatcher(t,ipTestPlan(d))
	tests:=[]struct{name string; typ uint16; values []string; want bool}{
		{"ipv4",1,[]string{"192.0.2.8"},true},
		{"ipv6",28,[]string{"2001:db8:1::7"},true},
		{"all",1,[]string{"192.0.2.8","192.0.2.200"},true},
		{"none",1,[]string{"203.0.113.1"},false},
		{"mixed",1,[]string{"192.0.2.8","203.0.113.1"},false},
		{"fakeip",1,[]string{"198.18.0.5"},false},
	}
	for _,tt:=range tests{t.Run(tt.name,func(t *testing.T){
		req:=ipTestRequest("example.test",tt.typ,tt.values...)
		got:=m.decision(req)
		if got.Direct!=tt.want||len(got.IPs)!=len(tt.values){t.Fatalf("%+v",got)}
	})}
	if !m.decision(ipTestRequest("example.test",1)).Probe{t.Fatal("no IPv4 probe")}
	for _,action:=range []string{"block","connection","bypass"}{
		earlier:=ipTestSection("earlier",action,object{"ip_cidr":"192.0.2.0/25"})
		m=ipTestMatcher(t,ipTestPlan(earlier,d))
		if !m.decision(ipTestRequest("example.test",1)).Probe{t.Fatal("earlier IP-only rule should be checked after resolution")}
		if out:=m.decision(ipTestRequest("example.test",1,"192.0.2.8"));out.Direct||out.Reason!="higher_priority_rule"{t.Fatalf("%s: %+v",action,out)}
		if out:=m.decision(ipTestRequest("example.test",1,"192.0.2.200"));!out.Direct{t.Fatalf("%s: %+v",action,out)}
	}
	m=ipTestMatcher(t,ipTestPlan(ipTestSection("earlier","block",object{"port":443.0,"ip_cidr":"192.0.2.0/24"}),d))
	if m.decision(ipTestRequest("example.test",1)).Probe{t.Fatal("unknown port must stay in core")}
	m=ipTestMatcher(t,ipTestPlan(ipTestSection("one","direct",object{"ip_cidr":"192.0.2.0/25"}),ipTestSection("two","direct",object{"ip_cidr":"192.0.2.128/25"})))
	if out:=m.decision(ipTestRequest("example.test",1,"192.0.2.8","192.0.2.200"));out.Direct||out.Reason!="mixed_sections"{t.Fatal(out)}
}
func TestIPMatchDNSGuardsAndSource(t *testing.T){
	d:=ipTestSection("direct","direct",object{"ip_cidr":"0.0.0.0/0","source_ip_cidr":"192.168.1.0/24","source_mac_address":"02:00:00:00:00:12","inbound":"tproxy-in"})
	p:=ipTestPlan(d)
	p.IPMatch.Guard=[]object{{"domain":"static.example","action":"route","server":"hosts-server"},{"query_type":"HTTPS","action":"reject"}}
	m:=ipTestMatcher(t,p)
	for _,name:=range []string{"local","router.home","printer.local","static.example",healthName}{
		if m.decision(ipTestRequest(name,1)).Probe{t.Fatal("guard bypassed",name)}
	}
	req:=ipTestRequest("example.test",1,"192.0.2.1")
	if !m.decision(req).Direct{t.Fatal("scoped direct not matched")}
	req.Profile.MAC="02:00:00:00:00:13"
	if m.decision(req).Direct{t.Fatal("MAC widened")}
	req.Profile.MAC="02:00:00:00:00:12";req.Source=netip.MustParseAddr("192.168.2.5")
	if m.decision(req).Direct{t.Fatal("source widened")}
	req.Source=netip.MustParseAddr("192.168.1.5");req.Profile.Inbound=systemInbound
	if m.decision(req).Direct{t.Fatal("inbound widened")}
	if m.decision(ipTestRequest("example.test",1,"198.18.0.5")).Direct{t.Fatal("fakeip accepted")}
	dns:=ipMatchSection{Name:"custom-dns",Action:"dns",DNS:[]object{{"action":"route","server":"custom","domain_suffix":"example.test"}}}
	m=ipTestMatcher(t,ipTestPlan(dns,d))
	if m.decision(ipTestRequest("example.test",1)).Probe||m.decision(ipTestRequest("example.test",1,"192.0.2.1")).Direct{t.Fatal("DNS priority bypassed")}
}
func TestIPMatchCoreCacheAndLocalSets(t *testing.T){
	dir:=t.TempDir()
	path:=filepath.Join(dir,"core-cache")
	local:=filepath.Join(dir,"local.json")
	mixed:=ipTestSection("geoip","direct",object{"type":"logical","mode":"and","rules":[]any{
		object{"rule_set":"geo","inbound":"tproxy-in"},object{"source_mac_address":"02:00:00:00:00:12"},
	}})
	mixed.DNS=[]object{{"rule_set":"geo","rule_set_domain_only":true,"action":"route","server":"dnsmasq-server"}}
	p:=ipTestPlan(mixed,ipTestSection("local","direct",object{"rule_set":"local"}))
	p.CoreSets=map[string]string{"geo":path}
	p.Sets=map[string]string{"local":local}
	m:=ipTestMatcher(t,p)
	req:=ipTestRequest("example.test",1,"192.0.2.1")
	if m.decision(req).Direct{t.Fatal("missing cache accepted")}
	write:=func(path,s string){t.Helper();if e:=atomicFile(path,[]byte(s));e!=nil{t.Fatal(e)}}
	write(path,`{"version":5,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`)
	write(local,`{"version":3,"rules":[{"ip_cidr":"203.0.113.0/24"}]}`)
	m.refresh(context.Background(),dir)
	if out:=m.decision(req);!out.Direct||out.Rule!="geoip/geo"{t.Fatal(out)}
	if out:=m.decision(ipTestRequest("example.test",1,"203.0.113.1"));!out.Direct||out.Rule!="local/local"{t.Fatal(out)}
	write(path,`{"version":5,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}`)
	if m.decision(req).Direct{t.Fatal("stale inode accepted before refresh")}
	m.refresh(context.Background(),dir)
	if m.decision(req).Direct||!m.decision(ipTestRequest("example.test",1,"198.51.100.1")).Direct{t.Fatal("new generation not used")}
	write(path,`{"version":5,"rules":[{"type":"logical","mode":"and","rules":[{"ip_cidr":"192.0.2.0/24"}]}]}`)
	m.refresh(context.Background(),dir)
	if m.decision(req).Direct||m.decision(ipTestRequest("example.test",1,"203.0.113.1")).Direct{t.Fatal("unsupported earlier rule not a barrier")}
	if e:=os.Remove(path);e!=nil{t.Fatal(e)}
	m.refresh(context.Background(),dir)
	if m.decision(req).Direct{t.Fatal("removed cache accepted")}
}
func TestIPMatchMalformedResponse(t *testing.T){
	q:=query("example.test",1)
	good:=ipTestReply(q,"192.0.2.1")
	if _,e:=ipAnswerIPs(q,good);e!=nil{t.Fatal(e)}
	for _,change:=range []func([]byte){
		func(r []byte){r[0]++},
		func(r []byte){r[2]|=2},
		func(r []byte){r[3]|=3},
		func(r []byte){r[7]=2},
		func(r []byte){r[len(q)+1]=0xff},
		func(r []byte){r[len(q)+3]=5},
	}{
		r:=append([]byte(nil),good...);change(r)
		if _,e:=ipAnswerIPs(q,r);e==nil{t.Fatal("malformed response accepted")}
	}
	for i:=range good{if _,e:=ipAnswerIPs(q,good[:i]);e==nil{t.Fatalf("truncated at %d",i)}}
}
func TestIPMatchParallel(t *testing.T){
	m:=ipTestMatcher(t,ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"192.0.2.0/24"})))
	req:=ipTestRequest("example.test",1,"192.0.2.1")
	var wg sync.WaitGroup
	for i:=0;i<32;i++{wg.Add(1);go func(){defer wg.Done();for j:=0;j<100;j++{if !m.decision(req).Direct{t.Error("parallel match failed");return}}}()}
	wg.Wait()
}
func ipTestBackend(t testing.TB,address string)(string,*atomic.Int32){
	t.Helper()
	c,e:=net.ListenPacket("udp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	t.Cleanup(func(){c.Close()})
	count:=new(atomic.Int32)
	go func(){b:=make([]byte,65535);for{n,src,e:=c.ReadFrom(b);if e!=nil{return};count.Add(1);c.WriteTo(ipTestReply(b[:n],address),src)}}()
	return c.LocalAddr().String(),count
}
func TestIPMatchForwardWireAndFailure(t *testing.T){
	p:=ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"192.0.2.0/24"}))
	m:=ipTestMatcher(t,p)
	pol,e:=makePolicy(p);if e!=nil{t.Fatal(e)}
	real,realCount:=ipTestBackend(t,"192.0.2.8")
	core,coreCount:=ipTestBackend(t,"198.18.0.1")
	q:=query("example.test",1)
	profile:=relayProfile{Inbound:clientInbound}
	src:=netip.MustParseAddr("127.0.0.1")
	resolve:=func(timeout time.Duration)([]byte,error){return exchangeModeTimeout("udp",real,netip.Addr{},0,q,false,timeout)}
	fallback:=func()([]byte,error){return exchange("udp",core,netip.Addr{},0,q)}
	check:=func(r ipMatchRequest)ipMatchResult{r.Version=ipmatchProtocol;return m.decision(r)}
	resp,e:=pol.forwardWith(profile,"udp",src,q,resolve,fallback,check)
	if e!=nil||!bytes.Equal(resp,ipTestReply(q,"192.0.2.8"))||realCount.Load()!=1||coreCount.Load()!=0{t.Fatal("direct did not return real packet",e)}
	// Simulate a missing/crashed worker before the probe: the real resolver
	// must not be used, and the original question still reaches the core.
	unavailable:=func(ipMatchRequest)ipMatchResult{return ipMatchResult{Reason:"ipmatch_unavailable"}}
	resp,e=pol.forwardWith(profile,"udp",src,q,resolve,fallback,unavailable)
	if e!=nil||!bytes.Equal(resp,ipTestReply(q,"198.18.0.1"))||realCount.Load()!=1||coreCount.Load()!=1{t.Fatal("worker failure did not preserve fallback",e)}
	failedDNS:=func(time.Duration)([]byte,error){return nil,errors.New("timeout")}
	resp,e=pol.forwardWith(profile,"udp",src,q,failedDNS,fallback,check)
	if e!=nil||!bytes.Equal(resp,ipTestReply(q,"198.18.0.1"))||coreCount.Load()!=2{t.Fatal("resolver failure did not preserve fallback",e)}
	m=ipTestMatcher(t,ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"203.0.113.0/24"})))
	resp,e=pol.forwardWith(profile,"udp",src,q,resolve,fallback,check)
	if e!=nil||!bytes.Equal(resp,ipTestReply(q,"198.18.0.1"))||realCount.Load()!=2||coreCount.Load()!=3{t.Fatal("nonmatch did not preserve FakeIP",e)}
	pol.plan.IPMatch=nil
	resp,e=pol.forwardWith(profile,"udp",src,q,resolve,fallback,func(ipMatchRequest)ipMatchResult{t.Fatal("disabled matcher called");return ipMatchResult{}})
	if e!=nil||coreCount.Load()!=4||realCount.Load()!=2{t.Fatal("disabled path changed",e)}
	// Domain-only native Direct still follows its original marked resolver.
	pol.plan.Rules=[]object{{"__native_direct":true,"action":"route","server":"dnsmasq-server","domain":"example.test"}}
	pol.rules,_=compilePolicyRules(pol.plan,nil)
	resp,e=pol.forwardWith(profile,"udp",src,q,resolve,fallback,unavailable)
	if e!=nil||!bytes.Equal(resp,ipTestReply(q,"192.0.2.8"))||realCount.Load()!=3||coreCount.Load()!=4{t.Fatal("domain path changed",e)}
}
func TestIPMatchWorkerProcess(t *testing.T){
	if os.Getenv("NEXROUTE_TEST_IPMATCH_WORKER")!="1"{return}
	args:=os.Args
	if len(args)<3{os.Exit(2)}
	if e:=serveIPMatcher(args[len(args)-2],args[len(args)-1]);e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(2)}
	os.Exit(0)
}
func TestIPMatchIPCAndCrash(t *testing.T){
	dir:=t.TempDir()
	plan,socket:=filepath.Join(dir,"plan.json"),filepath.Join(dir,"ip.sock")
	p:=ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"192.0.2.0/24"}))
	b,e:=json.Marshal(p);if e!=nil{t.Fatal(e)}
	if e=os.WriteFile(plan,b,0600);e!=nil{t.Fatal(e)}
	exe,e:=os.Executable();if e!=nil{t.Fatal(e)}
	info,e:=os.Stat(exe);if e!=nil{t.Fatal(e)}
	cmd:=exec.Command(exe,"-test.run=^TestIPMatchWorkerProcess$","--",plan,socket)
	cmd.Env=append(os.Environ(),"NEXROUTE_TEST_IPMATCH_WORKER=1")
	cmd.Stderr=os.Stderr
	if e=cmd.Start();e!=nil{t.Fatal(e)}
	defer func(){cmd.Process.Kill();cmd.Wait()}()
	client:=&ipmatchClient{socket:socket,binaryPath:exe,binary:info}
	req:=ipTestRequest("example.test",1,"192.0.2.1")
	deadline:=time.Now().Add(5*time.Second)
	for !client.check(req).Direct&&time.Now().Before(deadline){time.Sleep(10*time.Millisecond)}
	if !client.check(req).Direct{t.Fatal("IPC failed")}
	if e=cmd.Process.Kill();e!=nil{t.Fatal(e)}
	cmd.Wait()
	if out:=client.check(req);out.Direct||out.Reason!="ipmatch_unavailable"{t.Fatal(out)}
	client.binaryPath=filepath.Join(dir,"removed")
	if out:=client.check(req);out.Direct||out.Reason!="ipmatch_unavailable"{t.Fatal(out)}
}
func TestIPMatchPreparePlan(t *testing.T){
	dir:=t.TempDir();input,core,plan:=filepath.Join(dir,"input"),filepath.Join(dir,"core"),filepath.Join(dir,"plan")
	p:=ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"192.0.2.0/24"}))
	cfg:=object{"dns":object{"rules":[]object{}},
		"route":object{"rules":[]object{},"rule_set":[]object{}},
		"inbounds":[]object{},"__native_ipmatch":p.IPMatch}
	if e:=jsonFile(input,cfg);e!=nil{t.Fatal(e)}
	if e:=prepareIntegrated(input,core,plan,filepath.Join(dir,"cache"),0,true);e!=nil{t.Fatal(e)}
	b,e:=os.ReadFile(plan);if e!=nil{t.Fatal(e)}
	var got relayPlan;if e=json.Unmarshal(b,&got);e!=nil{t.Fatal(e)}
	if got.IPMatch==nil||len(got.Profiles)!=2||!got.Profiles[0].CaptureAll||!got.Profiles[1].CaptureAll{t.Fatal(got)}
	c,e:=readObject(core);if e!=nil||c["__native_ipmatch"]!=nil{t.Fatal("internal plan leaked into core",e)}
}
func TestIPMatchPerSectionOptIn(t *testing.T) {
	off := ipTestSection("off","direct",object{"ip_cidr":"192.0.2.0/25"})
	off.Enabled = false
	on := ipTestSection("on","direct",object{"ip_cidr":"192.0.2.0/24"})
	if ipPlanHasCandidate(ipTestPlan(off).IPMatch) { t.Fatal("disabled Direct became candidate") }
	m := ipTestMatcher(t, ipTestPlan(off,on))
	if out:=m.decision(ipTestRequest("example.test",1,"192.0.2.10"));out.Direct { t.Fatal("disabled higher priority section became native",out) }
	if out:=m.decision(ipTestRequest("example.test",1,"192.0.2.150"));!out.Direct { t.Fatal("enabled section missed",out) }
	if out:=m.decision(ipTestRequest("example.test",1,"192.0.2.10","192.0.2.150"));out.Direct { t.Fatal("mixed disabled/enabled accepted",out) }
}
func TestIPMatchScopedCapture(t *testing.T) {
	route := object{"type":"logical","mode":"and","rules":[]any{
		object{"rule_set":"geo","inbound":"tproxy-in"},
		object{"source_ip_cidr":"192.168.10.0/24","source_mac_address":"02:00:00:00:00:12"},
	}}
	client := relayProfile{Inbound:clientInbound,MAC:"02:00:00:00:00:12"}
	other := relayProfile{Inbound:clientInbound,MAC:"02:00:00:00:00:13"}
	router := relayProfile{Inbound:systemInbound}
	applyIPMatchCapture(&client,route)
	applyIPMatchCapture(&other,route)
	applyIPMatchCapture(&router,route)
	if client.CaptureAll||len(client.CaptureCIDRs)!=1||client.CaptureCIDRs[0]!="192.168.10.0/24" { t.Fatal(client) }
	for _,p:=range []relayProfile{other,router} { if p.CaptureAll||len(p.CaptureCIDRs)!=0 { t.Fatal("capture widened",p) } }
}

func BenchmarkIPMatchIndex(b *testing.B){
	var values []string
	for i:=0;i<65536;i++{values=append(values,fmt.Sprintf("10.%d.%d.0/25",i/256,i%256))}
	x,e:=newIPIndex(values);if e!=nil{b.Fatal(e)}
	a:=netip.MustParseAddr("10.55.23.1")
	b.ReportAllocs();b.ResetTimer()
	for i:=0;i<b.N;i++{if !x.contains(a){b.Fatal("no match")}}
}
func BenchmarkIPMatchDecision(b *testing.B){
	m:=ipTestMatcher(b,ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"192.0.2.0/24"})))
	req:=ipTestRequest("example.test",1,"192.0.2.1","192.0.2.2")
	b.ReportAllocs();b.ResetTimer()
	for i:=0;i<b.N;i++{if !m.decision(req).Direct{b.Fatal("no match")}}
}
func BenchmarkIPMatchForward(b *testing.B){
	for _,enabled:=range []bool{false,true}{
		b.Run(fmt.Sprint(enabled),func(b *testing.B){
			p:=ipTestPlan(ipTestSection("direct","direct",object{"ip_cidr":"192.0.2.0/24"}))
			m:=ipTestMatcher(b,p)
			if !enabled{p.IPMatch=nil}
			pol,e:=makePolicy(p);if e!=nil{b.Fatal(e)}
			q:=query("example.test",1)
			profile:=relayProfile{Inbound:clientInbound}
			src:=netip.MustParseAddr("127.0.0.1")
			target,_:=ipTestBackend(b,"192.0.2.1")
			resolve:=func(timeout time.Duration)([]byte,error){return exchangeModeTimeout("udp",target,netip.Addr{},0,q,false,timeout)}
			fallback:=func()([]byte,error){return resolve(time.Second)}
			check:=func(r ipMatchRequest)ipMatchResult{r.Version=ipmatchProtocol;return m.decision(r)}
			b.ReportAllocs();b.ResetTimer()
			for i:=0;i<b.N;i++{if _,e:=pol.forwardWith(profile,"udp",src,q,resolve,fallback,check);e!=nil{b.Fatal(e)}}
		})
	}
}

func TestIPMatchDomainFullBypass(t *testing.T) {
	d := ipTestSection("domains", "direct", object{"domain_suffix": "example.test"})
	d.DNS = []object{{"domain_suffix": "example.test", "action": "route", "server": "dnsmasq-server"}}
	m := ipTestMatcher(t, ipTestPlan(d))
	if !m.decision(ipTestRequest("example.test", 1)).Probe { t.Fatal("domain-only plan not captured") }
	out := m.decision(ipTestRequest("example.test", 1, "8.8.8.8"))
	if !out.Direct || out.Section != "domains" { t.Fatal(out) }
	if m.decision(ipTestRequest("other.test", 1, "8.8.8.8")).Direct { t.Fatal("unmatched name accepted") }
	earlier := ipTestSection("block", "block", object{"ip_cidr": "8.8.8.0/24"})
	m = ipTestMatcher(t, ipTestPlan(earlier, d))
	if m.decision(ipTestRequest("example.test", 1, "8.8.8.8")).Direct { t.Fatal("earlier IP block bypassed") }
}

func TestIPMatchCNAMEChain(t *testing.T) {
	q:=query("example.test",1)
	r:=append([]byte(nil),q...)
	r[2],r[3]=0x81,0x80
	binary.BigEndian.PutUint16(r[6:8],2)
	alias:=[]byte{5,'a','l','i','a','s',4,'t','e','s','t',0}
	r=append(r,0xc0,0x0c,0,5,0,1,0,0,0,20,0,byte(len(alias)))
	r=append(r,alias...)
	r=append(r,alias...)
	r=append(r,0,1,0,1,0,0,0,60,0,4,8,8,8,8)
	ips,ttl,_,err:=nativeAnswer(q,r)
	if err!=nil||len(ips)!=1||ips[0].String()!="8.8.8.8"||ttl!=20*time.Second{t.Fatal(ips,ttl,err)}
	bad:=append([]byte(nil),r...)
	bad[len(q)+12+len(alias)+1]='x'
	if _,e:=ipAnswerIPs(q,bad);e==nil{t.Fatal("unrelated owner accepted")}
}


func TestIPMatchRetriesUnchangedFailedDecode(t *testing.T) {
	dir:=t.TempDir()
	path:=filepath.Join(dir,"provider.srs")
	helper:=filepath.Join(dir,"sing-box")
	if err:=os.WriteFile(path,[]byte("SRS-test"),0600);err!=nil{t.Fatal(err)}
	if err:=os.WriteFile(helper,[]byte("#!/bin/sh\nexit 1\n"),0700);err!=nil{t.Fatal(err)}
	t.Setenv("PATH",dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	p:=ipTestPlan(ipTestSection("direct","direct",object{"rule_set":"geo"}))
	p.CoreSets=map[string]string{"geo":path}
	m:=ipTestMatcher(t,p)
	refresh:=func(){m.refresh(context.Background(),dir)}
	req:=ipTestRequest("example.test",1,"185.73.193.68")
	refresh()
	failed:=m.sets.Load().sets["geo"]
	if failed.valid||failed.retryAt.IsZero()||m.decision(req).Direct{t.Fatal("failed provider accepted")}
	if err:=os.WriteFile(helper,[]byte("#!/bin/sh\nprintf '%s' '{\"version\":5,\"rules\":[{\"ip_cidr\":[\"185.73.192.0/22\"]}]}' > \"$4\"\n"),0700);err!=nil{t.Fatal(err)}
	refresh()
	if m.decision(req).Direct||!m.sets.Load().sets["geo"].retryAt.Equal(failed.retryAt){t.Fatal("retry backoff ignored")}
	failed.retryAt=time.Now().Add(-time.Second)
	m.sets.Store(&ipSetSnapshot{sets:map[string]ipSet{"geo":failed}})
	refresh()
	if !m.decision(req).Direct{t.Fatal("unchanged provider did not recover")}
}
