package main

// Optional IP matcher. Only the separately packaged worker evaluates IP rules.
// The relay keeps ownership of DNS sockets, source identity and core fallback.
import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const ipmatchBinary = "/usr/bin/nexroute-direct-dns-ipmatch"
const ipmatchProtocol = 3
func printlnProtocolVersion(){fmt.Println(ipmatchProtocol)}
const maxIPMatchMessage = 256 << 10
const maxIPPrefixes = 500000

type ipMatchPlan struct {
	Version int
	LocalDomain string
	DNSStrategy string
	Guard []object
	Sections []ipMatchSection
}
type ipMatchSection struct {
	Name, Action string
	Enabled bool
	DNS, Route []object
}
type ipMatchRequest struct {
	Version int
	Probe bool
	Profile relayProfile
	Source netip.Addr
	Query, Reply []byte
}
type ipMatchResult struct {
	Version int
	Probe, Direct bool
	Rule, Reason string
	Detail string `json:",omitempty"`
	Section string
	IPs []string
	MatchUS int64
}

// Disjoint, sorted prefixes permit logarithmic lookup without allocations.
type ipIndex struct { v4, v6 []netip.Prefix }
func newIPIndex(values []string) (*ipIndex, error) {
	x := new(ipIndex)
	for _, s := range values {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, e := netip.ParseAddr(s)
			if e != nil || a.Zone() != "" { return nil, fmt.Errorf("invalid CIDR %q", s) }
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() { return nil, errors.New("mapped prefix") }
		p = p.Masked()
		if p.Addr().Is4() { x.v4 = append(x.v4, p) } else { x.v6 = append(x.v6, p) }
		if len(x.v4)+len(x.v6) > maxIPPrefixes { return nil, errors.New("prefix limit") }
	}
	x.v4, x.v6 = compactIPPrefixes(x.v4), compactIPPrefixes(x.v6)
	return x, nil
}
func compactIPPrefixes(p []netip.Prefix) []netip.Prefix {
	sort.Slice(p, func(i,j int) bool {
		c := p[i].Addr().Compare(p[j].Addr())
		if c == 0 { return p[i].Bits() < p[j].Bits() }
		return c < 0
	})
	out := p[:0]
	for _, v := range p {
		if len(out)==0 || !out[len(out)-1].Contains(v.Addr()) { out=append(out,v) }
	}
	return out
}
func (x *ipIndex) contains(a netip.Addr) bool {
	if x==nil || !a.IsValid() || a.Is4In6() { return false }
	p:=x.v6
	if a.Is4() { p=x.v4 }
	i:=sort.Search(len(p),func(i int)bool{return p[i].Addr().Compare(a)>0})
	return i>0 && p[i-1].Contains(a)
}
func (x *ipIndex) nonempty() bool { return x!=nil && len(x.v4)+len(x.v6)>0 }
func (x *ipIndex) size() int { if x==nil{return 0}; return cap(x.v4)+cap(x.v6) }

type ipSet struct {
	info os.FileInfo
	path string
	domain rule
	index *ipIndex
	valid bool
	retryAt time.Time
}
func strictStrings(v any) ([]string, bool) {
	a:=array(v)
	if len(a)==0 { return nil,false }
	out:=make([]string,0,len(a))
	for _, v:=range a { s,ok:=v.(string); if !ok||s==""{return nil,false};out=append(out,s) }
	return out,true
}
// Support flat domain-only and IP-only branches, never logical, inverted,
// port-dependent or mixed-field branches. The core owns downloads/decompilation.
func parseIPSet(data []byte) (rule,*ipIndex,error) {
	var o object
	bad:=errors.New("unsupported rule set")
	if json.Unmarshal(data,&o)!=nil || len(o)!=2 { return rule{},nil,bad }
	v,ok:=o["version"].(float64)
	rs,ok2:=o["rules"].([]any)
	if !ok||v<1||v>5||v!=float64(int(v))||!ok2||len(rs)==0 { return rule{},nil,bad }
	d:=rule{Action:"direct"}
	var cidrs []string
	for _, item:=range rs {
		r,ok:=item.(map[string]any)
		if !ok||len(r)==0{return rule{},nil,bad}
		if ip,found:=r["ip_cidr"];found {
			a,ok:=strictStrings(ip)
			if !ok||len(r)!=1{return rule{},nil,bad}
			cidrs=append(cidrs,a...)
			if len(cidrs)>maxIPPrefixes{return rule{},nil,bad}
			continue
		}
		for k,v:=range r {
			a,ok:=strictStrings(v)
			if !ok{return rule{},nil,bad}
			switch k {
			case "domain": d.Domain=append(d.Domain,a...)
			case "domain_suffix": d.Suffix=append(d.Suffix,a...)
			case "domain_keyword": d.Keyword=append(d.Keyword,a...)
			case "domain_regex": d.Regex=append(d.Regex,a...)
			default:return rule{},nil,bad
			}
		}
	}
	if e:=d.prepare();e!=nil{return rule{},nil,e}
	x,e:=newIPIndex(cidrs)
	return d,x,e
}
func sameSetFile(a,b os.FileInfo)bool {
	return a!=nil&&b!=nil&&a.Mode().IsRegular()&&b.Mode().IsRegular()&&os.SameFile(a,b)&&a.Size()==b.Size()&&a.ModTime().Equal(b.ModTime())
}
type ipSetSnapshot struct { sets map[string]ipSet }
type ipCompiledRule struct {
	raw object
	matcher rule
	index *ipIndex
	tags []string
	children []ipCompiledRule
	valid bool
	domain bool
}
func compileIPRule(o object,dns bool) ipCompiledRule {
	c:=ipCompiledRule{raw:o,valid:true}
	if str(o["type"])=="logical" {
		if dns||str(o["mode"])!="and" { c.valid=false; return c }
		for k:=range o { switch k {case "type","mode","rules","action","outbound": default:c.valid=false} }
		children:=objects(o["rules"])
		if len(children)!=2||len(array(o["rules"]))!=2 { c.valid=false;return c }
		for _, child:=range children {c.children=append(c.children,compileIPRule(child,false))}
		return c
	}
	var err error
	c.matcher,err=ruleMatcher(o)
	if err!=nil {c.valid=false}
	for k:=range o {
		switch k {
		case "domain","domain_suffix","domain_keyword","domain_regex":
			c.domain=true
			if _,ok:=strictStrings(o[k]);!ok{c.valid=false}
		case "source_ip_cidr","source_mac_address","inbound":
			if _,ok:=strictStrings(o[k]);!ok{c.valid=false}
		case "rule_set":
			var ok bool;c.tags,ok=strictStrings(o[k]);if !ok{c.valid=false}
		case "ip_cidr":
			a,ok:=strictStrings(o[k]);if dns||!ok{c.valid=false;continue}
			c.index,err=newIPIndex(a);if err!=nil{c.valid=false}
		case "action":
		case "outbound":
			if dns{c.valid=false}
		case "type":
			if str(o[k])!="default"{c.valid=false}
		case "query_type","server","rewrite_ttl","disable_cache","disable_optimistic_cache","timeout","rcode","answer","ns","extra","rule_set_domain_only","match_response","__native_direct":
			if !dns{c.valid=false}
		default:c.valid=false
		}
	}
	// The generator normally puts these in separate rules. Don't guess when
	// multiple destination matcher groups are combined.
	if len(c.tags)>0&&(c.domain||c.index.nonempty()){c.valid=false}
	if dns&&len(c.tags)>0&&o["rule_set_domain_only"]!=true{c.valid=false}
	return c
}
type ipCompiledSection struct { name, action string; enabled bool; dns,route []ipCompiledRule }
type ipMatcher struct {
	plan *ipMatchPlan
	guard []ipCompiledRule
	sections []ipCompiledSection
	paths map[string]string
	sets atomic.Pointer[ipSetSnapshot]
}
func ipRuleObjects(p *ipMatchPlan, visit func(object)) {
	if p==nil{return}
	var walk func(object)
	walk=func(o object){visit(o);for _, c:=range objects(o["rules"]){walk(c)}}
	for _,o:=range p.Guard{walk(o)}
	for _,s:=range p.Sections{for _,o:=range s.DNS{walk(o)};for _,o:=range s.Route{walk(o)}}
}
func ipPlanHasCandidate(p *ipMatchPlan)bool {return ipPlanLastCandidate(p)>=0}
func ipPlanLastCandidate(p *ipMatchPlan)int {
	if p==nil||p.Version!=ipmatchProtocol{return -1}
	var possible func(object)bool
	possible=func(o object)bool{
		if o["ip_cidr"]!=nil||o["rule_set"]!=nil||o["domain"]!=nil||o["domain_suffix"]!=nil||o["domain_keyword"]!=nil||o["domain_regex"]!=nil{return true}
		for _,c:=range objects(o["rules"]){if possible(c){return true}}
		return false
	}
	for i:=len(p.Sections)-1;i>=0;i--{s:=p.Sections[i];if s.Action=="direct"&&s.Enabled{for _,o:=range s.Route{if possible(o){return i}}}}
	return -1
}
// Generated route rules are flat or a two-child AND. Use only a
// supported candidate's source conditions to select relay capture profiles.
func applyIPMatchCapture(pr *relayProfile, raw object) {
	r := compileIPRule(raw, false)
	var sources []string
	var hasIP bool
	var walk func(ipCompiledRule) bool
	walk = func(c ipCompiledRule) bool {
		if !c.valid || !ipInbound(stringsOf(c.raw["inbound"]), *pr, false) { return false }
		if macs := stringsOf(c.raw["source_mac_address"]); len(macs) > 0 {
			if !hasMAC(macs, pr.MAC) { return false }
		}
		if ips := stringsOf(c.raw["source_ip_cidr"]); len(ips) > 0 {
			// Generated AND rules have at most one source-CIDR group.
			if len(sources) > 0 { return false }
			sources = ips
		}
		if c.index.nonempty() || c.domain || len(c.tags)>0 { hasIP = true }
		for _, child := range c.children { if !walk(child) { return false } }
		return true
	}
	if !walk(r) || !hasIP { return }
	if len(sources)==0 {
		pr.CaptureAll = true
		return
	}
	// MAC conditions were already checked for this profile. A CIDR still
	// constrains the profile rather than widening it to all devices.
	for _, value := range sources {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			a, err := netip.ParseAddr(value)
			if err != nil { continue }
			p = netip.PrefixFrom(a, a.BitLen())
		}
		cidr := p.Masked().String()
		if !has(pr.CaptureCIDRs, cidr) { pr.CaptureCIDRs = append(pr.CaptureCIDRs, cidr) }
	}
}

func newIPMatcher(p relayPlan) (*ipMatcher,error) {
	if !ipPlanHasCandidate(p.IPMatch){return nil,errors.New("no IP candidate")}
	m:=&ipMatcher{plan:p.IPMatch,paths:map[string]string{}}
	ipRuleObjects(m.plan,func(o object){
		for _,tag:=range stringsOf(o["rule_set"]){
			if path:=p.Sets[tag];path!=""{m.paths[tag]=path}
			if path:=p.CoreSets[tag];path!=""{m.paths[tag]=path}
		}
	})
	if len(m.paths)>4096{return nil,errors.New("too many sets")}
	for _,r:=range m.plan.Guard{m.guard=append(m.guard,compileIPRule(r,true))}
	for _,s:=range m.plan.Sections{
		c:=ipCompiledSection{name:s.Name,action:s.Action,enabled:s.Enabled}
		for _,r:=range s.DNS{c.dns=append(c.dns,compileIPRule(r,true))}
		for _,r:=range s.Route{c.route=append(c.route,compileIPRule(r,false))}
		m.sections=append(m.sections,c)
	}
	m.sets.Store(&ipSetSnapshot{sets:map[string]ipSet{}})
	return m,nil
}
// Publish immutable snapshots. A changed or removed inode immediately becomes
// unknown on the request path, even before the background refresh finishes.
func (m *ipMatcher) refresh(ctx context.Context, cache string) {
	old:=m.sets.Load()
	next:=&ipSetSnapshot{sets:make(map[string]ipSet,len(m.paths))}
	total:=0
	tags:=make([]string,0,len(m.paths))
	for tag:=range m.paths{tags=append(tags,tag)}
	sort.Strings(tags)
	for _,tag:=range tags{
		path:=m.paths[tag]
		if ctx.Err()!=nil{return}
		f,e:=os.Open(path);if e!=nil{continue}
		info,e:=f.Stat();if e!=nil||!info.Mode().IsRegular(){f.Close();continue}
		s:=old.sets[tag]
		if sameSetFile(info,s.info)&&(s.valid||time.Now().Before(s.retryAt)){
			f.Close()
		}else{
			s=ipSet{info:info,path:path}
			b,e:=readSetBytes(f);f.Close()
			if e==nil{
				c,cancel:=context.WithTimeout(ctx,15*time.Second)
				b,e=decodeSet(c,cache,b);cancel()
				if e==nil{s.domain,s.index,e=parseIPSet(b)}
			}
			current,_:=os.Stat(path)
			s.valid=e==nil&&sameSetFile(info,current)
			if !s.valid {
				s.retryAt=time.Now().Add(coreSetRetryInterval)
				if e==nil { e=errors.New("provider changed during decode") }
				log.Printf("native IPMatch provider %q unavailable; retry in %s: %v",tag,coreSetRetryInterval,e)
			}
		}
		if s.valid&&total+s.index.size()<=maxIPPrefixes{
			total+=s.index.size()
		}else{
			if s.valid {
				s.retryAt=time.Now().Add(coreSetRetryInterval)
				log.Printf("native IPMatch provider %q unavailable; prefix budget exceeded; retry in %s",tag,coreSetRetryInterval)
			}
			s.valid=false;s.index=nil;s.domain=rule{}
		}
		next.sets[tag]=s
	}
	m.sets.Store(next)
}
type ipEval struct {
	req ipMatchRequest
	name string
	typ uint16
	sets *ipSetSnapshot
	used map[string]ipSet
}
func (e *ipEval) set(tag string)(ipSet,bool){
	if s,found:=e.used[tag];found{return s,s.valid}
	s:=e.sets.sets[tag]
	current,_:=os.Stat(s.path)
	s.valid=s.valid&&sameSetFile(s.info,current)
	e.used[tag]=s
	return s,s.valid
}
func (e *ipEval) fresh()bool {
	for _,s:=range e.used{if !s.valid{return false};i,_:=os.Stat(s.path);if !sameSetFile(i,s.info){return false}}
	return true
}
type ipState uint8
const (
	ipNo ipState=iota
	ipYes
	ipPending
	ipUnknown
)
type ipHit struct{ state ipState; identity string }
func ipInbound(in []string,p relayProfile,dns bool)bool{
	if len(in)==0{return true}
	if dns{return has(in,p.Inbound)}
	if p.Inbound==systemInbound{return has(in,"system-in")||has(in,"system6-in")}
	return p.Inbound==clientInbound&&(has(in,"tproxy-in")||has(in,"tproxy6-in"))
}
func (e *ipEval) match(c ipCompiledRule,a netip.Addr,dns bool)ipHit{
	o:=c.raw
	if dns&&o["match_response"]==true{return ipHit{state:ipNo}}
	if !ipInbound(stringsOf(o["inbound"]),e.req.Profile,dns){return ipHit{state:ipNo}}
	if v:=stringsOf(o["source_mac_address"]);len(v)>0&&!hasMAC(v,e.req.Profile.MAC){return ipHit{state:ipNo}}
	if !c.valid{return ipHit{state:ipUnknown}}
	if len(c.children)>0{
		out:=ipHit{state:ipYes}
		for _,child:=range c.children{
			h:=e.match(child,a,dns)
			if h.state==ipNo{return h}
			if h.state==ipUnknown{out.state=ipUnknown}else if h.state==ipPending&&out.state!=ipUnknown{out.state=ipPending}
			if h.identity!=""{out.identity=h.identity}
		}
		return out
	}
	src:=e.req.Source.Unmap().WithZone("")
	if len(c.matcher.Source)>0&&!contains(c.matcher.Source,src){return ipHit{state:ipNo}}
	if o["query_type"]!=nil{m,known:=matchesType(o["query_type"],e.typ);if !known{return ipHit{state:ipUnknown}};if !m{return ipHit{state:ipNo}}}
	if c.domain&&c.matcher.matches(e.name,src){return ipHit{state:ipYes,identity:"domain"}}
	if len(c.tags)>0{
		out:=ipHit{state:ipNo}
		// If any referenced provider is unknown, the entire rule stays in core.
		for _,tag:=range c.tags{
			s,ok:=e.set(tag);if !ok{return ipHit{state:ipUnknown}}
			if s.domain.matches(e.name,src){out=ipHit{state:ipYes,identity:"domain:"+tag};continue}
			if dns||!s.index.nonempty(){continue}
			if !a.IsValid()&&out.state==ipNo{out=ipHit{state:ipPending,identity:tag}}
			if a.IsValid()&&s.index.contains(a)&&out.state!=ipYes{out=ipHit{state:ipYes,identity:tag}}
		}
		return out
	}
	if c.index.nonempty(){
		if !a.IsValid(){return ipHit{state:ipPending,identity:"ip_cidr"}}
		if c.index.contains(a){return ipHit{state:ipYes,identity:"ip_cidr"}}
		return ipHit{state:ipNo}
	}
	if c.domain{return ipHit{state:ipNo}}
	return ipHit{state:ipYes}
}
func (e *ipEval) dnsBarrier(rules []ipCompiledRule)bool{
	for _,r:=range rules{if e.match(r,netip.Addr{},true).state!=ipNo{return true}}
	return false
}
// A DNS rule for the opted-in Direct section may lead to the system resolver.
// Any other matching or unknown DNS rule is still a barrier.
func (e *ipEval) sectionDNSBarrier(s ipCompiledSection) bool {
	for _, r := range s.dns {
		h := e.match(r, netip.Addr{}, true)
		if h.state == ipNo { continue }
		return !(h.state == ipYes && s.action == "direct" && s.enabled &&
			str(r.raw["action"]) == "route" && str(r.raw["server"]) == "dnsmasq-server")
	}
	return false
}
func (m *ipMatcher) decision(req ipMatchRequest)(out ipMatchResult){
	start:=time.Now()
	out.Version=ipmatchProtocol
	defer func(){out.MatchUS=time.Since(start).Microseconds()}()
	name,ok:=question(req.Query)
	typ:=qtype(req.Query)
	if req.Version!=ipmatchProtocol||!ok||(typ!=1&&typ!=28)||!req.Source.IsValid()||(req.Profile.Inbound!=clientInbound&&req.Profile.Inbound!=systemInbound){
		out.Reason="unsupported_question";return
	}
	if (m.plan.DNSStrategy=="ipv4_only"&&typ==28)||(m.plan.DNSStrategy=="ipv6_only"&&typ==1){
		out.Reason="unsupported_question";return
	}
	local:=strings.ToLower(strings.Trim(m.plan.LocalDomain,"."))
	if !strings.Contains(name,".")||name==healthName||name=="ip.podkop.fyi"||name=="fakeip.podkop.fyi"||name=="localhost"||strings.HasSuffix(name,".localhost")||strings.HasSuffix(name,".local")||strings.HasSuffix(name,".in-addr.arpa")||strings.HasSuffix(name,".ip6.arpa")||local!=""&&(name==local||strings.HasSuffix(name,"."+local)){
		out.Reason="local_zone";return
	}
	e:=ipEval{req:req,name:name,typ:typ,sets:m.sets.Load(),used:map[string]ipSet{}}
	if e.dnsBarrier(m.guard){out.Reason="reserved_or_static_dns";return}
	if req.Probe{
		for _,s:=range m.sections{
			if e.sectionDNSBarrier(s){out.Rule=s.name;out.Reason="section_dns_rule";return}
			for _,r:=range s.route{
				h:=e.match(r,netip.Addr{},false)
				switch h.state{
				case ipUnknown:out.Rule=s.name;out.Reason="unknown_rule";return
				case ipYes:
					if s.action=="direct"&&s.enabled&&h.identity!=""&&e.fresh(){out.Probe=true;out.Reason="candidate";return}
					out.Rule=s.name;out.Reason="section_route_rule";return
				case ipPending:
					if s.action=="direct"&&s.enabled&&e.fresh(){out.Probe=true;out.Reason="candidate";return}
				}
			}
		}
		out.Reason="no_ip_candidate";return
	}
	ips,err:=ipAnswerIPs(req.Query,req.Reply)
	if err!=nil{out.Reason="unsupported_dns_response";out.Detail=err.Error();return}
	for _,a:=range ips{out.IPs=append(out.IPs,a.String())}
	winner:=-1
	var rules []string
	for _,a:=range ips{
		if fakeIP4Prefix.Contains(a)||fakeIP6Prefix.Contains(a){out.Reason="fakeip_answer";return}
		matched:=-1
		for i,s:=range m.sections{
			if e.sectionDNSBarrier(s){out.Rule=s.name;out.Reason="section_dns_rule";return}
			for _,r:=range s.route{
				h:=e.match(r,a,false)
				if h.state==ipNo{continue}
				if h.state!=ipYes{out.Rule=s.name;out.Reason="unknown_rule";return}
				if s.action!="direct"||!s.enabled||h.identity==""{out.Rule=s.name;out.Reason="higher_priority_rule";return}
				matched=i
				label:=s.name+"/"+h.identity
				if !has(rules,label){rules=append(rules,label)}
				break
			}
			if matched>=0{break}
		}
		if matched<0{out.Reason="no_match";return}
		if winner>=0&&winner!=matched{out.Reason="mixed_sections";return}
		winner=matched
	}
	if !e.fresh()||m.sets.Load()!=e.sets{out.Reason="generation_changed";return}
	out.Direct=true;out.Section=m.sections[winner].name;out.Rule=strings.Join(rules,", ");out.Reason="all_addresses_match"
	return
}
var fakeIP4Prefix=netip.MustParsePrefix("198.18.0.0/16")
var fakeIP6Prefix=netip.MustParsePrefix("2001:2::/112")
func ipU16(b []byte,n int)uint16{return binary.BigEndian.Uint16(b[n:n+2])}
func ipReadName(b []byte,start int,compression bool)(string,int,error){
	pos,end:=start,-1
	var labels []string
	length:=0
	for steps:=0;steps<128;steps++{
		if pos<0||pos>=len(b){break}
		n:=int(b[pos]);pos++
		if n==0{if end<0{end=pos};return strings.ToLower(strings.Join(labels,".")),end,nil}
		if n&0xc0==0xc0{
			if !compression||pos>=len(b){break}
			target:=(n&0x3f)<<8|int(b[pos]);if target<12||target>=pos-1{break}
			if end<0{end=pos+1};pos=target;continue
		}
		if n>63||pos+n>len(b)||length+n+1>254{break}
		for _,c:=range b[pos:pos+n]{if c<33||c>126||c=='.'||c=='\\'{return "",0,errors.New("unsupported label")}}
		labels=append(labels,string(b[pos:pos+n]));length+=n+1;pos+=n
	}
	return "",0,errors.New("invalid DNS name")
}
// Accept A/AAAA and a single unambiguous CNAME chain from the original
// question. Unsupported records, unrelated owners, loops, DNSSEC,
// truncation and unusual sections stay in the core.
func ipAnswerIPs(query,reply []byte)([]netip.Addr,error){
	bad:=errors.New("malformed_or_unsupported_record")
	if len(query)<12||len(reply)<12||len(query)>65535||len(reply)>65535{return nil,errors.New("invalid_message_size")}
	if query[2]&0xfa!=0||ipU16(query,4)!=1||ipU16(query,6)!=0||ipU16(query,8)!=0{return nil,errors.New("unsupported_query_shape")}
	if ipU16(query,0)!=ipU16(reply,0)||reply[2]&0xf8!=0x80||ipU16(reply,4)!=1{return nil,errors.New("invalid_response_header")}
	if reply[2]&2!=0{return nil,errors.New("truncated_response")}
	if rcode:=reply[3]&0x0f;rcode!=0{return nil,fmt.Errorf("response_rcode_%d",rcode)}
	name,end,err:=ipReadName(query,12,false)
	if err!=nil||name==""||end+4>len(query){return nil,bad}
	typ:=ipU16(query,end)
	if (typ!=1&&typ!=28)||ipU16(query,end+2)!=1||!ipValidTail(query,end+4){return nil,bad}
	rn,off,err:=ipReadName(reply,12,true)
	if err!=nil||rn!=name||off+4>len(reply)||ipU16(reply,off)!=typ||ipU16(reply,off+2)!=1{return nil,bad}
	off+=4
	count:=int(ipU16(reply,6))
	if count==0{return nil,errors.New("no_address_answer")}
	if count>128{return nil,errors.New("answer_record_limit")}
	if ipU16(reply,8)!=0{
		if ipCNAMEOnlyReply(query,reply){return nil,errors.New("cname_only_nodata")}
		return nil,errors.New("authority_records")
	}
	aliases:=map[string]string{}
	addresses:=map[string][]netip.Addr{}
	for i:=0;i<count;i++{
		owner,next,e:=ipReadName(reply,off,true)
		if e!=nil||owner==""||next+10>len(reply){return nil,bad}
		rtype,class,n:=ipU16(reply,next),ipU16(reply,next+2),int(ipU16(reply,next+8))
		off=next+10
		if class!=1||off+n>len(reply){return nil,bad}
		if rtype==5{
			target,after,e:=ipReadName(reply,off,true)
			if e!=nil||target==""||after!=off+n||aliases[owner]!=""||len(addresses[owner])>0{return nil,bad}
			aliases[owner]=target
		}else{
			if rtype!=typ{return nil,fmt.Errorf("unsupported_answer_type_%d",rtype)}
			if aliases[owner]!=""{return nil,bad}
			var a netip.Addr
			if typ==1&&n==4{a=netip.AddrFrom4([4]byte(reply[off:off+n]))}else if typ==28&&n==16{a=netip.AddrFrom16([16]byte(reply[off:off+n]))}else{return nil,bad}
			if a.Is4In6(){return nil,bad}
			addresses[owner]=append(addresses[owner],a)
		}
		off+=n
	}
	if !ipValidTail(reply,off){return nil,errors.New("unsupported_additional_records")}
	seen:=map[string]bool{}
	for aliases[name]!=""{
		if seen[name]||len(seen)>=16{return nil,bad}
		seen[name]=true
		name=aliases[name]
	}
	if len(seen)!=len(aliases){return nil,errors.New("unrelated_cname_chain")}
	if len(addresses)==0{return nil,errors.New("cname_only_nodata")}
	if len(addresses)!=1||len(addresses[name])==0{return nil,errors.New("unrelated_address_records")}
	return addresses[name],nil
}
// Recognize only a complete, matching A/AAAA NOERROR response containing
// a single CNAME chain and no addresses. Optional authority SOA and OPT
// are parsed structurally; anything ambiguous retains the wildcard barrier.
// This does not make the response eligible for a Native Direct lease.
func ipCNAMEOnlyReply(query, reply []byte) bool {
	if len(query)<12 || len(reply)<12 || len(query)>65535 || len(reply)>65535 ||
		query[2]&0xfa!=0 || ipU16(query,4)!=1 || ipU16(query,6)!=0 || ipU16(query,8)!=0 ||
		ipU16(query,0)!=ipU16(reply,0) || reply[2]&0xfa!=0x80 || reply[3]&0x0f!=0 || ipU16(reply,4)!=1 {
		return false
	}
	name, end, err := ipReadName(query,12,false)
	if err!=nil || name=="" || end+4>len(query) || !ipValidTail(query,end+4) {return false}
	typ:=ipU16(query,end)
	if (typ!=1 && typ!=28) || ipU16(query,end+2)!=1 {return false}
	rn, off, err:=ipReadName(reply,12,true)
	if err!=nil || rn!=name || off+4>len(reply) || ipU16(reply,off)!=typ || ipU16(reply,off+2)!=1 {return false}
	off+=4
	count, authority:=int(ipU16(reply,6)),int(ipU16(reply,8))
	if count==0 || count>128 || authority>1 {return false}
	aliases:=map[string]string{}
	for j:=0;j<count;j++{
		owner,next,e:=ipReadName(reply,off,true)
		if e!=nil || owner=="" || next+10>len(reply) || ipU16(reply,next)!=5 || ipU16(reply,next+2)!=1 || aliases[owner]!="" {return false}
		off=next+10
		limit:=off+int(ipU16(reply,next+8))
		if limit>len(reply){return false}
		target,after,e:=ipReadName(reply,off,true)
		if e!=nil || target=="" || after!=limit {return false}
		aliases[owner]=target
		off=limit
	}
	seen:=map[string]bool{}
	for aliases[name]!=""{
		if seen[name] || len(seen)>=16 {return false}
		seen[name]=true
		name=aliases[name]
	}
	if len(seen)!=len(aliases){return false}
	if authority==1{
		_,next,e:=ipReadName(reply,off,true)
		if e!=nil || next+10>len(reply) || ipU16(reply,next)!=6 || ipU16(reply,next+2)!=1 {return false}
		off=next+10
		limit:=off+int(ipU16(reply,next+8))
		if limit>len(reply){return false}
		_,after,e:=ipReadName(reply,off,true)
		if e!=nil || after>=limit{return false}
		_,after,e=ipReadName(reply,after,true)
		if e!=nil || after+20!=limit{return false}
		off=limit
	}
	return ipValidTail(reply,off)
}
func ipValidTail(b []byte,off int)bool{
	switch ipU16(b,10){
	case 0:return off==len(b)
	case 1:
		name,next,e:=ipReadName(b,off,false)
		if e!=nil||name!=""||next+10>len(b)||ipU16(b,next)!=41||b[next+4]!=0||b[next+5]!=0{return false}
		end:=next+10+int(ipU16(b,next+8));if end!=len(b){return false}
		for p:=next+10;p<end;{if p+4>end{return false};p+=4+int(ipU16(b,p+2));if p>end{return false}}
		return true
	default:return false
	}
}
type ipmatchClient struct{ socket, binaryPath string; binary os.FileInfo }
func launchIPMatcher(planPath string)(*ipmatchClient,func()){
	info,e:=os.Stat(ipmatchBinary)
	if e!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0111==0{return nil,func(){}}
	socket:=filepath.Join(filepath.Dir(planPath),"ipmatch.sock")
	os.Remove(socket)
	cmd:=exec.Command(ipmatchBinary,planPath,socket)
	cmd.Stderr=os.Stderr
	cmd.SysProcAttr=&syscall.SysProcAttr{Pdeathsig:syscall.SIGTERM}
	if cmd.Start()!=nil{return nil,func(){}}
	done:=make(chan struct{})
	go func(){cmd.Wait();close(done)}()
	return &ipmatchClient{socket:socket,binaryPath:ipmatchBinary,binary:info},func(){cmd.Process.Kill();<-done;os.Remove(socket)}
}
func (c *ipmatchClient) check(req ipMatchRequest)ipMatchResult{
	fail:=ipMatchResult{Reason:"ipmatch_unavailable"}
	if c==nil{return fail}
	info,e:=os.Stat(c.binaryPath)
	if e!=nil||!sameSetFile(c.binary,info){return fail}
	conn,e:=net.DialTimeout("unix",c.socket,50*time.Millisecond)
	if e!=nil{return fail}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(100*time.Millisecond))
	req.Version=ipmatchProtocol
	if json.NewEncoder(conn).Encode(req)!=nil{return fail}
	var out ipMatchResult
	if json.NewDecoder(io.LimitReader(conn,maxIPMatchMessage)).Decode(&out)!=nil||out.Version!=ipmatchProtocol{return fail}
	return out
}
func serveIPMatcher(planPath,socket string)error{
	b,e:=os.ReadFile(planPath);if e!=nil{return e}
	var p relayPlan
	if e=json.Unmarshal(b,&p);e!=nil{return e}
	m,e:=newIPMatcher(p);if e!=nil{return e}
	l,e:=net.Listen("unix",socket);if e!=nil{return e}
	defer l.Close()
	if e=os.Chmod(socket,0600);e!=nil{return e}
	ctx,cancel:=context.WithCancel(context.Background());defer cancel()
	executable,_:=os.Executable()
	initial,_:=os.Stat(executable)
	go func(){
		t:=time.NewTicker(coreSetPollInterval);defer t.Stop()
		for{
			current,_:=os.Stat(executable)
			if !sameSetFile(initial,current){l.Close();return}
			m.refresh(ctx,filepath.Join(filepath.Dir(planPath),"cache"))
			select{case<-ctx.Done():return;case<-t.C:}
		}
	}()
	slots:=make(chan struct{},64)
	for{
		c,e:=l.Accept();if errors.Is(e,net.ErrClosed){return nil};if e!=nil{return e}
		select{case slots<-struct{}{}:default:c.Close();continue}
		go func(){
			defer func(){c.Close();<-slots}()
			c.SetDeadline(time.Now().Add(time.Second))
			var req ipMatchRequest
			if json.NewDecoder(io.LimitReader(c,maxIPMatchMessage)).Decode(&req)!=nil{return}
			json.NewEncoder(c).Encode(m.decision(req))
		}()
	}
}
