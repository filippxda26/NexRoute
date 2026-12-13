package main

import (
 "encoding/binary"
 "net"
 "net/netip"
 "os"
 "path/filepath"
 "strings"
 "sync/atomic"
 "testing"
)
func query(name string, typ uint16) []byte { b:=make([]byte,12); b[0]=42;b[2]=1;b[5]=1;for _,l:=range strings.Split(name,"."){b=append(b,byte(len(l)));b=append(b,l...)};b=append(b,0,0,0,0,1);binary.BigEndian.PutUint16(b[len(b)-4:],typ);return b }
func TestGeoSiteAndPriority(t *testing.T){
 path:=filepath.Join(t.TempDir(),"ru.json");os.WriteFile(path,[]byte(`{"version":1,"rules":[{"domain":["exact.example"],"domain_suffix":["tbank-online.com",".yandex.net"]},{"ip_cidr":["2a00:56c0::/32"]}]}`),0600)
 p:=profile{System:"127.0.0.1:53",Fallback:"127.0.0.1:1603",Rules:[]rule{{Action:"fallback",domains:domains{Domain:[]string{"exception.ru"}}},{Action:"direct",Source:[]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},Sets:[]string{path},domains:domains{Regex:[]string{`\.(ru|su|xn--p1ai)$`}}}}}
 for i:=range p.Rules{if err:=p.Rules[i].prepare();err!=nil{t.Fatal(err)}}
 for _,typ:=range []uint16{1,28,65}{for name,want:=range map[string]bool{"ir-17.ozone.ru":true,"api-common.tbank-online.com":true,"api.lbs.yandex.net":true,"exact.example":true,"sub.exact.example":false,"yandex.net":false,"exception.ru":false,"youtube.com":false,"evilru.com":false}{_,got:=p.destination(query(name,typ),netip.MustParseAddr("192.168.1.5"));if got!=want{t.Errorf("%s %d: %v",name,typ,got)}}}
 if _,got:=p.destination(query("ozon.ru",1),netip.MustParseAddr("192.168.2.5"));got{t.Fatal("wrong source matched")}
 bad:=query("ozon.ru",1);bad[5]=2;if _,got:=p.destination(bad,netip.MustParseAddr("192.168.1.5"));got{t.Fatal("multiple questions bypassed")}
}
func TestRejectUnsupportedSet(t *testing.T){path:=filepath.Join(t.TempDir(),"bad.json");os.WriteFile(path,[]byte(`{"version":1,"rules":[{"domain_suffix":["ru"],"source_ip_cidr":["192.168.1.0/24"]}]}`),0600);r:=rule{Action:"direct",Sets:[]string{path}};if r.prepare()==nil{t.Fatal("unsupported constraint accepted")}}
func backend(t *testing.T,network string,count *atomic.Int32) string { t.Helper(); if network=="udp"{l,e:=net.ListenUDP("udp",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};t.Cleanup(func(){l.Close()});go func(){b:=make([]byte,65535);for{n,a,e:=l.ReadFromUDP(b);if e!=nil{return};count.Add(1);b[2]|=128;l.WriteToUDP(b[:n],a)}}();return l.LocalAddr().String()};l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)};t.Cleanup(func(){l.Close()});go func(){for{c,e:=l.Accept();if e!=nil{return};b,e:=readFrame(c);if e==nil{count.Add(1);b[2]|=128;writeFrame(c,b)};c.Close()}}();return l.Addr().String() }
func TestNeverSendDirectToFallback(t *testing.T){for _,network:=range []string{"udp","tcp"}{t.Run(network,func(t *testing.T){var direct,other atomic.Int32;p:=profile{System:backend(t,network,&direct),Fallback:backend(t,network,&other),Rules:[]rule{{Action:"direct",domains:domains{Suffix:[]string{"ru","tbank-online.com"}}}}};if e:=p.Rules[0].prepare();e!=nil{t.Fatal(e)};for _,typ:=range []uint16{1,28,65}{if _,e:=p.forward(network,netip.MustParseAddr("::1"),0,query("ir-26.ozone.ru",typ));e!=nil{t.Fatal(e)}};if direct.Load()!=3||other.Load()!=0{t.Fatal("Direct reached fallback")};if _,e:=p.forward(network,netip.MustParseAddr("::1"),0,query("youtube.com",1));e!=nil{t.Fatal(e)};if direct.Load()!=3||other.Load()!=1{t.Fatal("fallback reached system")}})}}
