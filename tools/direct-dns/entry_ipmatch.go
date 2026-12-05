//go:build ipmatch

package main

import ("log"; "os")

func main() {
 if len(os.Args)!=3 { log.Fatal("usage: nexroute-direct-dns-ipmatch PLAN SOCKET") }
 if err:=serveIPMatcher(os.Args[1],os.Args[2]);err!=nil { log.Fatal(err) }
}
