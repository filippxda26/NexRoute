package main

import (
	"net"
	"testing"
	"time"
)

func TestRelayUDPReplySource(t *testing.T) {
	for _, tc := range []struct{ network, listen, target string }{
		{"udp4", "0.0.0.0", "127.0.0.2"},
		{"udp6", "::", "::1"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			server, err := listenRelayUDP(tc.network, &net.UDPAddr{IP: net.ParseIP(tc.listen)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			target := &net.UDPAddr{IP: net.ParseIP(tc.target), Port: server.LocalAddr().(*net.UDPAddr).Port}
			client, err := net.DialUDP(tc.network, nil, target)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			deadline := time.Now().Add(time.Second)
			server.SetDeadline(deadline)
			client.SetDeadline(deadline)
			if _, err = client.Write([]byte("dns")); err != nil {
				t.Fatal(err)
			}
			buf, oob := make([]byte, 32), make([]byte, 128)
			n, oobn, _, peer, err := server.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				t.Fatal(err)
			}
			control, err := udpReplyControl(oob[:oobn], tc.network == "udp6")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = server.WriteMsgUDPAddrPort(buf[:n], control, peer); err != nil {
				t.Fatal(err)
			}
			n, err = client.Read(buf)
			if err != nil || string(buf[:n]) != "dns" {
				t.Fatalf("reply from requested destination: %q, %v", buf[:n], err)
			}
		})
	}
}
