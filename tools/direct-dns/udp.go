package main

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

func (p *policy) reportUDPFailure(err error) {
	select {
	case p.failures <- fmt.Errorf("native UDP listener: %w", err):
	default:
	}
}

// Explicit single-family sockets make the ancillary data unambiguous.
func listenRelayUDP(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
	c, err := net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	raw, err := c.SyscallConn()
	if err == nil {
		var sockErr error
		err = raw.Control(func(fd uintptr) {
			if network == "udp6" {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
			} else {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
			}
		})
		if err == nil {
			err = sockErr
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Preserve the post-NAT destination as the source of the response, so the
// kernel can match the reverse conntrack tuple even on multi-address routers.
func udpReplyControl(oob []byte, ipv6 bool) ([]byte, error) {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	if len(messages) != 1 {
		return nil, errors.New("missing or ambiguous UDP packet info")
	}
	m := messages[0]
	if ipv6 {
		if m.Header.Level != syscall.IPPROTO_IPV6 || m.Header.Type != syscall.IPV6_PKTINFO || len(m.Data) != 20 {
			return nil, errors.New("invalid IPv6 packet info")
		}
		// in6_pktinfo already contains the local address and interface index.
	} else {
		if m.Header.Level != syscall.IPPROTO_IP || m.Header.Type != syscall.IP_PKTINFO || len(m.Data) != 12 {
			return nil, errors.New("invalid IPv4 packet info")
		}
		// in_pktinfo: ifindex, spec_dst (send source), addr (received destination).
		// A nonzero ifindex can override spec_dst with the interface primary IP.
		clear(m.Data[:4])
		copy(m.Data[4:8], m.Data[8:12])
		clear(m.Data[8:12])
	}
	return oob, nil
}
