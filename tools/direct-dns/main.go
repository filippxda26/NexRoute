// A standalone DNS pre-router. It never uses the fallback resolver for a matched Direct query.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type domains struct {
	Domain  []string `json:"domain"`
	Suffix  []string `json:"domain_suffix"`
	Keyword []string `json:"domain_keyword"`
	Regex   []string `json:"domain_regex"`
}
type rule struct {
	domains
	Action   string         `json:"action"`
	Source   []netip.Prefix `json:"source_ip_cidr"`
	Sets     []string       `json:"rule_set"`
	compiled []*regexp.Regexp
}
type profile struct {
	Listen         string         `json:"listen"`
	System         string         `json:"system"`
	Fallback       string         `json:"fallback"`
	FallbackSource netip.Addr     `json:"fallback_source"`
	Allowed        []netip.Prefix `json:"allow_sources"`
	Rules          []rule         `json:"rules"`
	integrated     *policy
	relay          relayProfile
}
type config struct {
	Mark     int       `json:"mark"`
	Profiles []profile `json:"profiles"`
}

func appendSet(dst *domains, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var set struct {
		Version int               `json:"version"`
		Rules   []json.RawMessage `json:"rules"`
	}
	dec := json.NewDecoder(io.LimitReader(f, 32<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&set); err != nil {
		return err
	}
	if set.Version < 1 || set.Version > 5 || len(set.Rules) == 0 {
		return errors.New("unsupported or empty rule set")
	}
	for _, raw := range set.Rules {
		// Only flat, domain-only or IP-only branches are supported. Refuse mixed or
		// logical constraints instead of expanding a Direct exception incorrectly.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return err
		}
		for key := range fields {
			switch key {
			case "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr":
			default:
				return fmt.Errorf("unsupported rule-set field %q", key)
			}
		}
		var d domains
		for key, dst := range map[string]*[]string{
			"domain": &d.Domain, "domain_suffix": &d.Suffix,
			"domain_keyword": &d.Keyword, "domain_regex": &d.Regex,
		} {
			value, present := fields[key]
			if !present {
				continue
			}
			if err := json.Unmarshal(value, dst); err != nil {
				var single string
				if err := json.Unmarshal(value, &single); err != nil {
					return fmt.Errorf("invalid %s: %w", key, err)
				}
				*dst = []string{single}
			}
			if len(*dst) == 0 {
				return fmt.Errorf("empty %s", key)
			}
		}
		count := len(d.Domain) + len(d.Suffix) + len(d.Keyword) + len(d.Regex)
		if _, ip := fields["ip_cidr"]; ip {
			if count != 0 {
				return errors.New("mixed IP and domain rule")
			}
			continue
		}
		if count == 0 {
			return errors.New("empty rule-set branch")
		}
		dst.Domain = append(dst.Domain, d.Domain...)
		dst.Suffix = append(dst.Suffix, d.Suffix...)
		dst.Keyword = append(dst.Keyword, d.Keyword...)
		dst.Regex = append(dst.Regex, d.Regex...)
	}
	return nil
}
func (r *rule) prepare() error {
	if r.Action != "direct" && r.Action != "fallback" {
		return fmt.Errorf("unsupported action %q", r.Action)
	}
	for _, path := range r.Sets {
		if err := appendSet(&r.domains, path); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	for _, s := range r.Regex {
		re, err := regexp.Compile(s)
		if err != nil {
			return err
		}
		r.compiled = append(r.compiled, re)
	}
	for _, s := range append(append(append([]string{}, r.Domain...), r.Suffix...), r.Keyword...) {
		if s == "" || s == "." {
			return errors.New("empty domain matcher")
		}
	}
	return nil
}
func contains(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip.Unmap().WithZone("")) {
			return true
		}
	}
	return false
}
func (r rule) matches(name string, src netip.Addr) bool {
	if len(r.Source) > 0 && !contains(r.Source, src) {
		return false
	}
	for _, d := range r.Domain {
		if name == strings.ToLower(strings.TrimSuffix(d, ".")) {
			return true
		}
	}
	for _, d := range r.Suffix {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if strings.HasPrefix(d, ".") {
			if strings.HasSuffix(name, d) {
				return true
			}
		} else if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	for _, d := range r.Keyword {
		if strings.Contains(name, strings.ToLower(d)) {
			return true
		}
	}
	for _, re := range r.compiled {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// Do not classify malformed or ambiguous DNS questions as Direct. Forward the
// original bytes to the fallback so its existing policy remains authoritative.
func question(msg []byte) (string, bool) {
	if len(msg) < 17 || msg[2]&0xf8 != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return "", false
	}
	off := 12
	labels := []string{}
	size := 0
	for {
		if off >= len(msg) {
			return "", false
		}
		n := int(msg[off])
		off++
		if n == 0 {
			break
		}
		if n > 63 || off+n > len(msg) {
			return "", false
		}
		size += n + 1
		if size > 254 {
			return "", false
		}
		label := msg[off : off+n]
		for _, b := range label {
			if b < 33 || b > 126 || b == '.' || b == '\\' {
				return "", false
			}
		}
		labels = append(labels, string(label))
		off += n
	}
	if len(labels) == 0 || off+4 > len(msg) || binary.BigEndian.Uint16(msg[off+2:off+4]) != 1 {
		return "", false
	}
	return strings.ToLower(strings.Join(labels, ".")), true
}
func (p profile) destination(msg []byte, src netip.Addr) (string, bool) {
	name, ok := question(msg)
	if !ok {
		return p.Fallback, false
	}
	for _, r := range p.Rules {
		if r.matches(name, src) {
			if r.Action == "direct" {
				return p.System, true
			}
			return p.Fallback, false
		}
	}
	return p.Fallback, false
}
func (p *profile) prepare() error {
	for _, address := range []string{p.Listen, p.System, p.Fallback} {
		a, err := netip.ParseAddrPort(address)
		if err != nil || a.Port() == 0 {
			return fmt.Errorf("invalid numeric address %q", address)
		}
	}
	listen, _ := netip.ParseAddrPort(p.Listen)
	sys, _ := netip.ParseAddrPort(p.System)
	fb, _ := netip.ParseAddrPort(p.Fallback)
	if sys == fb || listen == sys || listen == fb || !sys.Addr().IsLoopback() || !fb.Addr().IsLoopback() {
		return errors.New("use distinct local system and fallback DNS endpoints")
	}
	if len(p.Allowed) == 0 {
		return errors.New("allow_sources is required")
	}
	if p.FallbackSource.IsValid() && (!p.FallbackSource.IsLoopback() || p.FallbackSource.Is4() != fb.Addr().Is4()) {
		return errors.New("fallback_source must be a loopback address in the fallback address family")
	}
	for i := range p.Rules {
		if err := p.Rules[i].prepare(); err != nil {
			return err
		}
	}
	return nil
}
func readFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < 12 {
		return nil, errors.New("short DNS frame")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func writeFrame(w io.Writer, b []byte) error {
	if len(b) > 65535 {
		return errors.New("oversized DNS frame")
	}
	h := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(h, uint16(len(b)))
	copy(h[2:], b)
	n, err := w.Write(h)
	if err == nil && n != len(h) {
		return io.ErrShortWrite
	}
	return err
}
func socketControl(mark int, transparent bool) func(string, string, syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) {
			if mark != 0 {
				e = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			}
			if e == nil && transparent {
				level, opt := syscall.IPPROTO_IP, 19
				if strings.HasSuffix(network, "6") {
					level, opt = syscall.IPPROTO_IPV6, 75
				}
				e = syscall.SetsockoptInt(int(fd), level, opt, 1)
			}
		}); err != nil {
			return err
		}
		return e
	}
}
func exchange(network, target string, source netip.Addr, mark int, msg []byte) ([]byte, error) {
	return exchangeMode(network, target, source, mark, msg, false)
}
func exchangeMode(network, target string, source netip.Addr, mark int, msg []byte, transparent bool) ([]byte, error) {
	return exchangeModeTimeout(network, target, source, mark, msg, transparent, 10*time.Second)
}
func exchangeModeTimeout(network, target string, source netip.Addr, mark int, msg []byte, transparent bool, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Deadline: deadline}
	if source.IsValid() {
		ip := net.IP(source.AsSlice())
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: ip, Zone: source.Zone()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: ip, Zone: source.Zone()}
		}
	}
	if mark != 0 || transparent {
		d.Control = socketControl(mark, transparent)
	}
	c, err := d.Dial(network, target)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(deadline)
	var response []byte
	if network == "tcp" {
		if err = writeFrame(c, msg); err == nil {
			response, err = readFrame(c)
		}
	} else {
		if _, err = c.Write(msg); err == nil {
			b := make([]byte, 65535)
			var n int
			n, err = c.Read(b)
			response = b[:n]
		}
	}
	if err != nil {
		return nil, err
	}
	if len(response) < 12 || len(msg) < 12 || response[0] != msg[0] || response[1] != msg[1] || response[2]&0x80 == 0 {
		return nil, errors.New("invalid DNS response")
	}
	return response, nil
}
// Return a temporary DNS failure, not NXDOMAIN or a synthetic address.
// Only a validated standard question can be echoed safely. Additional
// sections are deliberately omitted; the resolver's original policy is unchanged.
func dnsServerFailure(msg []byte) []byte {
	if _, ok := question(msg); !ok {
		return nil
	}
	end := 12
	for msg[end] != 0 {
		end += int(msg[end]) + 1
	}
	end += 5 // root label, QTYPE and QCLASS
	response := append([]byte(nil), msg[:end]...)
	response[2] = 0x80 | (msg[2] & 1) // QR and the original RD bit
	response[3] = 0x82 | (msg[3] & 0x10) // RA, SERVFAIL and original CD
	clear(response[6:12])
	return response
}

func (p profile) forward(network string, src netip.Addr, mark int, msg []byte) ([]byte, error) {
	if p.integrated != nil {
		return p.integrated.forward(p.relay, network, src, msg)
	}
	target, direct := p.destination(msg, src)
	var source netip.Addr
	if !direct {
		source = p.FallbackSource
	}
	return exchange(network, target, source, mark, msg)
}
func serveUDP(c *net.UDPConn, p profile, mark int, slots chan struct{}) {
	b := make([]byte, 65535)
	oob := make([]byte, 128)
	for {
		var n int
		var src netip.AddrPort
		var err error
		var control []byte
		if p.integrated == nil {
			n, src, err = c.ReadFromUDPAddrPort(b)
		} else {
			var oobn, flags int
			n, oobn, flags, src, err = c.ReadMsgUDPAddrPort(b, oob)
			if err == nil {
				if flags&syscall.MSG_TRUNC != 0 {
					continue
				}
				if flags&syscall.MSG_CTRUNC != 0 {
					p.integrated.reportUDPFailure(errors.New("truncated UDP packet info"))
					continue
				}
				control, err = udpReplyControl(append([]byte(nil), oob[:oobn]...), src.Addr().Is6())
				if err != nil {
					p.integrated.reportUDPFailure(err)
					continue
				}
			}
		}
		if err != nil {
			if p.integrated != nil {
				p.integrated.reportUDPFailure(err)
			}
			return
		}
		if !contains(p.Allowed, src.Addr()) || n < 12 {
			continue
		}
		if !acquireRelaySlot(p.integrated, slots, src.Addr(), "udp") {
			continue
		}
		msg := append([]byte(nil), b[:n]...)
		go func() {
			defer releaseRelaySlot(p.integrated, slots, src.Addr(), "udp")
			response, err := p.forward("udp", src.Addr(), mark, msg)
			if p.integrated != nil && p.integrated.diagnostics != nil {
				p.integrated.diagnostics.observeDNS(p.relay, "udp", src, msg, response, err)
			}
			if err != nil {
				if p.integrated == nil || errors.Is(err, errMalformedDNSPacket) {
					return
				}
				response = dnsServerFailure(msg)
				if response == nil {
					return
				}
			}
			if p.integrated == nil {
				c.WriteToUDPAddrPort(response, src)
			} else if _, _, err := c.WriteMsgUDPAddrPort(response, control, src); err != nil {
				if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) {
					p.integrated.noteOverloadAt("udp", "reply", "socket_buffer")
				} else {
					p.integrated.reportUDPFailure(err)
				}
			}
		}()
	}
}
func serveTCP(l *net.TCPListener, p profile, mark int, slots chan struct{}) {
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			return
		}
		src := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		if !contains(p.Allowed, src) {
			c.Close()
			continue
		}
		if !acquireRelaySlot(p.integrated, slots, src, "tcp") {
			c.Close()
			continue
		}
		go func() {
			defer func() { releaseRelaySlot(p.integrated, slots, src, "tcp"); c.Close() }()
			for {
				c.SetDeadline(time.Now().Add(15 * time.Second))
				msg, err := readFrame(c)
				if err != nil {
					return
				}
				response, err := p.forward("tcp", src, mark, msg)
				if p.integrated != nil && p.integrated.diagnostics != nil {
					p.integrated.diagnostics.observeDNS(p.relay, "tcp", c.RemoteAddr().(*net.TCPAddr).AddrPort(), msg, response, err)
				}
				if err != nil {
					if p.integrated == nil || errors.Is(err, errMalformedDNSPacket) {
						return
					}
					response = dnsServerFailure(msg)
					if response == nil {
						return
					}
				}
				if writeFrame(c, response) != nil {
					return
				}
			}
		}()
	}
}
func relayMain() {
	if len(os.Args) > 1 && os.Args[1] == "integrated" {
		if err := integratedMain(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	path := flag.String("config", "", "JSON configuration path")
	check := flag.Bool("check", false, "validate configuration and exit")
	flag.Parse()
	if *path == "" {
		log.Fatal("-config is required")
	}
	f, err := os.Open(*path)
	if err != nil {
		log.Fatal(err)
	}
	var cfg config
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	err = dec.Decode(&cfg)
	f.Close()
	if err != nil {
		log.Fatal(err)
	}
	if len(cfg.Profiles) == 0 {
		log.Fatal("no profiles")
	}
	for i := range cfg.Profiles {
		if err = cfg.Profiles[i].prepare(); err != nil {
			log.Fatal(err)
		}
	}
	if *check {
		return
	}
	slots := make(chan struct{}, 256)
	for _, p := range cfg.Profiles {
		addr, err := net.ResolveTCPAddr("tcp", p.Listen)
		if err != nil {
			log.Fatal(err)
		}
		tcp, err := net.ListenTCP("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone})
		if err != nil {
			tcp.Close()
			log.Fatal(err)
		}
		go serveTCP(tcp, p, cfg.Mark, slots)
		go serveUDP(udp, p, cfg.Mark, slots)
	}
	select {}
}
