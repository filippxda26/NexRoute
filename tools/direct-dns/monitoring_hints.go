package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

type dnsAddressHint struct {
	Address string `json:"address"`
	Expires int64  `json:"expires"`
}

// Read a DNS name, allowing bounded compression pointers. Return the next
// position in the original field, not the position reached by a pointer.
func monitorName(msg []byte, pos int) (string, int, bool) {
	next := -1
	labels := []string{}
	size := 0
	for steps := 0; steps < 128; steps++ {
		if pos < 0 || pos >= len(msg) {
			return "", 0, false
		}
		n := int(msg[pos])
		pos++
		if n == 0 {
			if next < 0 {
				next = pos
			}
			return strings.ToLower(strings.Join(labels, ".")), next, true
		}
		if n&0xc0 == 0xc0 {
			if pos >= len(msg) {
				return "", 0, false
			}
			if next < 0 {
				next = pos + 1
			}
			pos = ((n & 0x3f) << 8) | int(msg[pos])
			continue
		}
		if n > 63 || pos+n > len(msg) {
			return "", 0, false
		}
		size += n + 1
		if size > 254 {
			return "", 0, false
		}
		for _, b := range msg[pos : pos+n] {
			if b < 33 || b > 126 || b == '.' || b == '\\' {
				return "", 0, false
			}
		}
		labels = append(labels, string(msg[pos:pos+n]))
		pos += n
	}
	return "", 0, false
}

type monitorRR struct {
	owner, target string
	address       netip.Addr
	ttl           uint32
}

// Hints are conservative: only address answers for the queried name or an
// unambiguous CNAME chain, never authority/additional-section glue.
func nativeAddressHints(name string, msg []byte, now time.Time) []dnsAddressHint {
	if len(msg) < 12 || msg[2]&0x82 != 0x80 || msg[3]&0x0f != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return nil
	}
	questionName, pos, ok := monitorName(msg, 12)
	if !ok || questionName != name || pos+4 > len(msg) || binary.BigEndian.Uint16(msg[pos+2:pos+4]) != 1 {
		return nil
	}
	pos += 4
	count := int(binary.BigEndian.Uint16(msg[6:8]))
	if count > 256 {
		return nil
	}
	var records []monitorRR
	for i := 0; i < count; i++ {
		owner, next, ok := monitorName(msg, pos)
		if !ok || next+10 > len(msg) {
			return nil
		}
		kind := binary.BigEndian.Uint16(msg[next:next+2])
		class := binary.BigEndian.Uint16(msg[next+2:next+4])
		ttl := binary.BigEndian.Uint32(msg[next+4:next+8])
		size := int(binary.BigEndian.Uint16(msg[next+8:next+10]))
		pos = next + 10 + size
		if pos > len(msg) {
			return nil
		}
		if class != 1 {
			continue
		}
		rr := monitorRR{owner: owner, ttl: ttl}
		switch {
		case kind == 5:
			target, end, valid := monitorName(msg, next+10)
			if !valid || end != pos {
				return nil
			}
			rr.target = target
		case kind == 1 && size == 4, kind == 28 && size == 16:
			rr.address, _ = netip.AddrFromSlice(msg[next+10:pos])
		default:
			continue
		}
		records = append(records, rr)
	}
	// Limit correlation to five minutes even if the resolver gives a longer TTL.
	minTTL := uint32(300)
	seen := map[string]bool{}
	for {
		if seen[name] {
			return nil
		}
		seen[name] = true
		target := ""
		for _, rr := range records {
			if rr.owner == name && rr.target != "" {
				if target != "" && target != rr.target {
					return nil
				}
				target = rr.target
				minTTL = min(minTTL, rr.ttl)
			}
		}
		if target == "" {
			break
		}
		name = target
	}
	hints := []dnsAddressHint{}
	for _, rr := range records {
		if rr.owner != name || !rr.address.IsValid() {
			continue
		}
		ttl := min(minTTL, rr.ttl)
		if ttl == 0 {
			continue
		}
		hints = append(hints, dnsAddressHint{
			Address: rr.address.Unmap().String(),
			Expires: now.Add(time.Duration(ttl) * time.Second).UnixMilli(),
		})
		if len(hints) >= 16 {
			break
		}
	}
	return hints
}
