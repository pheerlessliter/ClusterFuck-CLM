// Package netscan works out what a scan of a network has to try. The server
// and the scanners both use it, so that they agree on how far a scan is.
package netscan

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MaxAddresses is a limit on one scanner, to catch a mistyped prefix.
const MaxAddresses = 1 << 20

// Plan is every address and port to try, in a fixed order: all addresses on
// the first port, then all on the next. That spreads the load over the hosts.
type Plan struct {
	spans     []span
	ports     []uint16
	addresses int64
}

// span is a run of addresses that share their first 8 bytes. IPv4 addresses
// are in their IPv4-mapped form.
type span struct{ high, first, last uint64 }

// NewPlan reads ranges such as 10.1.0.0/24, 10.1.0.5-10.1.0.20 or 10.1.0.5, and
// ports such as "443, 8000-8100" or "all".
func NewPlan(ranges, excluded []string, ports string, allowLocal bool) (*Plan, error) {
	p := &Plan{}
	for _, text := range ranges {
		s, err := parseRange(text)
		if err != nil {
			return nil, err
		}
		if !allowLocal && s.local() {
			return nil, fmt.Errorf("%q has loopback, link-local or multicast addresses, which cannot be scanned", text)
		}
		// Also keeps the sum below from overflowing.
		if s.last-s.first >= MaxAddresses {
			return nil, errTooMany
		}
		p.spans = append(p.spans, s)
	}
	p.spans = merge(p.spans)
	for _, text := range excluded {
		s, err := parseRange(text)
		if err != nil {
			return nil, err
		}
		p.spans = subtract(p.spans, s)
	}
	for _, s := range p.spans {
		p.addresses += s.size()
	}
	if p.addresses == 0 {
		return nil, errors.New("there is no address left to scan")
	}
	if p.addresses > MaxAddresses {
		return nil, errTooMany
	}
	var err error
	p.ports, err = parsePorts(ports)
	return p, err
}

var errTooMany = fmt.Errorf("that is more than %d addresses. Split it over several scanners", MaxAddresses)

// Size is how many connections one scan tries.
func (p *Plan) Size() int64 { return p.addresses * int64(len(p.ports)) }

// At returns number i, from 0 up to Size.
func (p *Plan) At(i int64) netip.AddrPort {
	port := p.ports[i/p.addresses]
	i %= p.addresses
	for _, s := range p.spans {
		if i < s.size() {
			var b [16]byte
			binary.BigEndian.PutUint64(b[:8], s.high)
			binary.BigEndian.PutUint64(b[8:], s.first+uint64(i))
			return netip.AddrPortFrom(netip.AddrFrom16(b).Unmap(), port)
		}
		i -= s.size()
	}
	panic("netscan: position outside the plan")
}

func (p *Plan) Contains(a netip.AddrPort) bool {
	high, low := split(a.Addr())
	_, ok := slices.BinarySearch(p.ports, a.Port())
	return ok && slices.ContainsFunc(p.spans, func(s span) bool { return s.high == high && s.first <= low && low <= s.last })
}

func split(a netip.Addr) (high, low uint64) {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
}

func (s span) size() int64 { return int64(s.last-s.first) + 1 }

func (s span) overlaps(o span) bool {
	return s.high == o.high && s.first <= o.last && o.first <= s.last
}

func parseRange(text string) (span, error) {
	text = strings.TrimSpace(text)
	bad := fmt.Errorf("%q is not an address, a range such as 10.1.0.5-10.1.0.20, or a subnet such as 10.1.0.0/24", text)
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return span{}, bad
		}
		// Bits that are free, which are always at the end of the 16 bytes.
		free := prefix.Addr().BitLen() - prefix.Bits()
		if free > 63 {
			return span{}, fmt.Errorf("%q is too large", text)
		}
		high, first := split(prefix.Masked().Addr())
		return span{high, first, first | (1<<free - 1)}, nil
	}
	from, to, isRange := strings.Cut(text, "-")
	if !isRange {
		to = from
	}
	a, err1 := netip.ParseAddr(strings.TrimSpace(from))
	b, err2 := netip.ParseAddr(strings.TrimSpace(to))
	if err1 != nil || err2 != nil || a.Zone() != "" || b.Zone() != "" || a.Unmap().Is4() != b.Unmap().Is4() {
		return span{}, bad
	}
	high, first := split(a)
	otherHigh, last := split(b)
	if high != otherHigh || last < first {
		return span{}, bad
	}
	return span{high, first, last}, nil
}

// local reports whether any address is one that a scan must not reach.
func (s span) local() bool {
	for _, text := range []string{"127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32", "224.0.0.0/4", "::/127"} {
		if l, _ := parseRange(text); s.overlaps(l) {
			return true
		}
	}
	top := s.high >> 48
	return top&0xff00 == 0xff00 || top&0xffc0 == 0xfe80 // multicast and link-local
}

func merge(in []span) (out []span) {
	slices.SortFunc(in, func(a, b span) int { return cmp.Or(cmp.Compare(a.high, b.high), cmp.Compare(a.first, b.first)) })
	for _, s := range in {
		if n := len(out); n > 0 && out[n-1].overlaps(s) {
			out[n-1].last = max(out[n-1].last, s.last)
			continue
		}
		out = append(out, s)
	}
	return out
}

func subtract(in []span, gone span) (out []span) {
	for _, s := range in {
		if !s.overlaps(gone) {
			out = append(out, s)
			continue
		}
		if s.first < gone.first {
			out = append(out, span{s.high, s.first, gone.first - 1})
		}
		if gone.last < s.last {
			out = append(out, span{s.high, gone.last + 1, s.last})
		}
	}
	return out
}

// Network printers print whatever they receive on these ports.
const firstPrinter, lastPrinter = 9100, 9107

// parsePorts leaves out the printer ports, unless they are listed one by one.
func parsePorts(text string) ([]uint16, error) {
	if strings.EqualFold(strings.TrimSpace(text), "all") {
		text = "1-65535"
	}
	wanted := map[uint16]bool{}
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		from, to, isRange := strings.Cut(part, "-")
		if !isRange {
			to = from
		}
		first, err1 := strconv.ParseUint(from, 10, 16)
		last, err2 := strconv.ParseUint(to, 10, 16)
		if err1 != nil || err2 != nil || first == 0 || last < first {
			return nil, fmt.Errorf("%q is not a port from 1 to 65535, or a range such as 8000-8100", part)
		}
		for n := first; n <= last; n++ {
			if !isRange || n < firstPrinter || n > lastPrinter {
				wanted[uint16(n)] = true
			}
		}
	}
	if len(wanted) == 0 {
		return nil, errors.New("enter at least one port")
	}
	ports := make([]uint16, 0, len(wanted))
	for n := range wanted {
		ports = append(ports, n)
	}
	slices.Sort(ports)
	return ports, nil
}
