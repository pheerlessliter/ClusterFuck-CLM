package netscan

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestPlan(t *testing.T) {
	for _, c := range []struct {
		ranges, excluded []string
		ports            string
		want             string
	}{
		{[]string{"10.1.0.0/30"}, nil, "443", "10.1.0.0:443 10.1.0.1:443 10.1.0.2:443 10.1.0.3:443"},
		{[]string{"10.1.0.9", "10.1.0.8 - 10.1.0.10", "10.1.0.10/32"}, []string{"10.1.0.9"}, "8443, 443", "10.1.0.8:443 10.1.0.10:443 10.1.0.8:8443 10.1.0.10:8443"},
		{[]string{"10.0.255.255-10.1.0.0"}, []string{"192.168.0.0/16"}, "1-2", "10.0.255.255:1 10.1.0.0:1 10.0.255.255:2 10.1.0.0:2"},
		{[]string{"fd00::1/127", "10.0.0.1"}, nil, "443", "10.0.0.1:443 [fd00::]:443 [fd00::1]:443"},
		{[]string{"10.0.0.1"}, nil, "9099-9108", "10.0.0.1:9099 10.0.0.1:9108"},
		{[]string{"10.0.0.1"}, nil, "9100", "10.0.0.1:9100"},
	} {
		p, err := NewPlan(c.ranges, c.excluded, c.ports, false)
		if err != nil {
			t.Fatal(c.ranges, err)
		}
		var got []string
		for i := range p.Size() {
			a := p.At(i)
			if !p.Contains(a) {
				t.Errorf("%v does not contain %v", c.ranges, a)
			}
			got = append(got, a.String())
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%v: got %v, want %s", c.ranges, got, c.want)
		}
	}
	p, err := NewPlan([]string{"10.0.0.0/12"}, []string{"10.0.0.0/24"}, "all", false)
	if err != nil || p.Size() != (1<<20-256)*(65535-8) {
		t.Fatal(p, err)
	}
	if last := p.At(p.Size() - 1); last != netip.MustParseAddrPort("10.15.255.255:65535") {
		t.Fatal(last)
	}
	for _, a := range []string{"10.0.0.5:443", "10.16.0.0:443", "10.0.1.0:9100", "[fd00::1]:443"} {
		if p.Contains(netip.MustParseAddrPort(a)) {
			t.Errorf("contains %s", a)
		}
	}
}

func TestPlanRefuses(t *testing.T) {
	for _, text := range []string{"", "example.com", "10.0.0.0/33", "10.0.0.9-10.0.0.1", "10.0.0.1-fd00::1", "10.0.0.0/11", "fd00::/48", "fe80::1%eth0",
		"127.0.0.1", "126.0.0.0-128.0.0.0", "169.254.169.254", "::ffff:169.254.169.254", "0.0.0.0", "::1", "fe80::1", "ff02::1", "239.0.0.1"} {
		if _, err := NewPlan([]string{text}, nil, "443", false); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
	for _, ports := range []string{"", "0", "65536", "9-1", "https", "9100-9107"} {
		if _, err := NewPlan([]string{"10.0.0.1"}, nil, ports, false); err == nil {
			t.Errorf("ports %q were accepted", ports)
		}
	}
	if _, err := NewPlan([]string{"10.0.0.1"}, []string{"10.0.0.0/8"}, "443", false); err == nil {
		t.Error("nothing to scan was accepted")
	}
	half := []string{"10.0.0.0/12", "10.16.0.0/12"}
	if _, err := NewPlan(half, nil, "443", false); err == nil {
		t.Error("too many addresses were accepted")
	}
	if p, err := NewPlan([]string{"127.0.0.1"}, nil, "443", true); err != nil || !slices.Equal(p.ports, []uint16{443}) {
		t.Error(p, err)
	}
}
