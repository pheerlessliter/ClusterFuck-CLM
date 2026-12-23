// Package dnshost finds out who hosts the DNS of a domain, from what anyone
// can see in the public DNS.
package dnshost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// Resolver is the part of net.Resolver that this needs.
type Resolver interface {
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	// PublicTXT returns the TXT records of a name. It asks the nameservers
	// themselves if it can, because everyone else may keep an old answer.
	PublicTXT(ctx context.Context, nameservers []string, name string) ([]string, error)
}

// Network is a Resolver that uses the real DNS.
type Network struct {
	*net.Resolver
	// Servers are the addresses and ports that Resolver uses.
	Servers []string
	// Control can refuse the address of a nameserver, as in net.Dialer.
	Control func(network, address string, c syscall.RawConn) error
}

// SystemServers are the DNS servers that this machine is set up with.
func SystemServers() []string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return []string{"127.0.0.1:53"} // what net.Resolver does then
	}
	var out []string
	for _, s := range cfg.Servers {
		out = append(out, net.JoinHostPort(s, cfg.Port))
	}
	return out
}

// LookupCNAME returns what a name is an alias for, or the name itself. Unlike
// that of net.Resolver, it also finds an alias for a name that does not exist.
func (n Network) LookupCNAME(ctx context.Context, name string) (string, error) {
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeCNAME)
	err := errors.New("no DNS server is set up")
	for _, server := range n.Servers {
		for _, network := range []string{"udp", "tcp"} { // some firewalls only let one through
			var answer *dns.Msg
			answer, _, err = (&dns.Client{Net: network, Timeout: 4 * time.Second}).ExchangeContext(ctx, q, server)
			if err != nil || answer.Truncated {
				continue
			}
			if answer.Rcode != dns.RcodeSuccess && answer.Rcode != dns.RcodeNameError {
				err = fmt.Errorf("the DNS server answered %s for %s", dns.RcodeToString[answer.Rcode], name)
				break
			}
			for _, rr := range answer.Answer {
				if alias, ok := rr.(*dns.CNAME); ok && strings.EqualFold(alias.Hdr.Name, q.Question[0].Name) {
					return alias.Target, nil
				}
			}
			return name, nil
		}
	}
	return "", err
}

func (n Network) PublicTXT(ctx context.Context, nameservers []string, name string) ([]string, error) {
	for _, ns := range nameservers[:min(len(nameservers), 3)] {
		direct := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second, Control: n.Control, Resolver: n.Resolver}).DialContext(ctx, network, net.JoinHostPort(ns, "53"))
		}}
		if found, err := lookupTXT(ctx, direct, name); err == nil {
			return found, nil
		}
	}
	// A closed network may only let its own server out.
	return lookupTXT(ctx, n.Resolver, name)
}

func lookupTXT(ctx context.Context, r *net.Resolver, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	found, err := r.LookupTXT(ctx, name+".")
	var failure *net.DNSError
	if errors.As(err, &failure) && failure.IsNotFound {
		return nil, nil
	}
	return found, err
}

// Follow returns the name that an alias ends at, or the name itself.
func Follow(ctx context.Context, r Resolver, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for range 8 {
		target, err := r.LookupCNAME(ctx, name+".")
		if err != nil {
			return "", err
		}
		target = strings.ToLower(strings.TrimSuffix(target, "."))
		if target == name {
			return name, nil
		}
		name = target
	}
	return "", errors.New("the alias leads in circles")
}

// Host is where the DNS records of a domain live. It is empty if the domain
// has no nameservers.
type Host struct {
	Zone        string
	Nameservers []string
}

// Works tells whether r can look up public names at all. On a closed network
// every name seems not to exist, which says nothing about the domains.
func Works(ctx context.Context, r Resolver) bool {
	ns, err := lookup(ctx, r, "com", true)
	return err == nil && len(ns) > 0
}

// Find looks for the closest zone at or above the domain. An error means that
// the answer is not known, not that there is none.
func Find(ctx context.Context, r Resolver, domain string) (Host, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(domain, "*."), "."))
	top, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return Host{}, err
	}
	for {
		ns, err := lookup(ctx, r, name, name == top)
		if err != nil {
			return Host{}, err
		}
		if len(ns) > 0 {
			return Host{name, ns}, nil
		}
		if name == top {
			return Host{}, nil
		}
		_, name, _ = strings.Cut(name, ".")
	}
}

func lookup(ctx context.Context, r Resolver, name string, top bool) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// The final dot keeps the server's own search domains out of it.
	if !top {
		// An alias answers with the nameservers of what it points to.
		if target, err := r.LookupCNAME(ctx, name+"."); err == nil && !strings.EqualFold(strings.TrimSuffix(target, "."), name) {
			return nil, nil
		}
	}
	found, err := r.LookupNS(ctx, name+".")
	var failure *net.DNSError
	if errors.As(err, &failure) && failure.IsNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ns := range found {
		out = append(out, strings.ToLower(strings.TrimSuffix(ns.Host, ".")))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

var providers = []struct{ mark, name string }{
	{".awsdns-", "Route 53"},
	{".nsone.net", "NS1"},
	{".ns.cloudflare.com", "Cloudflare"},
	{".akam.net", "Akamai"},
	{".azure-dns.", "Azure DNS"},
	{".googledomains.com", "Google Cloud DNS"},
	{".ultradns.", "UltraDNS"},
	{".markmonitor.", "MarkMonitor"},
	{".domaincontrol.com", "GoDaddy"},
}

// Provider names who runs the nameservers. For ones it does not know, that is
// their own domain.
func Provider(nameservers []string) string {
	var names []string
	for _, ns := range nameservers {
		name := ns
		if d, err := publicsuffix.EffectiveTLDPlusOne(ns); err == nil {
			name = d
		}
		for _, p := range providers {
			if strings.Contains(ns, p.mark) {
				name = p.name
			}
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return strings.Join(names, " and ")
}
