// Package dnshost finds out who hosts the DNS of a domain, from what anyone
// can see in the public DNS.
package dnshost

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Resolver is the part of net.Resolver that this needs.
type Resolver interface {
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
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
