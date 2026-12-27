package cloudflare

import (
	"context"
	"net/url"
	"strings"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// DNSKind is apart from Kind because many use only one of the two. A partial
// zone has its certificates at Cloudflare and its DNS somewhere else.
var DNSKind = integrations.Kind{
	ID:          "cloudflare_dns",
	Name:        "Cloudflare DNS",
	Category:    integrations.CategoryDNS,
	APIs:        []integrations.API{{Name: "Cloudflare", Version: version}},
	Description: "Reads which DNS zones Cloudflare hosts, so that each domain shows where its records live. It can prove to a CA that a domain is yours, once you turn that on.",
	Permissions: []integrations.Permission{
		{Name: "Zone: Zone: Read", Why: "Lists your zones."},
		{Name: "Zone: DNS: Edit", Why: "Adds and removes validation records.", When: "you turn on validation records"},
	},
	Fields: []integrations.Field{
		{Name: "token", Label: "API token", Secret: true, Help: "It covers the zones you choose under Zone Resources. For zones in several accounts, choose All zones."},
		integrations.WritingField,
	},
	Connect: func(s map[string]string) (any, error) {
		d := DNS{New(api, s["token"])}
		if s[integrations.WritingSetting] == integrations.WritingOn {
			return Writer{d}, nil
		}
		return d, nil
	},
}

// DNS lists the zones whose DNS records are at Cloudflare.
type DNS struct{ c *Client }

// Writer is a DNS that may write validation records.
type Writer struct{ DNS }

var (
	_ integrations.ZoneLister   = DNS{}
	_ integrations.RecordWriter = Writer{}
)

func (d DNS) Zones(ctx context.Context) ([]integrations.Zone, error) {
	zones, err := d.c.zones(ctx)
	if err != nil {
		return nil, err
	}
	var out []integrations.Zone
	for _, z := range zones {
		if z.Type == "partial" { // its records are not in use
			continue
		}
		out = append(out, integrations.Zone{
			ExternalID: z.ID, Name: strings.ToLower(z.Name), Place: z.Account.Name,
			Nameservers: append(z.NameServers, z.VanityNameServers...),
		})
	}
	return out, nil
}

type record struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
}

// find returns the records with this value. Each value is a record of its own.
func (w Writer) find(ctx context.Context, path, name, value string) (out []record, err error) {
	records, err := all[record](ctx, w.c, path, "&type=TXT&name.exact="+url.QueryEscape(name))
	for _, r := range records {
		// Quotes are how Cloudflare wants it, but it also keeps values without.
		if r.Type == "TXT" && strings.EqualFold(r.Name, name) && strings.Trim(r.Content, `"`) == value {
			out = append(out, r)
		}
	}
	return out, err
}

func recordsPath(z integrations.Zone) string {
	return "/zones/" + url.PathEscape(z.ExternalID) + "/dns_records"
}

func (w Writer) AddTXT(ctx context.Context, z integrations.Zone, name, value string) error {
	found, err := w.find(ctx, recordsPath(z), name, value)
	if err != nil || len(found) > 0 {
		return err
	}
	return w.c.rest.Change(ctx, "POST", recordsPath(z), record{Type: "TXT", Name: name, Content: `"` + value + `"`, TTL: 60}, nil)
}

func (w Writer) RemoveTXT(ctx context.Context, z integrations.Zone, name, value string) error {
	found, err := w.find(ctx, recordsPath(z), name, value)
	if err != nil {
		return err
	}
	for _, r := range found {
		if err := w.c.rest.Change(ctx, "DELETE", recordsPath(z)+"/"+url.PathEscape(r.ID), nil, nil); err != nil {
			return err
		}
	}
	return nil
}
