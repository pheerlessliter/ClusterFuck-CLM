package aws

import (
	"maps"

	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// DNSKind is Route 53 by itself, for zones in other accounts than the
// certificates, or behind credentials that may do less. Kind can read zones too.
var DNSKind = integrations.Kind{
	ID:       "route53",
	Name:     "Amazon Route 53",
	Category: integrations.CategoryDNS,
	APIs: []integrations.API{
		{Name: "Route 53", Version: route53.ServiceAPIVersion},
		{Name: "Organizations", Version: organizations.ServiceAPIVersion}, {Name: "STS", Version: sts.ServiceAPIVersion},
	},
	Description: "Reads which DNS zones Route 53 hosts, and in which account, so that each domain shows where its records live. Covers one account or a whole organization. It can prove to a CA that a domain is yours, once you turn that on.",
	Permissions: []integrations.Permission{
		{Name: "route53:ListHostedZones, route53:GetHostedZone", Why: "Lists your zones and their nameservers."},
		{Name: "sts:AssumeRole", Why: "Lets the credentials use the role in each account.", When: "you enter a role"},
		{Name: "organizations:ListAccounts", Why: "Finds every account.", When: "you read the whole organization"},
		{Name: "route53:ListResourceRecordSets, route53:ChangeResourceRecordSets", Why: "Adds and removes validation records.", When: "you turn on validation records"},
	},
	Fields: []integrations.Field{
		{Name: "scope", Label: "What to read", Options: []string{listed, organization}},
		integrations.WritingField,
		accountsField, roleField, externalIDField, keyIDField, secretKeyField,
	},
	Connect: func(s map[string]string) (any, error) {
		s = maps.Clone(s)
		// Route 53 has no Regions, but its requests are signed for this one.
		s["regions"], s["dns"] = "us-east-1", readZones
		c, err := New(s)
		if err != nil {
			return nil, err
		}
		// Only these methods, because a Client lists certificates as well.
		zones := struct{ integrations.ZoneLister }{c}
		if s[integrations.WritingSetting] != integrations.WritingOn {
			return zones, nil
		}
		return struct {
			integrations.ZoneLister
			integrations.RecordWriter
		}{c, Writer{c}}, nil
	},
}
