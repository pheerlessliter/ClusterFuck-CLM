package aws

import (
	"context"
	"strings"
	"sync"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// Zones lists the public Route 53 zones of every account that is read
// directly. The organization's ACM inventory has nothing like it.
func (c *Client) Zones(ctx context.Context) ([]integrations.Zone, error) {
	if !c.zones || c.scope == inventory {
		return nil, nil
	}
	cfg, err := c.config(ctx)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var out []integrations.Zone
	// Route 53 has no Regions, and neither do the ARNs of its zones.
	err = c.everyAccount(ctx, cfg, []string{""}, func(ctx context.Context, cfg sdk.Config, a account, _ string) error {
		client := route53.NewFromConfig(cfg)
		for pages := route53.NewListHostedZonesPaginator(client, nil); pages.HasMorePages(); {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, z := range page.HostedZones {
				if z.Config != nil && z.Config.PrivateZone {
					continue // no CA can see it
				}
				id := strings.TrimPrefix(sdk.ToString(z.Id), "/hostedzone/")
				detail, err := client.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: &id})
				if err != nil {
					return err
				}
				zone := integrations.Zone{
					ExternalID: "arn:aws:route53::" + a.id + ":hostedzone/" + id,
					Name:       strings.ToLower(strings.TrimSuffix(sdk.ToString(z.Name), ".")),
					Place:      a.String(),
				}
				if detail.DelegationSet != nil {
					zone.Nameservers = detail.DelegationSet.NameServers
				}
				mu.Lock()
				out = append(out, zone)
				mu.Unlock()
			}
		}
		return nil
	})
	return out, err
}
