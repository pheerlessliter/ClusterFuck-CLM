package aws

import (
	"context"
	"errors"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"golang.org/x/sync/errgroup"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// readInventory reads what ACM has already collected from the organization's
// accounts. Each deployment has the same ID as when its account is read
// directly, so changing how an integration reads AWS keeps its history.
func (c *Client) readInventory(ctx context.Context, client *acm.Client, save func(integrations.Deployment) error) error {
	setup, err := client.GetInventoryConfiguration(ctx, &acm.GetInventoryConfigurationInput{})
	if err != nil {
		return err
	}
	if s := setup.Configuration; s != nil && s.Status == types.InventoryStatusDisabled {
		return errors.New("the ACM inventory is turned off, so what it holds is out of date")
	}
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(parallel)
	pages := acm.NewSearchInventoryPaginator(client, &acm.SearchInventoryInput{
		MaxResults: sdk.Int32(100),
		Filter: &types.InventoryFilterStatementMemberFilter{
			Value: &types.InventoryFilterPredicateMemberRelatedResourceType{Value: types.RelatedResourceTypeAcmCertificate},
		},
	})
	for pages.HasMorePages() && ctx.Err() == nil {
		page, err := pages.NextPage(ctx)
		if err != nil {
			// A failed read cancels this one too, and is the one to report.
			group.Go(func() error { return err })
			break
		}
		for _, cert := range page.Certificates {
			group.Go(func() error {
				err := c.readHolders(ctx, client, cert, save)
				if isNotFound(err) { // dropped from the inventory a moment ago
					return nil
				}
				return err
			})
		}
	}
	return group.Wait()
}

// readHolders saves a deployment for each ACM certificate that holds cert now.
// The same certificate is often imported into several accounts.
func (c *Client) readHolders(ctx context.Context, client *acm.Client, cert types.InventoryCertificate, save func(integrations.Deployment) error) error {
	var holders []types.InventoryRelatedResource
	for pages := acm.NewListInventoryRelatedResourcesPaginator(client, &acm.ListInventoryRelatedResourcesInput{
		CertificateIdentifier: cert.Identifier, MaxResults: sdk.Int32(100),
	}); pages.HasMorePages(); {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, r := range page.RelatedResources {
			if r.ResourceType == types.RelatedResourceTypeAcmCertificate && r.AssociationStatus != types.InventoryAssociationStatusReplaced {
				holders = append(holders, r)
			}
		}
	}
	if len(holders) == 0 {
		return nil
	}
	var usages []types.InventoryUsage
	for pages := acm.NewListInventoryUsagesPaginator(client, &acm.ListInventoryUsagesInput{
		CertificateIdentifier: cert.Identifier, MaxResults: sdk.Int32(100),
	}); pages.HasMorePages(); {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		usages = append(usages, page.Usages...)
	}
	for _, r := range holders {
		where, err := arn.Parse(sdk.ToString(r.ResourceArn))
		if err != nil {
			return err
		}
		h := holder(cert, r, usages, where)
		if !h.inUse && !h.exported && h.endsAt != nil && !h.endsAt.After(c.now()) {
			continue
		}
		if err := save(h.deployment(account{id: where.AccountID}, where.Region, c.now())); err != nil {
			return err
		}
	}
	return nil
}

func holder(cert types.InventoryCertificate, r types.InventoryRelatedResource, usages []types.InventoryUsage, where arn.ARN) held {
	h := held{arn: sdk.ToString(r.ResourceArn), kind: string(r.IssuanceType)}
	if cert.Identity != nil {
		h.names = cert.Identity.Identifiers
	}
	if x := cert.X509Details; x != nil {
		h.endsAt = x.NotAfter
		h.names = x.SubjectAlternativeNames
	}
	if len(h.names) > 0 {
		h.name = h.names[0]
	}
	if m, ok := r.Metadata.(*types.InventoryRelatedResourceMetadataMemberAcmCertificate); ok {
		v := m.Value
		h.status, h.kind = string(v.Status), string(v.Type)
		h.eligible = v.RenewalEligibility == types.AcmRenewalEligibilityEligible
		h.inUse = sdk.ToInt64(v.InUseByCount) > 0
		if name := sdk.ToString(v.DomainName); name != "" {
			h.name = name
		}
		if s := v.RenewalSummary; s != nil {
			h.renewal, h.failure = string(s.RenewalStatus), string(s.RenewalStatusReason)
		}
	}
	for _, u := range usages {
		// A use without an account or Region could be of any holder.
		if id := sdk.ToString(u.AccountId); id != "" && id != where.AccountID {
			continue
		}
		if region := sdk.ToString(u.Region); region != "" && region != where.Region {
			continue
		}
		h.inUse = true
		switch t := u.Target.(type) {
		case *types.UsageTargetMemberArn:
			h.users = append(h.users, t.Value)
		case *types.UsageTargetMemberResourceIdentifier:
			h.users = append(h.users, sdk.ToString(t.Value.Value))
		}
	}
	return h
}
