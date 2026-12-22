package aws

import (
	"context"
	"errors"
	"slices"
	"strings"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// Writer is a Client that may write validation records in Route 53.
type Writer struct{ *Client }

var _ integrations.RecordWriter = Writer{}

func (w Writer) AddTXT(ctx context.Context, z integrations.Zone, name, value string) error {
	return w.changeTXT(ctx, z, name, func(old []types.ResourceRecord) []types.ResourceRecord {
		if slices.ContainsFunc(old, holds(value)) {
			return old
		}
		return append(slices.Clone(old), types.ResourceRecord{Value: sdk.String(`"` + value + `"`)})
	})
}

func (w Writer) RemoveTXT(ctx context.Context, z integrations.Zone, name, value string) error {
	return w.changeTXT(ctx, z, name, func(old []types.ResourceRecord) []types.ResourceRecord {
		return slices.DeleteFunc(slices.Clone(old), holds(value))
	})
}

func holds(value string) func(types.ResourceRecord) bool {
	return func(r types.ResourceRecord) bool { return sdk.ToString(r.Value) == `"`+value+`"` }
}

// changeTXT replaces the values of one record. Route 53 refuses the whole
// change if someone else has changed the record in the meantime.
func (w Writer) changeTXT(ctx context.Context, z integrations.Zone, name string, change func([]types.ResourceRecord) []types.ResourceRecord) error {
	zone, err := arn.Parse(z.ExternalID)
	if err != nil {
		return err
	}
	id := strings.TrimPrefix(zone.Resource, "hostedzone/")
	cfg, err := w.config(ctx)
	if err != nil {
		return err
	}
	own, err := self(ctx, cfg)
	if err != nil {
		return plain(err)
	}
	if cfg, err = w.inAccount(ctx, cfg, own, zone.AccountID); err != nil {
		return plain(err)
	}
	client := route53.NewFromConfig(cfg)
	// The list starts at this name, so the record is the first one if it exists.
	page, err := client.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
		HostedZoneId: &id, StartRecordName: &name, StartRecordType: types.RRTypeTxt, MaxItems: sdk.Int32(1),
	})
	if err != nil {
		return plain(err)
	}
	record := types.ResourceRecordSet{Name: &name, Type: types.RRTypeTxt, TTL: sdk.Int64(60)}
	var changes []types.Change
	if len(page.ResourceRecordSets) > 0 {
		old := page.ResourceRecordSets[0]
		if old.Type == types.RRTypeTxt && strings.EqualFold(strings.TrimSuffix(sdk.ToString(old.Name), "."), name) {
			if old.SetIdentifier != nil || old.AliasTarget != nil {
				return errors.New("Route 53 already has a TXT record with that name and a routing policy, which this cannot change")
			}
			record = old
			changes = append(changes, types.Change{Action: types.ChangeActionDelete, ResourceRecordSet: &old})
		}
	}
	before := record.ResourceRecords
	after := change(before)
	if len(after) == len(before) {
		return nil
	}
	if len(after) > 0 {
		record.ResourceRecords = after
		changes = append(changes, types.Change{Action: types.ChangeActionCreate, ResourceRecordSet: &record})
	}
	_, err = client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: &id, ChangeBatch: &types.ChangeBatch{Comment: sdk.String("Domain validation by ClusterFuck CLM"), Changes: changes},
	})
	return plain(err)
}
