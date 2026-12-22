package aws

import (
	"fmt"
	"slices"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// held is what ACM says about one certificate it holds, whether it came from
// the account itself or from the organization's inventory.
type held struct {
	arn, name string
	names     []string
	endsAt    *time.Time
	status    string
	kind      string // IMPORTED, AMAZON_ISSUED or PRIVATE
	eligible  bool   // whether ACM renews it
	renewal   string // empty if none has started
	failure   string
	pending   []types.DomainValidation
	inUse     bool
	exported  bool
	users     []string // ARNs or other names of what uses it
}

func (h held) deployment(a account, region string, now time.Time) integrations.Deployment {
	users := make([]string, len(h.users))
	for i, u := range h.users {
		users[i] = user(u)
	}
	if h.exported {
		users = append(users, "exported for use outside ACM")
	}
	slices.Sort(users)
	users = slices.Compact(users)
	if n := len(users) - 3; n > 0 {
		users = append(users[:3], fmt.Sprintf("%d more", n))
	}
	place := a.String() + ", " + region
	if len(users) > 0 {
		place += ": " + strings.Join(users, ", ")
	}
	names := make([]string, len(h.names))
	for i, n := range h.names {
		names[i] = strings.ToLower(n)
	}
	return integrations.Deployment{
		ExternalID: h.arn, Name: strings.ToLower(h.name), Place: place, Names: names, EndsAt: h.endsAt,
		Unused: !h.inUse && !h.exported, Renewal: h.state(now),
	}
}

func (h held) state(now time.Time) integrations.Renewal {
	r := integrations.Renewal{Automatic: h.kind != string(types.CertificateTypeImported) && h.eligible, State: integrations.RenewalIdle}
	switch {
	case h.status == string(types.CertificateStatusRevoked):
		r.State, r.Detail = integrations.RenewalFailed, "The certificate was revoked."
	case h.status == string(types.CertificateStatusPendingValidation):
		r.State, r.Detail = integrations.RenewalNeedsAction, "The certificate is not issued yet. "+unvalidated(h.pending)
	case h.status == string(types.CertificateStatusFailed), h.status == string(types.CertificateStatusValidationTimedOut):
		r.State, r.Detail = integrations.RenewalFailed, "AWS could not issue it"+reason(h.failure)
	case h.renewal == string(types.RenewalStatusFailed):
		r.State, r.Detail = integrations.RenewalFailed, "AWS could not renew it"+reason(h.failure)
	case h.renewal == string(types.RenewalStatusPendingValidation):
		r.State, r.Detail = integrations.RenewalNeedsAction, unvalidated(h.pending)
	case r.Automatic && h.endsAt != nil && h.endsAt.Sub(now) < late:
		r.State, r.Detail = integrations.RenewalFailed, "The renewal is overdue."
	case h.renewal == string(types.RenewalStatusPendingAutoRenewal):
		r.State = integrations.RenewalRunning
	case h.kind == string(types.CertificateTypeImported):
		r.Detail = "It was imported, so AWS does not renew it."
	case !r.Automatic && !h.inUse:
		r.Detail = "AWS only renews certificates that are in use."
	case !r.Automatic:
		r.Detail = "AWS does not renew this one."
	}
	return r
}

func reason(code string) string {
	if code == "" {
		return "."
	}
	return ": " + strings.ToLower(strings.ReplaceAll(code, "_", " ")) + "."
}

// unvalidated says what a person has to do before AWS can go on.
func unvalidated(options []types.DomainValidation) string {
	var names, records []string
	email := false
	for _, o := range options {
		if o.ValidationStatus == types.DomainStatusSuccess {
			continue
		}
		names = append(names, sdk.ToString(o.DomainName))
		email = email || o.ValidationMethod == types.ValidationMethodEmail
		if r := o.ResourceRecord; r != nil {
			records = append(records, fmt.Sprintf("%s %s %s", strings.TrimSuffix(sdk.ToString(r.Name), "."), r.Type, strings.TrimSuffix(sdk.ToString(r.Value), ".")))
		}
	}
	slices.Sort(records)
	records = slices.Compact(records)
	if len(names) == 0 {
		return "AWS is waiting for proof that you control its domains."
	}
	shown := strings.Join(names[:min(3, len(names))], ", ")
	if n := len(names) - 3; n > 0 {
		shown += fmt.Sprintf(" and %d more", n)
	}
	out := "AWS cannot validate " + shown + "."
	switch {
	case email:
		out += " Approve the email it sent to the domain's owner."
	case len(records) == 1:
		out += " Check that this DNS record exists: " + records[0] + "."
	case len(records) > 1:
		out += fmt.Sprintf(" Check that this DNS record exists: %s. %d more are missing too.", records[0], len(records)-1)
	}
	return out
}

// user names what uses a certificate, from its ARN.
func user(s string) string {
	a, err := arn.Parse(s)
	if err != nil {
		return s
	}
	parts := strings.Split(strings.Trim(strings.ReplaceAll(a.Resource, ":", "/"), "/"), "/")
	last := parts[len(parts)-1]
	switch a.Service {
	case "cloudfront":
		return "CloudFront " + last
	case "elasticloadbalancing":
		// loadbalancer/name, or loadbalancer/app/name/id
		if len(parts) == 4 {
			last = parts[2]
		}
		return "load balancer " + last
	case "apigateway":
		return "API Gateway " + last
	}
	return a.Service + " " + last
}
