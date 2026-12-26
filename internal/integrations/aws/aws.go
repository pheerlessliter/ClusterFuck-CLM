// Package aws reads AWS Certificate Manager (ACM) and Route 53, for one
// account, for a list of accounts, or for a whole organization. It only reads,
// except that it can write validation records in Route 53.
// API reference: https://docs.aws.amazon.com/acm/latest/APIReference/
package aws

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"golang.org/x/sync/errgroup"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

const (
	listed       = "One account, or the accounts listed below"
	organization = "Every account in the organization, through a role"
	inventory    = "The organization's ACM inventory"

	readZones = "Read them from Route 53"
)

// The fields that say which accounts to read, and as whom.
var (
	accountsField   = integrations.Field{Name: "accounts", Label: "Account IDs", Optional: true, Help: "Separated by commas. Leave blank for the account that the credentials belong to, or for the whole organization."}
	roleField       = integrations.Field{Name: "role", Label: "Role name", Optional: true, Help: "The role to use in every other account, such as clm-read. It must exist in each one and trust the credentials below."}
	externalIDField = integrations.Field{Name: "external_id", Label: "External ID", Optional: true, Help: "Only if the role asks for one."}
	keyIDField      = integrations.Field{Name: "access_key_id", Label: "Access key ID", Optional: true, Help: "Leave both key fields blank to use the IAM role that this server runs with, which is safer."}
	secretKeyField  = integrations.Field{Name: "secret_access_key", Label: "Secret access key", Optional: true, Secret: true}
)

var Kind = integrations.Kind{
	ID:       "aws",
	Name:     "AWS Certificate Manager",
	Category: integrations.CategoryCloud,
	APIs: []integrations.API{
		{Name: "ACM", Version: acm.ServiceAPIVersion}, {Name: "Route 53", Version: route53.ServiceAPIVersion},
		{Name: "Organizations", Version: organizations.ServiceAPIVersion}, {Name: "STS", Version: sts.ServiceAPIVersion},
	},
	CA:          func(map[string]string) string { return "Amazon" },
	Description: "Reads the certificates in ACM, what uses them, renewals that are stuck, and which account hosts each DNS zone. Covers one account or a whole organization. It changes nothing in AWS, except validation records in Route 53 once you turn that on.",
	Permissions: []integrations.Permission{
		{Name: "acm:ListCertificates, acm:DescribeCertificate, acm:GetCertificate", Why: "Reads the certificates and what uses them.", When: "you read accounts one by one or through a role"},
		{Name: "route53:ListHostedZones, route53:GetHostedZone", Why: "Shows which account hosts each DNS zone.", When: "you read the DNS zones"},
		{Name: "sts:AssumeRole", Why: "Lets the credentials use the role in each account.", When: "you enter a role"},
		{Name: "organizations:ListAccounts", Why: "Finds every account.", When: "you read the whole organization through a role"},
		{Name: "acm:GetInventoryConfiguration, acm:SearchInventory, acm:ListInventoryRelatedResources, acm:ListInventoryUsages", Why: "Reads the inventory.", When: "you read the ACM inventory"},
		{Name: "route53:ListResourceRecordSets, route53:ChangeResourceRecordSets", Why: "Adds and removes validation records.", When: "you turn on validation records"},
	},
	Fields: []integrations.Field{
		{Name: "scope", Label: "What to read", Options: []string{listed, organization, inventory}, Help: "The ACM inventory needs a paid ACM plan (Essentials or Pro) and no role in each account, but does not share the certificates themselves."},
		{Name: "regions", Label: "Regions", Help: "Separated by commas, such as us-east-1, eu-west-1. CloudFront uses us-east-1. For the ACM inventory, enter only its home Region."},
		{Name: "dns", Label: "DNS zones", Options: []string{readZones, "Leave out"}, Help: "Shows which account holds the DNS records of each domain. The ACM inventory does not include this. Leave them out if you connect Amazon Route 53 by itself."},
		integrations.WritingField,
		accountsField,
		roleField, externalIDField, keyIDField, secretKeyField,
	},
	Connect: func(s map[string]string) (any, error) {
		c, err := New(s)
		if err != nil || s[integrations.WritingSetting] != integrations.WritingOn {
			return c, err
		}
		if !c.zones || c.scope == inventory {
			return nil, errors.New("to write validation records, let it read the DNS zones too. The ACM inventory cannot do that")
		}
		return Writer{c}, nil
	},
}

const (
	// late is how close to its end a certificate that AWS renews must be
	// before its renewal counts as overdue. AWS starts
	// long before that.
	late     = 14 * 24 * time.Hour
	parallel = 8
)

type Client struct {
	zones             bool
	scope             string
	regions, accounts []string
	role, externalID  string
	keyID, secretKey  string
	now               func() time.Time
}

var (
	_ integrations.DeploymentLister = (*Client)(nil)
	_ integrations.ZoneLister       = (*Client)(nil)
)

var (
	regionPattern  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
	accountPattern = regexp.MustCompile(`^\d{12}$`)
	rolePattern    = regexp.MustCompile(`^[\w+=,.@/-]+$`)
)

func New(s map[string]string) (*Client, error) {
	c := &Client{
		scope: s["scope"], regions: split(s["regions"]), accounts: split(s["accounts"]),
		role: strings.Trim(s["role"], "/"), externalID: s["external_id"],
		keyID: s["access_key_id"], secretKey: s["secret_access_key"], zones: s["dns"] == readZones, now: time.Now,
	}
	for _, r := range c.regions {
		if !regionPattern.MatchString(r) {
			return nil, fmt.Errorf("%q is not a Region code, such as us-east-1", r)
		}
	}
	for _, a := range c.accounts {
		if !accountPattern.MatchString(a) {
			return nil, fmt.Errorf("%q is not an account ID, which has 12 digits", a)
		}
	}
	switch {
	case len(c.regions) == 0:
		return nil, errors.New("enter at least one Region")
	case (c.keyID == "") != (c.secretKey == ""):
		return nil, errors.New("enter both the access key ID and the secret access key, or neither")
	case c.role != "" && !rolePattern.MatchString(c.role):
		return nil, errors.New("enter the name of the role, not its ARN")
	case c.scope != listed && len(c.accounts) > 0:
		return nil, errors.New("leave the account IDs blank to read the whole organization")
	case c.scope == organization && c.role == "":
		return nil, errors.New("enter the name of the role to use in each account")
	case c.scope == inventory && len(c.regions) != 1:
		return nil, errors.New("enter only the home Region of the ACM inventory")
	}
	return c, nil
}

func split(s string) []string {
	out := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	slices.Sort(out)
	return slices.Compact(out)
}

func (c *Client) config(ctx context.Context) (sdk.Config, error) {
	options := []func(*config.LoadOptions) error{
		config.WithRegion(c.regions[0]),
		config.WithRetryMaxAttempts(8), // AWS allows only a few of these requests a second
		config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(30 * time.Second)),
	}
	if c.keyID != "" {
		options = append(options, config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.keyID, c.secretKey, "")))
	}
	cfg, err := config.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return cfg, err
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		return cfg, errors.New("no AWS credentials: enter an access key, or run this server with an IAM role")
	}
	return cfg, nil
}

func (c *Client) Deployments(ctx context.Context, _ func(string) (bool, error), save func(integrations.Deployment) error) (int, error) {
	cfg, err := c.config(ctx)
	if err != nil {
		return 0, err
	}
	// Accounts are read side by side, but saved one at a time.
	var mu sync.Mutex
	saveOne := func(d integrations.Deployment) error {
		mu.Lock()
		defer mu.Unlock()
		if err := save(d); err != nil {
			return saveError{err}
		}
		return nil
	}
	if c.scope == inventory {
		return 0, plain(c.readInventory(ctx, acm.NewFromConfig(cfg), saveOne))
	}
	skipped := 0
	err = c.everyAccount(ctx, cfg, c.regions, func(ctx context.Context, cfg sdk.Config, a account, region string) error {
		n, err := c.readRegion(ctx, acm.NewFromConfig(cfg, func(o *acm.Options) { o.Region = region }), a, region, saveOne)
		mu.Lock()
		defer mu.Unlock()
		skipped += n
		return err
	})
	return skipped, err
}

// saveError is a failure on our side, which has to stop the whole sync.
type saveError struct{ error }

func (e saveError) Unwrap() error { return e.error }

type account struct{ id, name string }

func (a account) String() string {
	if a.name == "" {
		return a.id
	}
	return a.name + " (" + a.id + ")"
}

// self is who the credentials belong to.
func self(ctx context.Context, cfg sdk.Config) (arn.ARN, error) {
	who, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, nil)
	if err != nil {
		return arn.ARN{}, err
	}
	return arn.Parse(sdk.ToString(who.Arn))
}

// inAccount switches to the role in another account, if it is another one.
func (c *Client) inAccount(ctx context.Context, cfg sdk.Config, own arn.ARN, id string) (sdk.Config, error) {
	if id == own.AccountID {
		return cfg, nil
	}
	if c.role == "" {
		return cfg, errors.New("enter a role name to read other accounts")
	}
	cfg = cfg.Copy()
	role := fmt.Sprintf("arn:%s:iam::%s:role/%s", own.Partition, id, c.role)
	cfg.Credentials = sdk.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), role, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = "clusterfuck-clm"
		if c.externalID != "" {
			o.ExternalID = &c.externalID
		}
	}))
	_, err := cfg.Credentials.Retrieve(ctx)
	return cfg, err
}

// everyAccount calls read for each account and Region, several at once. If some
// cannot be read, it carries on with the rest and returns an Incomplete.
func (c *Client) everyAccount(ctx context.Context, cfg sdk.Config, regions []string, read func(context.Context, sdk.Config, account, string) error) error {
	own, err := self(ctx, cfg)
	if err != nil {
		return plain(err)
	}
	var accounts []account
	for _, id := range c.accounts {
		accounts = append(accounts, account{id: id})
	}
	if c.scope == organization {
		if accounts, err = organizationAccounts(ctx, cfg); err != nil {
			return fmt.Errorf("the organization's accounts: %w", plain(err))
		}
	} else if len(accounts) == 0 {
		accounts = []account{{id: own.AccountID}}
	}

	var mu sync.Mutex
	unread := map[string]error{} // by account and Region
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(parallel)
	for _, a := range accounts {
		group.Go(func() error {
			cfg, denied := c.inAccount(ctx, cfg, own, a.id)
			for _, region := range regions {
				err := denied
				if err == nil {
					err = read(ctx, cfg, a, region)
				}
				if ours := (saveError{}); errors.As(err, &ours) {
					return ours
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				mu.Lock()
				if err != nil {
					unread[a.id+" "+region] = plain(err)
				}
				mu.Unlock()
			}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	if len(unread) == 0 {
		return nil
	}
	reason := summary(accounts, regions, unread)
	if len(unread) == len(accounts)*len(regions) {
		return errors.New(reason)
	}
	return &integrations.Incomplete{Reason: reason, Unread: func(externalID string) bool {
		a, err := arn.Parse(externalID)
		_, failed := unread[a.AccountID+" "+a.Region]
		return err == nil && failed
	}}
}

func organizationAccounts(ctx context.Context, cfg sdk.Config) ([]account, error) {
	var out []account
	for pages := organizations.NewListAccountsPaginator(organizations.NewFromConfig(cfg), nil); pages.HasMorePages(); {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range page.Accounts {
			// Closed accounts refuse every request.
			if a.State == orgtypes.AccountStateActive || a.State == "" && a.Status == orgtypes.AccountStatusActive {
				out = append(out, account{sdk.ToString(a.Id), sdk.ToString(a.Name)})
			}
		}
	}
	return out, nil
}

// summary says which accounts could not be read and why, with a few examples.
func summary(accounts []account, regions []string, unread map[string]error) string {
	failed := 0
	var examples []string
	for _, a := range accounts {
		var where []string
		var why error
		for _, r := range regions {
			if err := unread[a.id+" "+r]; err != nil {
				where, why = append(where, r), err
			}
		}
		if why == nil {
			continue
		}
		if failed++; failed <= 3 {
			name := a.String()
			if len(where) < len(regions) {
				name += " in " + strings.Join(where, ", ")
			}
			examples = append(examples, name+": "+strings.TrimSuffix(why.Error(), "."))
		}
	}
	if len(accounts) == 1 {
		return examples[0]
	}
	out := fmt.Sprintf("%d of %d accounts could not be read. %s.", failed, len(accounts), strings.Join(examples, ". "))
	if failed > len(examples) {
		out += fmt.Sprintf(" And %d more.", failed-len(examples))
	}
	return out
}

// plain shortens an AWS error to what AWS itself said.
func plain(err error) error {
	var said smithy.APIError
	if errors.As(err, &said) {
		return fmt.Errorf("AWS answered %s: %s", said.ErrorCode(), said.ErrorMessage())
	}
	return err
}

func isNotFound(err error) bool {
	var missing *types.ResourceNotFoundException
	return errors.As(err, &missing)
}

func (c *Client) readRegion(ctx context.Context, client *acm.Client, a account, region string, save func(integrations.Deployment) error) (skipped int, err error) {
	// Without these filters, ACM leaves out some kinds of certificate and
	// does not say so.
	all := types.Filters{KeyTypes: types.KeyAlgorithm("").Values()}
	origins := types.CertificateKeyPairOrigin("").Values()
	seen := map[string]bool{}
	for i, in := range []*acm.ListCertificatesInput{
		{Includes: &all, CertificateKeyPairOrigins: origins},
		{Includes: &all, CertificateKeyPairOrigins: origins, RootHierarchyTypes: types.RootHierarchyType("").Values()},
	} {
		for pages := acm.NewListCertificatesPaginator(client, in); pages.HasMorePages(); {
			page, err := pages.NextPage(ctx)
			var unsupported *types.ValidationException
			if i > 0 && errors.As(err, &unsupported) {
				break // a Region without that kind of certificate
			}
			if err != nil {
				return skipped, err
			}
			for _, s := range page.CertificateSummaryList {
				id := sdk.ToString(s.CertificateArn)
				if seen[id] || abandoned(s, c.now()) {
					continue
				}
				seen[id] = true
				d, ok, err := c.read(ctx, client, id, sdk.ToBool(s.Exported), a, region)
				if isNotFound(err) { // deleted a moment ago
					continue
				}
				if err != nil {
					return skipped, err
				}
				if !ok {
					skipped++
				}
				if err := save(d); err != nil {
					return skipped, err
				}
			}
		}
	}
	return skipped, nil
}

// abandoned is true for leftovers that nothing uses: certificates that have
// ended, and requests that never became one.
func abandoned(s types.CertificateSummary, now time.Time) bool {
	if sdk.ToBool(s.InUse) {
		return false
	}
	return s.NotAfter != nil && !s.NotAfter.After(now) ||
		s.Status == types.CertificateStatusFailed || s.Status == types.CertificateStatusValidationTimedOut
}

// read returns ok false if the certificate itself could not be understood.
func (c *Client) read(ctx context.Context, client *acm.Client, id string, exported bool, a account, region string) (d integrations.Deployment, ok bool, err error) {
	out, err := client.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: &id})
	if err != nil {
		return d, false, err
	}
	cert := out.Certificate
	h := held{
		arn: id, name: sdk.ToString(cert.DomainName), names: cert.SubjectAlternativeNames, endsAt: cert.NotAfter,
		status: string(cert.Status), kind: string(cert.Type), eligible: cert.RenewalEligibility == types.RenewalEligibilityEligible,
		inUse: len(cert.InUseBy) > 0, exported: exported, users: cert.InUseBy,
		failure: string(cert.FailureReason), pending: cert.DomainValidationOptions,
	}
	if r := cert.RenewalSummary; r != nil {
		h.renewal, h.failure, h.pending = string(r.RenewalStatus), string(r.RenewalStatusReason), r.DomainValidationOptions
	}
	d = h.deployment(a, region, c.now())
	if cert.IssuedAt == nil && cert.ImportedAt == nil && cert.NotAfter == nil { // still a request
		return d, true, nil
	}
	body, err := client.GetCertificate(ctx, &acm.GetCertificateInput{CertificateArn: &id})
	if err != nil {
		return d, false, err
	}
	block, _ := pem.Decode([]byte(sdk.ToString(body.Certificate)))
	if block == nil {
		return d, false, nil
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return d, false, nil
	}
	d.Certificates, d.EndsAt = []*x509.Certificate{parsed}, nil
	return d, true, nil
}
