package digicert

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

// issuer is a Client that may also request certificates.
type issuer struct {
	*Client
	skipApproval bool
}

var _ integrations.Issuer = issuer{}

const (
	organizationField = "organization"
	yearsField        = "years"
	customField       = "custom."

	// renewWithin is how close to the end of an order DigiCert lets it be
	// renewed. Before that, the order still covers another certificate.
	renewWithin = 90 * 24 * time.Hour
)

// Profiles leaves out products that only check the domain (DV). Each order of
// those needs a new proof, which DigiCert's ACME service handles better.
func (c issuer) Profiles(ctx context.Context) ([]integrations.Profile, error) {
	var products struct {
		Products []struct {
			product
			Years []int `json:"allowed_order_validity_years"`
		} `json:"products"`
	}
	if err := c.get(ctx, "/product", &products); err != nil {
		return nil, err
	}
	organizations, err := c.organizations(ctx)
	if err != nil {
		return nil, err
	}
	extra, err := c.customFields(ctx)
	if err != nil {
		return nil, err
	}
	out := []integrations.Profile{}
	for _, p := range products.Products {
		if !strings.Contains(p.Type, "ssl") || strings.HasPrefix(p.Type, "dv_") {
			continue
		}
		fields := []integrations.ProfileField{{Name: organizationField, Label: "Organization", Options: organizations, Required: true}}
		if len(p.Years) > 0 {
			f := integrations.ProfileField{Name: yearsField, Label: "Years to order", Required: true}
			for _, y := range p.Years {
				f.Options = append(f.Options, strconv.Itoa(y))
			}
			fields = append(fields, f)
		}
		out = append(out, integrations.Profile{ID: p.NameID, Name: p.Name, Fields: append(fields, extra...)})
	}
	return out, nil
}

// organizations are listed by name, with the ID that an order needs at the end.
func (c issuer) organizations(ctx context.Context) ([]string, error) {
	out := []string{}
	for offset := 0; ; {
		var page struct {
			Organizations []struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			} `json:"organizations"`
		}
		if err := c.get(ctx, fmt.Sprintf("/organization?filters%%5Bstatus%%5D=active&sort=name&limit=%d&offset=%d", pageSize, offset), &page); err != nil {
			return nil, err
		}
		for _, o := range page.Organizations {
			out = append(out, fmt.Sprintf("%s (%d)", o.Name, o.ID))
		}
		offset += len(page.Organizations)
		if len(page.Organizations) < pageSize {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("DigiCert has no active organization to order for")
	}
	return out, nil
}

var organizationID = regexp.MustCompile(`\((\d+)\)$`)

func (c issuer) customFields(ctx context.Context) ([]integrations.ProfileField, error) {
	var list object[struct {
		Metadata []struct {
			ID       int64  `json:"id"`
			Label    string `json:"label"`
			Required bool   `json:"is_required"`
			Active   bool   `json:"is_active"`
		} `json:"metadata"`
	}]
	err := c.get(ctx, "/account/metadata", &list)
	if rest.Status(err) == http.StatusForbidden {
		return nil, nil // if one is required, DigiCert says so when it is ordered
	}
	var out []integrations.ProfileField
	for _, f := range list.V.Metadata {
		if f.Active && f.Required {
			out = append(out, integrations.ProfileField{Name: customField + strconv.FormatInt(f.ID, 10), Label: f.Label, Required: true})
		}
	}
	return out, err
}

type custom struct {
	ID    int64  `json:"metadata_id"`
	Value string `json:"value"`
}

type decision struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
}

// order is what DigiCert says about one order.
type order struct {
	Status       string              `json:"status"`
	Certificate  object[certificate] `json:"certificate"`
	ValidTill    string              `json:"order_valid_till"`
	Product      object[product]     `json:"product"`
	Organization object[struct {
		ID int64 `json:"id"`
	}] `json:"organization"`
	Container object[struct {
		ID int64 `json:"id"`
	}] `json:"container"`
	Validity object[struct {
		Years int `json:"years"`
		Days  int `json:"days"`
	}] `json:"order_validity"`
	Custom   []custom   `json:"custom_fields"`
	Requests []decision `json:"requests"`
}

func (c issuer) look(ctx context.Context, id string) (o order, err error) {
	return o, c.get(ctx, "/order/certificate/"+id, &o)
}

func (c issuer) Request(ctx context.Context, o integrations.Order) (integrations.Progress, error) {
	// A platform may have written the signing request, with names of its own.
	// DigiCert only goes by the names beside it.
	csr, err := certs.ParseRequest([]byte(o.CSR))
	if err != nil {
		return integrations.Progress{}, err
	}
	names := csr.Names
	wanted := map[string]any{"common_name": names[0], "dns_names": names[1:], "csr": csr.PEM, "signature_hash": "sha256"}
	body := map[string]any{"certificate": wanted, "comments": o.Reference, "skip_approval": c.skipApproval}

	if o.Replaces == "" {
		who := organizationID.FindStringSubmatch(o.Fields[organizationField])
		if who == nil {
			return integrations.Progress{}, errors.New("choose an organization")
		}
		id, _ := strconv.ParseInt(who[1], 10, 64)
		body["organization"] = map[string]any{"id": id}
		body["order_validity"] = map[string]any{"years": 1}
		if years, err := strconv.Atoi(o.Fields[yearsField]); err == nil {
			body["order_validity"] = map[string]any{"years": years}
		}
		var extra []custom
		for name, v := range o.Fields {
			if id, ok := strings.CutPrefix(name, customField); ok && v != "" {
				n, _ := strconv.ParseInt(id, 10, 64)
				extra = append(extra, custom{n, v})
			}
		}
		if extra != nil {
			body["custom_fields"] = extra
		}
		body["alternative_order_id"] = o.Reference
		return c.place(ctx, o.Profile, body)
	}

	oldID, _, _ := strings.Cut(o.Replaces, "/")
	old, err := c.look(ctx, oldID)
	if err != nil {
		return integrations.Progress{}, err
	}
	if end := parseTime(old.ValidTill); end != nil && time.Until(*end) > renewWithin && old.Status != "revoked" {
		return c.reissue(ctx, oldID, old, names, wanted, body)
	}
	// A new order like the old one.
	if n, err := strconv.ParseInt(oldID, 10, 64); err == nil && old.Status != "revoked" {
		body["renewal_of_order_id"] = n
	}
	body["alternative_order_id"] = o.Reference
	if id := old.Organization.V.ID; id != 0 {
		body["organization"] = map[string]any{"id": id}
	}
	if id := old.Container.V.ID; id != 0 {
		body["container"] = map[string]any{"id": id}
	}
	if len(old.Custom) > 0 {
		body["custom_fields"] = old.Custom
	}
	switch v := old.Validity.V; {
	case v.Years > 0:
		body["order_validity"] = map[string]any{"years": v.Years}
	case v.Days > 0:
		body["order_validity"] = map[string]any{"days": v.Days}
	default:
		body["order_validity"] = map[string]any{"years": 1}
	}
	return c.place(ctx, old.Product.V.NameID, body)
}

func (c issuer) place(ctx context.Context, product string, body map[string]any) (integrations.Progress, error) {
	if !productID.MatchString(product) {
		return integrations.Progress{}, errors.New("DigiCert did not say which product to order")
	}
	var made struct {
		ID int64 `json:"id"`
	}
	if err := c.rest.Change(ctx, "POST", "/order/certificate/"+product, body, &made); err != nil {
		return integrations.Progress{}, err
	}
	if made.ID == 0 {
		return integrations.Progress{}, &integrations.Unsure{Err: errors.New("DigiCert did not say how to find the order again")}
	}
	return integrations.Progress{ExternalID: strconv.FormatInt(made.ID, 10), State: integrations.ProgressWaiting}, nil
}

var productID = regexp.MustCompile(`^\w+$`)

// reissue gets another certificate from an order that has time left. That
// costs nothing, and the old certificate stays valid if the names are the same.
func (c issuer) reissue(ctx context.Context, id string, old order, names []string, wanted, body map[string]any) (integrations.Progress, error) {
	now := old.Certificate.V
	if !sameNames(names, append([]string{now.CommonName}, now.DNSNames...)) {
		return integrations.Progress{}, fmt.Errorf(
			"the order has other names (%s), and DigiCert would revoke the certificate in use within 72 hours. Request a new certificate for these names instead", strings.Join(now.DNSNames, ", "))
	}
	platform := now.Platform.V.ID
	if platform == 0 {
		platform = -1 // DigiCert's number for "other"
	}
	wanted["server_platform"] = map[string]any{"id": platform}
	var made struct {
		Requests []decision `json:"requests"`
	}
	if err := c.rest.Change(ctx, "POST", "/order/certificate/"+id+"/reissue", body, &made); err != nil {
		return integrations.Progress{}, err
	}
	// The order stays the same, so remember what it had before.
	at := id + "/" + strconv.FormatInt(now.ID, 10)
	if len(made.Requests) > 0 {
		at += "/" + strconv.FormatInt(made.Requests[0].ID, 10)
	}
	return integrations.Progress{ExternalID: at, State: integrations.ProgressWaiting}, nil
}

func sameNames(a, b []string) bool {
	set := func(in []string) []string {
		var out []string
		for _, n := range in {
			if n != "" {
				out = append(out, strings.ToLower(n))
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(set(a), set(b))
}

// Progress takes the number of an order. For a reissue, the number of the
// certificate that it had before follows, and maybe that of the request.
func (c issuer) Progress(ctx context.Context, id string) (integrations.Progress, error) {
	parts := strings.Split(id, "/")
	out := integrations.Progress{ExternalID: id, State: integrations.ProgressWaiting}
	o, err := c.look(ctx, parts[0])
	if err != nil {
		return out, err
	}
	fail := func(why string) (integrations.Progress, error) {
		out.State, out.Detail = integrations.ProgressFailed, why
		return out, nil
	}
	if len(parts) == 3 && slices.ContainsFunc(o.Requests, func(d decision) bool {
		return strconv.FormatInt(d.ID, 10) == parts[2] && d.Status == "rejected"
	}) {
		return fail("Someone turned the request down in DigiCert")
	}
	needsApproval := slices.ContainsFunc(o.Requests, func(d decision) bool {
		return d.Status == "pending" && (len(parts) < 3 || strconv.FormatInt(d.ID, 10) == parts[2])
	})
	now := o.Certificate.V.ID
	switch {
	case o.Status == "issued" && now != 0 && (len(parts) == 1 || strconv.FormatInt(now, 10) != parts[1]):
		text, err := c.pem(ctx, now)
		if err != nil {
			return out, err
		}
		order, _ := strconv.ParseInt(parts[0], 10, 64)
		out.State, out.CertificateID, out.PEM = integrations.ProgressIssued, certificateID(order, now), text
	case o.Status == "rejected":
		return fail("Someone turned the request down in DigiCert")
	case o.Status == "canceled", o.Status == "revoked", o.Status == "expired":
		return fail("The order in DigiCert is " + o.Status)
	case o.Status == "needs_approval" || needsApproval:
		out.Detail = "Someone has to approve it in DigiCert."
	default:
		out.Detail = "DigiCert is still checking the order. If this takes long, a domain or the organization may need to be validated in CertCentral."
	}
	return out, nil
}
