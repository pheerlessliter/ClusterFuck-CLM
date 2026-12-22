package tencent

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// late is how close to its end a certificate that Tencent Cloud replaces by
// itself must be before that counts as overdue. It starts 30 days before.
const late = 14 * 24 * time.Hour

// beijing is the time zone of every time in the API, which does not say so.
var beijing = time.FixedZone("UTC+8", 8*60*60)

type moment struct{ time.Time }

// UnmarshalJSON leaves the time at zero if there is none.
func (m *moment) UnmarshalJSON(b []byte) error {
	// Seconds can have a single digit.
	if t, err := time.ParseInLocation("2006-01-02 15:04:5", strings.Trim(string(b), `"`), beijing); err == nil {
		m.Time = t.UTC()
	}
	return nil
}

// certificate is also an order that has not led to a certificate yet.
type certificate struct {
	ID      string `json:"CertificateId"`
	Owner   string `json:"OwnerUin"`
	From    string // "upload", or the CA that it was ordered from
	Product string `json:"ProductZhName"` // in English, because the request asks for that
	Domain  string
	Names   []string `json:"SubjectAltName"`
	Key     string   `json:"EncryptAlgorithm"` // such as "RSA 2048"
	Status  int
	Message string `json:"StatusMsg"`
	Verify  string `json:"VerifyType"`
	Starts  moment `json:"CertBeginTime"`
	Ends    moment `json:"CertEndTime"`
	Renews  int    `json:"AutoRenewFlag"`
	Hosting *int   `json:"HostingStatus"`
	Renewal string `json:"HasRenewOrder"`
	Extra   struct {
		Origin  string `json:"OriginCertificateId"`
		Renewal string `json:"RenewOrder"`
	} `json:"CertificateExtra"`
}

// What the status of a certificate or an order can be, as far as it matters.
const (
	statusRefused         = 2
	statusWantsDocuments  = 5
	statusCanceling       = 6
	statusCanceled        = 7
	statusWantsLetter     = 8
	statusRevoking        = 9
	statusRevoked         = 10
	statusWantsRevocation = 12
	statusWantsForm       = 13
	statusRefunded        = 14
)

func (c certificate) issued() bool { return !c.Ends.IsZero() }

// gaveUp is true for an order that will never become a certificate.
func (c certificate) gaveUp() bool {
	return slices.Contains([]int{statusRefused, statusCanceling, statusCanceled, statusRefunded}, c.Status)
}

// hosted means that Tencent Cloud puts a renewed certificate in place itself.
func (c certificate) hosted() bool { return c.Hosting != nil && *c.Hosting >= 0 }

// renewals finds the order that renews each certificate, by the certificate's ID.
func renewals(certs []certificate) map[string]*certificate {
	byID, out := map[string]*certificate{}, map[string]*certificate{}
	for i := range certs {
		byID[certs[i].ID] = &certs[i]
	}
	for i := range certs {
		c := &certs[i]
		if n := byID[first(c.Extra.Renewal, c.Renewal)]; n != nil && n != c {
			out[c.ID] = n
		}
		if o := c.Extra.Origin; o != "" && o != c.ID && out[o] == nil {
			out[o] = c
		}
	}
	return out
}

// deployment describes a certificate. Unless known is set, nobody could say
// what uses it. The order that renews it, next, can be nil.
func (c certificate) deployment(u use, known bool, next *certificate, now time.Time) integrations.Deployment {
	names := make([]string, 0, len(c.Names)+1)
	for _, n := range append([]string{c.Domain}, c.Names...) {
		if n != "" {
			names = append(names, strings.ToLower(n))
		}
	}
	slices.Sort(names)
	d := integrations.Deployment{
		ExternalID: c.ID, Name: first(strings.ToLower(c.Domain), c.ID), Names: slices.Compact(names), Place: "Account " + c.Owner,
		// Without an answer, it could well be in use.
		Unused:  !c.issued() || known && len(u.names) == 0 && !u.partial,
		Renewal: c.state(next, len(u.names) > 0, now),
	}
	users := u.names[:min(3, len(u.names))]
	if n := len(u.names) - len(users) + u.more; n > 0 {
		users = append(slices.Clone(users), fmt.Sprintf("%d more", n))
	}
	switch {
	case len(users) > 0:
		d.Place += ": " + strings.Join(users, ", ")
	case !d.Unused:
		d.Place += ": could not find out what uses it"
	}
	if c.issued() {
		r := integrations.Reported{ExternalID: c.ID, Names: d.Names, Issuer: c.Product, NotAfter: c.Ends.Time}
		if !c.Starts.IsZero() {
			r.NotBefore = &c.Starts.Time
		}
		switch key := strings.ToUpper(c.Key); {
		case strings.HasPrefix(key, "RSA"):
			r.KeyType = "RSA"
		case strings.HasPrefix(key, "EC"):
			r.KeyType = "ECDSA"
		}
		d.Reported = []integrations.Reported{r}
	}
	return d
}

func (c certificate) state(next *certificate, inUse bool, now time.Time) integrations.Renewal {
	r := integrations.Renewal{Automatic: c.Renews == 1 && c.hosted(), State: integrations.RenewalIdle}
	switch {
	case !c.issued():
		r.State, r.Detail = c.waiting()
		r.Detail = "The certificate is not issued yet. " + r.Detail
	case c.Status == statusRevoked:
		r.State, r.Detail = integrations.RenewalFailed, "The certificate was revoked."
	case c.Status == statusRevoking, c.Status == statusWantsRevocation:
		r.State, r.Detail = integrations.RenewalFailed, "The certificate is being revoked."
	case next != nil && !next.issued() && next.gaveUp():
		r.State, r.Detail = integrations.RenewalFailed, "The renewal, "+next.ID+", was refused or canceled"
		if next.Status == statusRefused && next.Message != "" {
			r.Detail += ": " + strings.TrimSuffix(next.Message, ".")
		}
		r.Detail += "."
	case next != nil && !next.issued():
		r.State, r.Detail = next.waiting()
		r.Detail = "The renewal is " + next.ID + ". " + r.Detail
	case next != nil && inUse && c.hosted() && c.Ends.Sub(now) >= late:
		r.State, r.Detail = integrations.RenewalRunning, "Tencent Cloud will put the renewed certificate, "+next.ID+", in its place."
	case next != nil && inUse && !c.hosted():
		r.State, r.Detail = integrations.RenewalNeedsAction, "The renewed certificate, "+next.ID+", is ready, but this one is still in use. Put the new one in its place."
	case (r.Automatic || next != nil && inUse) && c.Ends.Sub(now) < late:
		r.State, r.Detail = integrations.RenewalFailed, "The renewal is overdue."
	case next != nil:
		r.Detail = "It was renewed as " + next.ID + "."
	case r.Automatic:
	case c.Renews == 1:
		r.Detail = "Tencent Cloud renews it, but does not put the new one in its place, because hosting is off."
	case strings.EqualFold(c.From, "upload"):
		r.Detail = "It was uploaded, so Tencent Cloud does not renew it."
	default:
		r.Detail = "Automatic renewal is off."
	}
	return r
}

// waiting tells what an order waits for.
func (c certificate) waiting() (integrations.RenewalState, string) {
	switch {
	case c.Status == statusWantsDocuments, c.Status == statusWantsForm:
		return integrations.RenewalNeedsAction, "Tencent Cloud waits for the details of the order."
	case c.Status == statusWantsLetter:
		return integrations.RenewalNeedsAction, "Tencent Cloud waits for the confirmation letter."
	case c.Message == "PENDING-DCV" && c.Verify == "DNS":
		return integrations.RenewalNeedsAction, "The CA waits for proof that you control the domain. Add the DNS record that the Tencent Cloud console shows."
	case c.Message == "PENDING-DCV" && c.Verify == "FILE":
		return integrations.RenewalNeedsAction, "The CA waits for proof that you control the domain. Put up the file that the Tencent Cloud console shows."
	case c.Message == "PENDING-DCV":
		return integrations.RenewalRunning, "The CA is checking that you control the domain."
	}
	return integrations.RenewalRunning, "The CA is reviewing the order."
}
