package google

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

// jsonList is a list in an object that also holds other things. Those are read
// as an empty list.
type jsonList[T any] []T

func (l *jsonList[T]) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] != '[' {
		return nil
	}
	return json.Unmarshal(b, (*[]T)(l))
}

// held is what Google says about one certificate, from either place.
type held struct {
	id      string
	project project
	region  string
	name    string // of the resource
	title   string // shown instead of a hostname, if it has none
	names   []string
	endsAt  *time.Time
	x509    *x509.Certificate
	broken  bool // there is a certificate, but it could not be understood
	users   []string
	live    bool // at least one of the users really serves it

	automatic bool // Google makes and renews it
	private   bool // from a private CA, so renewed when its owner chose
	// What Google says about its latest attempt:
	renewalFailed, gaveUp, stuck, working bool

	fixes []string // sentences on what a person can do
	now   time.Time
}

func (h *held) pem(chain string) {
	if chain == "" {
		return
	}
	h.x509 = parse(chain)
	h.broken = h.x509 == nil
	if h.x509 != nil {
		h.endsAt = &h.x509.NotAfter
		if len(h.names) == 0 {
			h.names = h.x509.DNSNames
		}
	}
}

func (h *held) use(user string, live bool) {
	h.users = append(h.users, user)
	h.live = h.live || live
}

// deployment returns ok false if the certificate could not be understood.
func (h held) deployment() (d integrations.Deployment, ok bool) {
	where := h.project.String() + ", " + h.region + ", " + h.name
	slices.Sort(h.users)
	users := slices.Compact(h.users)
	if n := len(users) - 3; n > 0 {
		users = append(users[:3:3], fmt.Sprintf("%d more", n))
	}
	if len(users) > 0 {
		where += ": " + strings.Join(users, ", ")
	}
	d = integrations.Deployment{ExternalID: h.id, Name: h.title, Place: where, EndsAt: h.endsAt, Unused: !h.live, Renewal: h.renewal()}
	for _, n := range h.names {
		d.Names = append(d.Names, strings.ToLower(n))
	}
	if d.Name == "" && len(d.Names) > 0 {
		d.Name = d.Names[0]
	}
	if h.x509 != nil {
		d.Certificates, d.EndsAt = []*x509.Certificate{h.x509}, nil
		if cn := strings.ToLower(h.x509.Subject.CommonName); slices.Contains(d.Names, cn) {
			d.Name = cn
		}
	}
	if d.Name == "" {
		d.Name = h.name
	}
	return d, !h.broken
}

// late is how close to its end a certificate must be before its renewal counts
// as overdue. Google does not say when it renews, and its certificates last from
// 30 to 90 days. Private ones may be set to renew only 7 days before the end.
func (h held) late() time.Duration {
	life := 90 * 24 * time.Hour
	if h.x509 != nil {
		life = h.x509.NotAfter.Sub(h.x509.NotBefore)
	}
	if h.private {
		return min(life/6, 6*24*time.Hour)
	}
	return life / 6
}

func (h held) renewal() integrations.Renewal {
	r := integrations.Renewal{Automatic: h.automatic, State: integrations.RenewalIdle}
	if !h.automatic {
		r.Detail = "It was uploaded, so Google does not renew it."
		return r
	}
	say := func(state integrations.RenewalState, what string) {
		if len(h.fixes) > 0 {
			what += " " + h.fixes[0]
		}
		switch n := len(h.fixes) - 1; {
		case n == 1:
			what += " Another domain has a problem too."
		case n > 1:
			what += fmt.Sprintf(" %d other domains have a problem too.", n)
		}
		r.State, r.Detail = state, what
	}
	issued := h.endsAt != nil
	switch {
	case h.gaveUp && issued, h.renewalFailed:
		say(integrations.RenewalFailed, "Google could not renew it, and may not try again. If it stays like this, make a new certificate to replace it.")
	case h.gaveUp:
		say(integrations.RenewalFailed, "Google could not issue it and gave up, so it has to be made again.")
	case issued && h.endsAt.Sub(h.now) < h.late():
		say(integrations.RenewalFailed, "The renewal is overdue.")
	case h.stuck && issued:
		say(integrations.RenewalNeedsAction, "Google cannot renew it yet.")
	case h.stuck:
		say(integrations.RenewalNeedsAction, "Google cannot issue it yet.")
	case h.working:
		say(integrations.RenewalRunning, "")
		r.Detail = strings.TrimSpace(r.Detail)
	}
	return r
}
