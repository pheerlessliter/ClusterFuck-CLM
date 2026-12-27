package api_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/certs"
	"github.com/pheerlessliter/clusterfuck-clm/internal/store"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testcert"
)

func TestCertificateGroups(t *testing.T) {
	f := setup(t)
	admin := f.signIn("admin", password)
	ctx := context.Background()
	ca := testcert.NewCA(t)
	day := 24 * time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.store.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	add := func(ends time.Duration, rsa bool, names ...string) (id uuid.UUID) {
		t.Helper()
		c := certs.FromX509(ca.Issue(t, testcert.Options{Names: names, NotBefore: now.Add(ends - 90*day), NotAfter: now.Add(ends)}).Leaf)
		if rsa { // only what is stored matters here
			c.KeyType, c.NameKey = "RSA 2048", "RSA"+c.NameKey[len("ECDSA"):]
		}
		if err := pgx.BeginFunc(ctx, f.store, func(tx pgx.Tx) (err error) {
			id, _, err = store.SaveCertificate(ctx, tx, c)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	var integration, deployment, unused, scanner uuid.UUID
	row := func(id *uuid.UUID, sql string, args ...any) {
		t.Helper()
		if err := f.store.QueryRow(ctx, sql, args...).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	var created api.Integration
	admin.want(201, "POST", "/integrations", obj{"kind": "fake", "name": "Edge", "settings": obj{"key": "right"}}, &created)
	integration = created.Id
	row(&deployment, `INSERT INTO deployments (integration_id, external_id, name, names, place, in_use, auto_renews, renewal_state, renewal_detail)
		VALUES ($1, '1', 'shop', '{}', 'Zone', true, true, 'idle', '') RETURNING id`, integration)
	row(&unused, `INSERT INTO deployments (integration_id, external_id, name, names, place, in_use, auto_renews, renewal_state, renewal_detail)
		VALUES ($1, '2', 'store', '{}', 'Zone', false, true, 'idle', '') RETURNING id`, integration)
	row(&scanner, `INSERT INTO scanners (name, token_hash, ranges, excluded, ports, per_second, scan_minutes, adds, scan_size)
		VALUES ('lab', 'x', '{}', '{}', '443', 1, 60, 'all', 1) RETURNING id`)
	served := func(certificate uuid.UUID, host string, scanner *uuid.UUID) {
		t.Helper()
		var location uuid.UUID
		row(&location, `INSERT INTO locations (host, port, scanner_id) VALUES ($1, 443, $2) RETURNING id`, host, scanner)
		if err := store.SaveSighting(ctx, f.store, certificate, "scan", &location); err != nil {
			t.Fatal(err)
		}
	}

	old := add(10*day, false, "shop.example", "www.shop.example")
	ecdsa := add(60*day, false, "www.shop.example", "shop.example")
	rsa := add(61*day, true, "shop.example", "www.shop.example")
	other := add(40*day, false, "shop.example") // fewer names, so not the same
	loneA, loneB := add(50*day, false), add(51*day, false)

	served(ecdsa, "shop.example", nil)
	served(ecdsa, "192.168.0.1", &scanner)
	served(ecdsa, "192.168.0.2", &scanner)
	exec(`INSERT INTO sightings (certificate_id, source, integration_id, deployment_id) VALUES ($1, 'integration', $2, $3), ($1, 'integration', $2, NULL), ($4, 'integration', $2, $5)`,
		ecdsa, integration, deployment, rsa, unused)
	exec(`INSERT INTO sightings (certificate_id, source, integration_id) VALUES ($1, 'log', $2)`, rsa, integration)
	exec(`INSERT INTO sightings (certificate_id, source, current) VALUES ($1, 'import', false)`, old)

	get := func(query string, total, certificates int) []api.CertificateGroup {
		t.Helper()
		var page api.CertificateGroupPage
		admin.want(200, "GET", "/certificates/groups"+query, nil, &page)
		if page.Total != total || page.CertificateTotal != certificates {
			t.Fatalf("%s: got %d groups with %d certificates, want %d with %d", query, page.Total, page.CertificateTotal, total, certificates)
		}
		return page.Items
	}
	ids := func(g api.CertificateGroup) (out []uuid.UUID) {
		for _, c := range g.Certificates {
			out = append(out, c.Id)
		}
		return out
	}
	check := func(g api.CertificateGroup, others int, want ...uuid.UUID) {
		t.Helper()
		got := ids(g)
		if len(got) != len(want) || g.OtherCount != others {
			t.Fatalf("got %v and %d others, want %v and %d", got, g.OtherCount, want, others)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("got %v, want %v", got, want)
			}
		}
	}

	// The replaced one ends first, but does not pull its group to the top.
	all := get("", 4, 6)
	check(all[0], 0, other)
	check(all[1], 0, loneA)
	check(all[2], 0, loneB)
	check(all[3], 0, ecdsa, rsa, old)
	if s := all[3].Certificates[2].Status; s != "replaced" {
		t.Errorf("the old one is %s", s)
	}
	type source struct {
		kind, name string
		live       bool
		locations  int
	}
	for i, want := range [][]source{
		{{"hostnames", "", true, 1}, {"integration", "Edge", true, 1}, {"scanner", "lab", true, 2}},
		{{"integration", "Edge", false, 0}, {"log", "Edge", false, 0}},
		{},
	} {
		got := all[3].Certificates[i].Sources
		if len(got) != len(want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		for j, s := range got {
			if (source{string(s.Kind), s.Name, s.Live, s.LocationCount}) != want[j] || s.LastSeen.IsZero() {
				t.Errorf("got %+v, want %+v", s, want[j])
			}
		}
	}

	// Pages count groups, and filters choose certificates.
	check(get("?limit=1&offset=3", 4, 6)[0], 0, ecdsa, rsa, old)
	get("?offset=9", 4, 6)
	check(get("?sort=-notAfter", 4, 6)[0], 0, ecdsa, rsa, old)
	check(get("?status=replaced", 1, 1)[0], 2, old)
	check(get("?locationUnknown=false", 1, 1)[0], 2, ecdsa)
	if got := get("?q=www.shop", 1, 3); len(got) != 1 {
		t.Errorf("got %+v", got)
	}
	if got := get("?q=nothing", 0, 0); got == nil || len(got) != 0 {
		t.Errorf("got %+v", got)
	}

	var detail api.CertificateDetail
	admin.want(200, "GET", "/certificates/"+rsa.String(), nil, &detail)
	check(api.CertificateGroup{Certificates: detail.SameNames}, 0, ecdsa, old)
	admin.want(200, "GET", "/certificates/"+loneA.String(), nil, &detail)
	if detail.SameNames == nil || len(detail.SameNames) != 0 {
		t.Errorf("got %+v", detail.SameNames)
	}

	// What came after it, and where that has not arrived. Twins do not replace one another.
	served(old, "late.shop.example", nil)
	exec(`UPDATE locations SET problem = 'The certificate has expired' WHERE host = 'late.shop.example'`)
	exec(`UPDATE deployments SET renewal_state = 'failed' WHERE id = ANY($1)`, []uuid.UUID{deployment, unused})
	open := func(id uuid.UUID) (d api.CertificateDetail) {
		t.Helper()
		admin.want(200, "GET", "/certificates/"+id.String(), nil, &d)
		return d
	}
	if d := open(old); d.Newer == nil || d.Newer.Id != ecdsa || len(d.OlderServed) != 0 || d.IssuedHere != nil {
		t.Errorf("got %+v and %+v", d.Newer, d.OlderServed)
	}
	if d := open(rsa); d.Newer != nil || len(d.OlderServed) != 0 || d.Sightings[0].Problem != nil || d.Sightings[1].Problem != nil {
		t.Errorf("got %+v, %+v and %+v", d.Newer, d.OlderServed, d.Sightings)
	}
	d := open(ecdsa)
	if d.Newer != nil || len(d.OlderServed) != 1 || d.OlderServed[0].Certificate.Id != old || *d.OlderServed[0].Sighting.Location != "late.shop.example:443" ||
		*d.OlderServed[0].Sighting.Problem != "The certificate has expired" {
		t.Errorf("got %+v and %+v", d.Newer, d.OlderServed)
	}
	stuck := 0
	for _, s := range d.Sightings {
		if s.Problem != nil {
			stuck++
			if *s.Problem != "The renewal failed" || s.Place != "Zone" || *s.DeploymentId != deployment {
				t.Errorf("got %+v", s)
			}
		}
	}
	if stuck != 1 {
		t.Errorf("%d of %+v have a problem", stuck, d.Sightings)
	}
	exec(`DELETE FROM locations WHERE host = 'late.shop.example'`)

	// A revoked certificate can be left out, but not while something serves it.
	// With its successor revoked, the old one is no longer replaced.
	exec(`UPDATE certificates SET revoked_at = now() WHERE id = ANY($1)`, []uuid.UUID{ecdsa, rsa, loneA})
	check(get("?withoutRevoked=true", 3, 4)[0], 0, ecdsa, old)
	check(get("?withoutRevoked=true&status=expiring", 1, 1)[0], 1, old)
	check(get("?withoutRevoked=false&status=expiring", 1, 1)[0], 2, old)
	get("?status=revoked&locationUnknown=true", 2, 2)
	var list api.CertificatePage
	admin.want(200, "GET", "/certificates?withoutRevoked=true", nil, &list)
	var everything, without api.CertificateSummary
	admin.want(200, "GET", "/certificates/summary", nil, &everything)
	admin.want(200, "GET", "/certificates/summary?withoutRevoked=true", nil, &without)
	if list.Total != 4 || everything.Total != 6 || without.Total != 4 || everything.Revoked != 3 || without.Revoked != 3 ||
		everything.LocationUnknown != 5 || without.LocationUnknown != 3 || everything.Unowned != 6 || without.Unowned != 4 {
		t.Errorf("got %d, %+v and %+v", list.Total, everything, without)
	}
}
