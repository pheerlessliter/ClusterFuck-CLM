package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/pheerlessliter/clusterfuck-clm/internal/caprogram"
)

// insightChecks are in the order to show them, worst first.
var insightChecks = []struct {
	id         InsightCheckId
	title, why string
}{
	{InsightCheckIdExpired, "Expired and still served", "Visitors get a warning instead of the site."},
	{InsightCheckIdRevoked, "Revoked and still served", "Browsers that check for this refuse the site, and the CA wants it gone."},
	{InsightCheckIdExpiring, "Ends soon", "Certificates that renew by themselves are only here when that is late."},
	{InsightCheckIdP256Ca, "P-256 CA in the chain", "Chrome plans to show a full-page warning for these from March 15, 2027. It is about the keys of public CAs, not about your own key. Private CAs are exempt."},
	{InsightCheckIdWeakCrypto, "Weak key or signature", "RSA keys under 2048 bits and SHA-1 or MD5 signatures. No public CA issues these any more, so they are usually devices or old private CAs."},
	{InsightCheckIdPlatforms, "Stuck on a platform", "The platform cannot finish a renewal by itself, or serves a certificate that has ended."},
	{InsightCheckIdHostnames, "Hostname checks that fail", "A browser would object to what is served there, or could not connect."},
	{InsightCheckIdDomains, "Domain validation ending", "Without it, the CA issues nothing for the domain, and renewals fail."},
	{InsightCheckIdIntegrations, "Integrations with a problem", "What they report may be missing or out of date, here too."},
	{InsightCheckIdChainUnknown, "Chain not known", "These cannot be checked for a P-256 CA."},
	{InsightCheckIdNoOwner, "No owner", "Nobody knows whom to ask when one of these ends."},
	{InsightCheckIdNotSeen, "Not seen anywhere", "Either it is not in use, or it is somewhere that nothing here looks at."},
}

const maxInsightNames = 8

func (s *Server) GetInsights(ctx context.Context, _ GetInsightsRequestObject) (GetInsightsResponseObject, error) {
	var out Insights
	var checks map[InsightCheckId]map[string]int
	var issuers []InsightCount
	// The inventory is slow to work out, so everything about it comes from one look.
	err := s.Store.QueryRow(ctx, `
		WITH f AS MATERIALIZED (SELECT * FROM insight_findings), h AS MATERIALIZED (
			SELECT id, issuer, key_type, not_after, owner_team_id, owner_name, rotation,
			       CASE WHEN bool_or(severity = 'critical') THEN 'critical' WHEN bool_or(severity = 'warning') THEN 'warning'
			            WHEN bool_or(check_id = 'chain_unknown') THEN 'unknown' ELSE 'healthy' END AS health
			FROM f GROUP BY id, issuer, key_type, not_after, owner_team_id, owner_name, rotation
		), n AS (
			SELECT check_id, severity, count(*) FROM (SELECT check_id, severity FROM f WHERE check_id IS NOT NULL
				UNION ALL SELECT check_id, severity FROM insight_places) x GROUP BY 1, 2
		)
		SELECT (SELECT count(*) FROM h),
		       (SELECT jsonb_build_object('critical', count(*) FILTER (WHERE health = 'critical'), 'warning', count(*) FILTER (WHERE health = 'warning'),
		               'unknown', count(*) FILTER (WHERE health = 'unknown'), 'healthy', count(*) FILTER (WHERE health = 'healthy')) FROM h),
		       (SELECT COALESCE(jsonb_object_agg(check_id, counts), '{}') FROM (SELECT check_id, jsonb_object_agg(severity, count) AS counts FROM n GROUP BY check_id) x),
		       (SELECT `+rotationCounts+` FROM h),
		       (SELECT COALESCE(jsonb_agg(jsonb_build_object('teamId', owner_team_id, 'team', owner_name, 'rotation', r) ORDER BY (r ->> 'manual')::int DESC, owner_name), '[]')
		        FROM (SELECT owner_team_id, owner_name, `+rotationCounts+` AS r FROM h GROUP BY 1, 2) x),
		       (SELECT jsonb_agg(jsonb_build_object('month', m::date, 'automatic', a, 'manual', b) ORDER BY m) FROM (
		           SELECT m, count(h.id) FILTER (WHERE rotation <> 'manual') AS a, count(h.id) FILTER (WHERE rotation = 'manual') AS b
		           FROM generate_series(date_trunc('month', now() AT TIME ZONE 'UTC'), date_trunc('month', now() AT TIME ZONE 'UTC') + interval '11 months', interval '1 month') m
		           LEFT JOIN h ON h.not_after >= m AT TIME ZONE 'UTC' AND h.not_after < (m + interval '1 month') AT TIME ZONE 'UTC' AND h.not_after > now() GROUP BY m) x),
		       (SELECT COALESCE(jsonb_agg(jsonb_build_object('name', issuer, 'count', n) ORDER BY n DESC, issuer), '[]') FROM (SELECT issuer, count(*) AS n FROM h GROUP BY 1) x),
		       (SELECT COALESCE(jsonb_agg(jsonb_build_object('name', key_type, 'count', n) ORDER BY n DESC, key_type), '[]') FROM (SELECT key_type, count(*) AS n FROM h GROUP BY 1) x),
		       (SELECT COALESCE(jsonb_agg(jsonb_build_object('day', day,
		               'health', jsonb_build_object('critical', critical, 'warning', warning, 'unknown', unknown, 'healthy', healthy),
		               'rotation', jsonb_build_object('clm', clm, 'platform', platform, 'manual', manual)) ORDER BY day), '[]')
		        FROM insight_days WHERE day > now() - interval '1 year'),
		       (SELECT count(*) FROM certificates c WHERE owner_team_id IS NULL AND not_after > now() AND EXISTS (SELECT 1 FROM sightings WHERE certificate_id = c.id)
		           AND NOT EXISTS (SELECT 1 FROM sightings WHERE certificate_id = c.id AND source <> 'log'))`).
		Scan(&out.Total, &out.Health, &checks, &out.Rotation, &out.Teams, &out.Months, &issuers, &out.KeyTypes, &out.Days, &out.OnlyLogged)
	if err != nil {
		return nil, err
	}
	for _, c := range insightChecks {
		n := checks[c.id]
		out.Checks = append(out.Checks, InsightCheck{Id: c.id, Title: c.title, Why: c.why,
			Critical: n[string(InsightSeverityCritical)], Warning: n[string(InsightSeverityWarning)], Info: n[string(InsightSeverityInfo)]})
	}
	out.Issuers, out.KeyTypes = shorten(issuers), shorten(out.KeyTypes)
	out.CaWatch, err = s.caWatch(ctx, issuers)
	return GetInsights200JSONResponse(out), err
}

const rotationCounts = `jsonb_build_object('clm', count(*) FILTER (WHERE rotation = 'clm'), 'platform', count(*) FILTER (WHERE rotation = 'platform'),
	'manual', count(*) FILTER (WHERE rotation = 'manual'))`

// shorten adds up the ones at the end of a long list.
func shorten(in []InsightCount) []InsightCount {
	if len(in) <= maxInsightNames {
		return list(in)
	}
	out := slices.Clone(in[:maxInsightNames-1])
	rest := 0
	for _, c := range in[maxInsightNames-1:] {
		rest += c.Count
	}
	return append(out, InsightCount{Name: fmt.Sprintf("%d others", len(in)-maxInsightNames+1), Count: rest})
}

const severities = `ARRAY['critical', 'warning', 'info']`

func (s *Server) ListFindings(ctx context.Context, r ListFindingsRequestObject) (ListFindingsResponseObject, error) {
	p := r.Params
	args := []any{}
	where := ""
	filter := func(sql string, value any) {
		args = append(args, value)
		where += " AND " + strings.ReplaceAll(sql, "?", "$"+strconv.Itoa(len(args)))
	}
	from := ` FROM (SELECT 'certificate' AS kind, id, name, string_agg(detail, '. ' ORDER BY array_position(` + severities + `, severity), check_id) AS detail,
			(` + severities + `)[min(array_position(` + severities + `, severity))] AS severity, not_after AS ends_at, issuer, owner_name, owner_team_id, NULL AS integration_name
		FROM insight_findings WHERE severity <> 'info' OR check_id = 'chain_unknown' GROUP BY id, name, not_after, issuer, owner_name, owner_team_id) x WHERE true`
	if p.Check != nil {
		args = append(args, string(*p.Check))
		from = ` FROM (SELECT check_id, 'certificate' AS kind, id, name, detail, severity, not_after AS ends_at, issuer, owner_name, owner_team_id, NULL AS integration_name
		FROM insight_findings WHERE check_id = $1
		UNION ALL SELECT check_id, kind, id, name, detail, severity, ends_at, NULL, NULL, NULL, integration_name FROM insight_places WHERE check_id = $1) x WHERE true`
	}
	if p.Check != nil && *p.Check == InsightCheckIdManualRotation {
		from = ` FROM (SELECT $1 AS check_id, 'certificate' AS kind, id, name, COALESCE('Not renewed automatically at ' || by_hand, 'Nothing is known to renew it by itself') AS detail,
			'info' AS severity, not_after AS ends_at, issuer, owner_name, owner_team_id, NULL AS integration_name FROM insight_certificates WHERE rotation = 'manual') x WHERE true`
	}
	if p.Q != nil && strings.TrimSpace(*p.Q) != "" {
		filter(`(lower(name) LIKE ? OR lower(issuer) LIKE ?)`, strings.ToLower(contains(*p.Q)))
	}
	if p.Severity != nil {
		filter(`severity = ?`, string(*p.Severity))
	}
	if p.OwnerTeamId != nil {
		filter(`owner_team_id = ?`, *p.OwnerTeamId)
	}
	if p.Unowned != nil {
		filter(`(kind = 'certificate' AND owner_team_id IS NULL) = ?`, *p.Unowned)
	}
	limit, offset := page(p.Limit, p.Offset)
	var out FindingPage
	if err := s.Store.QueryRow(ctx, `WITH x AS MATERIALIZED (SELECT *`+from+where+`)
		SELECT (SELECT count(*) FROM x), COALESCE((SELECT jsonb_agg(jsonb_build_object('kind', kind, 'id', id, 'name', name, 'detail', detail, 'severity', severity,
			'endsAt', ends_at, 'issuer', issuer, 'owner', owner_name, 'integration', integration_name) ORDER BY rank, ends_at, name, id)
			FROM (SELECT *, array_position(`+severities+`, severity) AS rank FROM x ORDER BY rank, ends_at, name, id LIMIT `+
		strconv.Itoa(limit)+` OFFSET `+strconv.Itoa(offset)+`) y), '[]')`, args...).Scan(&out.Total, &out.Items); err != nil {
		return nil, err
	}
	return ListFindings200JSONResponse(out), nil
}

// findings are what the checks have against one certificate, in their order.
func (s *Server) findings(ctx context.Context, id uuid.UUID) ([]CertificateFinding, error) {
	rows, err := s.Store.Query(ctx, `SELECT check_id, severity, detail FROM insight_findings WHERE id = $1 AND check_id IS NOT NULL`, id)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (f CertificateFinding, err error) {
		return f, row.Scan(&f.Check, &f.Severity, &f.Detail)
	})
	if err != nil {
		return nil, err
	}
	out := []CertificateFinding{}
	for _, c := range insightChecks {
		for _, f := range found {
			if f.Check == c.id {
				f.Title = c.title
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// usedCAs are the CAs that integrations connect to, and those that issued
// certificates which count for insights. A platform often picks its own CA.
func (s *Server) usedCAs(ctx context.Context, issuers []InsightCount) ([]UsedCa, error) {
	used := map[string]*UsedCa{}
	get := func(name string) *UsedCa {
		if used[name] == nil {
			used[name] = &UsedCa{Name: name, Integrations: []string{}}
		}
		return used[name]
	}
	rows, err := s.Store.Query(ctx, `SELECT kind, name, settings FROM integrations WHERE enabled ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	var kind, name string
	var settings json.RawMessage
	if _, err := pgx.ForEachRow(rows, []any{&kind, &name, &settings}, func() error {
		for _, k := range s.Kinds {
			if k.ID != kind || k.CA == nil {
				continue
			}
			var in map[string]string
			if err := json.Unmarshal(settings, &in); err != nil {
				return err
			}
			if ca := caprogram.Known(k.CA(in)); ca != "" {
				u := get(ca)
				u.Integrations = append(u.Integrations, name)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, i := range issuers {
		if ca := caprogram.Known(i.Name); ca != "" {
			get(ca).Certificates += i.Count
		}
	}
	out := []UsedCa{}
	for _, u := range used {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b UsedCa) int {
		if c := b.Certificates - a.Certificates; c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// issuers is what usedCAs needs, for when nothing else about insights is.
func (s *Server) issuers(ctx context.Context) ([]InsightCount, error) {
	rows, err := s.Store.Query(ctx, `SELECT count(*), issuer FROM insight_certificates GROUP BY issuer`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (c InsightCount, err error) { return c, row.Scan(&c.Count, &c.Name) })
}

func names(used []UsedCa) []string {
	out := []string{}
	for _, u := range used {
		out = append(out, u.Name)
	}
	return out
}

func (s *Server) caReportState(ctx context.Context) (out CaReportState, err error) {
	out.Enabled = s.CAReports != ""
	err = s.Store.QueryRow(ctx, `SELECT last_success_at, problem FROM ca_incident_reads`).Scan(&out.UpdatedAt, &out.Problem)
	return out, err
}

const incidentColumns = `bug, ca, title, severity, topics, opened_at, closed_at`

func (s *Server) scanIncident(row pgx.CollectableRow) (i CaIncident, err error) {
	err = row.Scan(&i.Bug, &i.Ca, &i.Title, &i.Severity, &i.Topics, &i.OpenedAt, &i.ClosedAt)
	base := s.CAReports
	if base == "" {
		base = caprogram.DefaultURL
	}
	i.Url = strings.TrimSuffix(base, "/") + "/show_bug.cgi?id=" + strconv.Itoa(i.Bug)
	return i, err
}

func (s *Server) caWatch(ctx context.Context, issuers []InsightCount) (out CaWatch, err error) {
	if out.State, err = s.caReportState(ctx); err != nil {
		return out, err
	}
	if out.Cas, err = s.usedCAs(ctx, issuers); err != nil {
		return out, err
	}
	rows, err := s.Store.Query(ctx, `SELECT `+incidentColumns+` FROM ca_incidents WHERE ca = ANY($1) AND severity = 'critical'
		AND (closed_at IS NULL OR closed_at > now() - interval '90 days') ORDER BY closed_at IS NOT NULL, opened_at DESC, bug DESC LIMIT 100`, names(out.Cas))
	if err != nil {
		return out, err
	}
	found, err := pgx.CollectRows(rows, s.scanIncident)
	if err != nil {
		return out, err
	}
	out.Incidents = list(found)
	err = s.Store.QueryRow(ctx, `SELECT count(*) FROM ca_incidents WHERE ca = ANY($1) AND severity <> 'critical' AND closed_at IS NULL`, names(out.Cas)).Scan(&out.OtherOpen)
	return out, err
}

func (s *Server) ListCaReports(ctx context.Context, _ ListCaReportsRequestObject) (ListCaReportsResponseObject, error) {
	out := CaReports{Cas: []CaReport{}}
	var err error
	if out.State, err = s.caReportState(ctx); err != nil {
		return nil, err
	}
	issuers, err := s.issuers(ctx)
	if err != nil {
		return nil, err
	}
	used, err := s.usedCAs(ctx, issuers)
	if err != nil {
		return nil, err
	}
	thisYear := time.Now().UTC().Year()
	out.FirstYear = thisYear - 9
	rows, err := s.Store.Query(ctx, `
		SELECT ca, count(*), count(*) FILTER (WHERE closed_at IS NULL), count(*) FILTER (WHERE opened_at > now() - interval '1 year'), count(*) FILTER (WHERE late),
		       count(*) FILTER (WHERE severity = 'critical'), count(*) FILTER (WHERE severity = 'high'), count(*) FILTER (WHERE severity = 'medium'), count(*) FILTER (WHERE severity = 'low'),
		       (SELECT array_agg((SELECT count(*) FROM ca_incidents y WHERE y.ca = x.ca AND date_part('year', y.opened_at AT TIME ZONE 'UTC') = n)::int ORDER BY n) FROM generate_series($1::int, $2::int) n)
		FROM ca_incidents x GROUP BY ca ORDER BY count(*) DESC, ca`, out.FirstYear, thisYear)
	if err != nil {
		return nil, err
	}
	reports, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c CaReport, err error) {
		return c, row.Scan(&c.Ca, &c.Total, &c.Open, &c.LastYear, &c.Late, &c.Critical, &c.High, &c.Medium, &c.Low, &c.Years)
	})
	if err != nil {
		return nil, err
	}
	// One without any report is good news, and worth showing if you use it.
	for _, u := range used {
		i := slices.IndexFunc(reports, func(c CaReport) bool { return c.Ca == u.Name })
		c := CaReport{Ca: u.Name, Years: make([]int, 10)}
		if i >= 0 {
			c = reports[i]
			reports = slices.Delete(reports, i, i+1)
		}
		c.Used = &u
		out.Cas = append(out.Cas, c)
	}
	out.Cas = append(out.Cas, reports...)
	return ListCaReports200JSONResponse(out), nil
}

func (s *Server) ListCaIncidents(ctx context.Context, r ListCaIncidentsRequestObject) (ListCaIncidentsResponseObject, error) {
	p := r.Params
	from, args := ` FROM ca_incidents WHERE true`, []any{}
	filter := func(sql string, value any) {
		args = append(args, value)
		from += " AND " + strings.ReplaceAll(sql, "?", "$"+strconv.Itoa(len(args)))
	}
	if p.Q != nil && strings.TrimSpace(*p.Q) != "" {
		filter(`(lower(ca) LIKE ? OR lower(title) LIKE ? OR bug::text LIKE ?)`, strings.ToLower(contains(*p.Q)))
	}
	if p.Ca != nil {
		filter(`ca = ?`, *p.Ca)
	}
	if p.Severity != nil {
		filter(`severity = ?`, string(*p.Severity))
	}
	if p.Open != nil {
		filter(`(closed_at IS NULL) = ?`, *p.Open)
	}
	if p.Yours != nil {
		issuers, err := s.issuers(ctx)
		if err != nil {
			return nil, err
		}
		used, err := s.usedCAs(ctx, issuers)
		if err != nil {
			return nil, err
		}
		args = append(args, names(used))
		filter(`(ca = ANY($`+strconv.Itoa(len(args))+`)) = ?`, *p.Yours)
	}
	var out CaIncidentPage
	if err := s.Store.QueryRow(ctx, `SELECT count(*)`+from, args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	limit, offset := page(p.Limit, p.Offset)
	rows, err := s.Store.Query(ctx, `SELECT `+incidentColumns+from+fmt.Sprintf(` ORDER BY opened_at DESC, bug DESC LIMIT %d OFFSET %d`, limit, offset), args...)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, s.scanIncident)
	out.Items = list(items)
	return ListCaIncidents200JSONResponse(out), err
}
