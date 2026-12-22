import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, NavLink, useSearchParams } from "react-router";
import { api, call, type Schemas } from "./api";
import { Bars, count, Parts, type Part, Ring, Split, Stack } from "./charts";
import { ErrorNote, formatDate, fromNow, Pager } from "./ui";

const limit = 50;
type Rotation = Schemas["Rotation"];
type Check = Schemas["InsightCheck"];

const day = (iso: string) => new Date(`${iso}T00:00:00Z`);
const shortDay = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
const longDay = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });
const shortMonth = new Intl.DateTimeFormat(undefined, { month: "short", timeZone: "UTC" });
const longMonth = new Intl.DateTimeFormat(undefined, { month: "long", year: "numeric", timeZone: "UTC" });

function Tabs() {
  return (
    <nav className="tabs" aria-label="Insights">
      <NavLink to="/insights" end>
        Overview
      </NavLink>
      <NavLink to="/insights/cas">CA reports</NavLink>
    </nav>
  );
}

const useInsights = () =>
  useQuery({ queryKey: ["insights"], queryFn: () => call(api.GET("/insights")), refetchInterval: 60_000 });

const rotationParts = (r: Rotation, link: (check: string) => string): Part[] => [
  { label: "Renewed by this CLM", tone: "s1", n: r.clm },
  { label: "Renewed by the platform", tone: "s2", n: r.platform },
  { label: "Nothing known to renew it", tone: "s3", n: r.manual, to: link("manual_rotation") },
];

const findings = (params: Record<string, string>) => `/insights/findings?${new URLSearchParams(params)}`;

export function Insights() {
  const { data, error } = useInsights();
  if (!data) {
    return (
      <main>
        <h1>Insights</h1>
        <ErrorNote error={error} />
      </main>
    );
  }
  const { health, rotation, total } = data;
  const automatic = rotation.clm + rotation.platform;
  const problems = data.checks.filter((c) => c.critical + c.warning > 0);
  const tidy = data.checks.filter((c) => c.info > 0);
  const clear = data.checks.filter((c) => c.critical + c.warning + c.info === 0);
  return (
    <main>
      <div className="title">
        <h1>Insights</h1>
      </div>
      <Tabs />
      <ErrorNote error={error} />
      {total === 0 && (
        <p className="empty">
          There are no certificates to look at yet. <Link to="/integrations">Connect a system</Link>,{" "}
          <Link to="/locations">add hostnames</Link> or import some.
        </p>
      )}
      {total > 0 && (
        <div className="columns">
          <section>
            <h2>Health</h2>
            <Ring
              label="certificates"
              total={total}
              parts={[
                { label: "Critical", tone: "bad", n: health.critical, to: findings({ severity: "critical" }) },
                { label: "Needs attention", tone: "warn", n: health.warning, to: findings({ severity: "warning" }) },
                {
                  label: "Chain not known",
                  tone: "none",
                  n: health.unknown,
                  to: findings({ severity: "info" }),
                  note: health.unknown ? "No other problem, but not fully checked" : undefined,
                },
                { label: "Healthy", tone: "good", n: health.healthy },
              ]}
            />
            <p className="muted">
              Replaced certificates and ended ones that nothing serves do not count.
              {data.onlyLogged > 0 && ` Neither do ${count(data.onlyLogged)} that only the public logs know.`}
            </p>
          </section>
          <section>
            <h2>Automatic renewal</h2>
            <p className="big">
              <strong>{automatic === total ? 100 : Math.min(99, Math.round((automatic / total) * 100))}%</strong> renew by themselves
            </p>
            <Split parts={rotationParts(rotation, () => "")} />
            <Parts total={total} parts={rotationParts(rotation, (check) => findings({ check }))} />
          </section>
        </div>
      )}

      <h2 className="section">What needs attention</h2>
      {problems.length === 0 && <p className="empty">Nothing. Every check that could be done came out clean.</p>}
      {problems.length > 0 && <CheckList checks={problems} />}
      {tidy.length > 0 && (
        <>
          <h3>Worth tidying up</h3>
          <CheckList checks={tidy} />
        </>
      )}
      {clear.length > 0 && <p className="muted clear">Nothing found for: {clear.map((c) => c.title).join(", ")}.</p>}

      {total > 0 && (
        <>
          <h2 className="section">Moving to automatic renewal</h2>
          <BurnDown days={data.days} />
          <Teams teams={data.teams} />

          <h2 className="section">When certificates end</h2>
          <Stack
            kind="columns"
            caption="Certificates that end in each month"
            series={[
              { label: "Nothing known to renew it", tone: "s3" },
              { label: "Renews by itself", tone: "s2" },
            ]}
            columns={data.months.map((m) => ({
              label: shortMonth.format(day(m.month)),
              title: longMonth.format(day(m.month)),
              values: [m.manual, m.automatic],
            }))}
          />

          <div className="columns">
            <section>
              <h2>Who issued them</h2>
              <Bars items={data.issuers.map((i) => ({ ...i, name: i.name || "Not known" }))} />
            </section>
            <section>
              <h2>Kinds of keys</h2>
              <Bars items={data.keyTypes.map((i) => ({ ...i, name: i.name || "Not known" }))} />
            </section>
          </div>
        </>
      )}

      <h2 className="section">Critical reports about your CAs</h2>
      <Watch watch={data.caWatch} />
    </main>
  );
}

function CheckList({ checks }: { checks: Check[] }) {
  return (
    <ul className="checks">
      {checks.map((c) => (
        <li key={c.id}>
          <Link to={findings({ check: c.id })}>
            <span className="tally">
              <strong>{count(c.critical + c.warning + c.info)}</strong>
              {c.critical > 0 ? (
                <span className="status expired">{c.critical === c.critical + c.warning ? "Critical" : `${count(c.critical)} critical`}</span>
              ) : c.warning > 0 ? (
                <span className="status expiring">Attention</span>
              ) : null}
            </span>
            <span>
              <strong>{c.title}</strong>
              <small>{c.why}</small>
            </span>
            <span aria-hidden="true">›</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function BurnDown({ days }: { days: Schemas["InsightDay"][] }) {
  const first = days[0];
  const last = days[days.length - 1];
  if (!first || !last) return <p className="empty">The first numbers are being recorded. Come back in a moment.</p>;
  const change = last.rotation.manual - first.rotation.manual;
  return (
    <>
      <p className="intro">
        {days.length === 1
          ? `Recording started today, with ${count(last.rotation.manual)} that nothing is known to renew. A new point is added each day, so there is no history from before this.`
          : `${count(last.rotation.manual)} left that nothing is known to renew, ${
              change === 0 ? "as many as" : `${count(Math.abs(change))} ${change < 0 ? "fewer" : "more"} than`
            } on ${longDay.format(day(first.day))}.`}
      </p>
      {days.length > 1 && (
        <Stack
          kind="areas"
          caption="Certificates by what renews them, for each day"
          series={[
            { label: "Nothing known to renew it", tone: "s3" },
            { label: "Renewed by the platform", tone: "s2" },
            { label: "Renewed by this CLM", tone: "s1" },
          ]}
          columns={days.map((d) => ({
            label: shortDay.format(day(d.day)),
            title: longDay.format(day(d.day)),
            values: [d.rotation.manual, d.rotation.platform, d.rotation.clm],
          }))}
        />
      )}
    </>
  );
}

function Teams({ teams }: { teams: Schemas["TeamRotation"][] }) {
  const sum = (r: Rotation) => r.clm + r.platform + r.manual;
  return (
    <table className="teams">
      <thead>
        <tr>
          <th>Team</th>
          <th>Renews by itself</th>
          <th>Left to move</th>
        </tr>
      </thead>
      <tbody>
        {teams.map((t) => {
          const all = sum(t.rotation);
          const rest: Record<string, string> = t.teamId ? { team: t.teamId } : { unowned: "1" };
          return (
            <tr key={t.teamId ?? ""}>
              <td data-label="Team">{t.team ?? <span className="muted">No owner</span>}</td>
              <td data-label="Automatic">
                <Split parts={rotationParts(t.rotation, () => "")} />
                <small>
                  {count(all - t.rotation.manual)} of {count(all)}
                </small>
              </td>
              <td data-label="Left">
                {t.rotation.manual ? (
                  <Link to={findings({ check: "manual_rotation", ...rest })}>{count(t.rotation.manual)}</Link>
                ) : (
                  <span className="status valid">Done</span>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Keeps filters in the address, so that a list can be shared. */
function useFilters() {
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState(params.get("q") ?? "");
  const set = (changes: Record<string, string | null>) =>
    setParams(
      (old) => {
        const next = new URLSearchParams(old);
        next.delete("offset");
        for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k);
        return next;
      },
      { replace: true },
    );
  useEffect(() => {
    if (text === (params.get("q") ?? "")) return;
    const timer = setTimeout(() => set({ q: text || null }), 250);
    return () => clearTimeout(timer);
  });
  return { params, set, text, setText, offset: Number(params.get("offset")) || 0 };
}

const severityLabel = { critical: "Critical", warning: "Attention", info: "To tidy up" };
const severityClass = { critical: "expired", warning: "expiring", info: "replaced" };

export function Findings() {
  const { params, set, text, setText, offset } = useFilters();
  const check = params.get("check") as Schemas["InsightCheckId"] | null;
  const query = {
    check: check ?? undefined,
    q: params.get("q") ?? undefined,
    severity: (params.get("severity") as Schemas["InsightSeverity"] | null) ?? undefined,
    ownerTeamId: params.get("team") ?? undefined,
    unowned: params.has("unowned") || undefined,
    limit,
    offset,
  };
  const list = useQuery({
    queryKey: ["insights", "findings", query],
    queryFn: () => call(api.GET("/insights/findings", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  const teams = useQuery({ queryKey: ["teams"], queryFn: () => call(api.GET("/teams")) });
  const about = useInsights().data?.checks.find((c) => c.id === check);
  const certificates = !["platforms", "hostnames", "domains", "integrations"].includes(check ?? "");
  const title =
    check === "manual_rotation"
      ? "Nothing known to renew it"
      : check
        ? (about?.title ?? "")
        : { critical: "Critical certificates", warning: "Certificates that need attention", info: "Chain not known" }[
            query.severity ?? "critical"
          ];
  const why =
    check === "manual_rotation"
      ? "No automatic workflow here renews these, and neither does every platform that serves them. Something else may, such as a script on a server, but nothing here can see that."
      : about?.why;
  return (
    <main>
      <Link to="/insights" className="back">
        Insights
      </Link>
      <div className="title">
        <h1>{title}</h1>
      </div>
      {why && <p className="intro">{why}</p>}
      <div className="filters">
        <input
          type="search"
          aria-label="Search"
          placeholder={certificates ? "Search name or issuer" : "Search name"}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        {check && check !== "manual_rotation" && (
          <select aria-label="Severity" value={query.severity ?? ""} onChange={(e) => set({ severity: e.target.value })}>
            <option value="">Any severity</option>
            {Object.entries(severityLabel).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        )}
        {certificates && (
          <select
            aria-label="Owner"
            value={query.unowned ? "none" : (query.ownerTeamId ?? "")}
            onChange={(e) =>
              set(e.target.value === "none" ? { unowned: "1", team: null } : { unowned: null, team: e.target.value })
            }
          >
            <option value="">Any owner</option>
            <option value="none">No owner</option>
            {teams.data?.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
        )}
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && <p className="empty">Nothing here.</p>}
      {!!list.data?.items.length && (
        <table aria-busy={list.isPlaceholderData} className="findings">
          <thead>
            <tr>
              <th>Name</th>
              <th>What and why</th>
              <th>{certificates ? "Owner" : "From"}</th>
              <th>Ends</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((f) => (
              <tr key={f.kind + f.id}>
                <td data-label="Name">
                  <Link to={target(f)}>{f.name}</Link>
                  {f.issuer && <small>{f.issuer}</small>}
                </td>
                <td data-label="Why">
                  {check !== "manual_rotation" && (
                    <span className={`status ${severityClass[f.severity]}`}>{severityLabel[f.severity]}</span>
                  )}
                  <span className="why">{f.detail}</span>
                </td>
                <td data-label={certificates ? "Owner" : "From"}>
                  {certificates ? (f.owner ?? <span className="muted">No owner</span>) : (f.integration ?? "")}
                </td>
                <td data-label="Ends">
                  {f.endsAt && (
                    <span>
                      {fromNow(f.endsAt)}
                      <small>{formatDate(f.endsAt)}</small>
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.data && (
        <Pager offset={offset} limit={limit} total={list.data.total} onChange={(n) => set({ offset: n ? String(n) : null })} />
      )}
    </main>
  );
}

function target(f: Schemas["Finding"]) {
  const q = encodeURIComponent(f.name);
  switch (f.kind) {
    case "certificate":
      return `/certificates/${f.id}`;
    case "deployment":
      return `/locations/platforms?q=${q}`;
    case "hostname":
      return `/locations?q=${encodeURIComponent(f.name.replace(/:\d+$/, ""))}`;
    case "domain":
      return `/domains?q=${q}`;
    case "integration":
      return "/integrations";
  }
}

/** What the checks have against one certificate. */
export function CertificateFindings({ items }: { items: Schemas["CertificateFinding"][] }) {
  const shown = items.filter((f) => f.severity !== "info" || f.check === "chain_unknown");
  if (!shown.length) return null;
  return (
    <ul className="rows against">
      {shown.map((f) => (
        <li key={f.check}>
          <strong>
            <span className={`status ${severityClass[f.severity]}`}>{severityLabel[f.severity]}</span>: {f.title}
          </strong>
          <small>{f.detail}</small>
        </li>
      ))}
    </ul>
  );
}

const incidentClass = { critical: "expired", high: "expiring", medium: "", low: "replaced" };
const incidentLabel = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

/** Why there is nothing to show about CAs, if so. */
function State({ state }: { state: Schemas["CaReportState"] }) {
  if (!state.enabled) return <p className="empty">Reading CA reports is turned off on this server, with CLM_CA_REPORTS.</p>;
  if (state.problem) {
    return (
      <p className="notice">
        <strong>The reports could not be read.</strong> {state.problem}. It is tried again every hour.
        {state.updatedAt && ` These are from ${formatDate(state.updatedAt)}.`}
      </p>
    );
  }
  if (!state.updatedAt) return <p className="empty">The reports are being read for the first time.</p>;
  return null;
}

function Watch({ watch }: { watch: Schemas["CaWatch"] }) {
  const { state, cas, incidents, otherOpen } = watch;
  return (
    <>
      <State state={state} />
      {cas.length === 0 && (
        <p className="empty">None of your integrations or certificates point to a public CA yet.</p>
      )}
      {cas.length > 0 && (
        <p className="intro">
          Watching{" "}
          {cas.map((c, i) => (
            <span key={c.name}>
              {i > 0 && (i === cas.length - 1 ? " and " : ", ")}
              <Link to={`/insights/cas?ca=${encodeURIComponent(c.name)}`} title={usedFor(c)}>
                {c.name}
              </Link>
            </span>
          ))}
          , because you connected them or have certificates from them.
        </p>
      )}
      {incidents.length > 0 && <Incidents items={incidents} />}
      {cas.length > 0 && state.updatedAt && (
        <p className={incidents.length ? "muted" : "empty"}>
          {incidents.length === 0 && "No critical reports. "}
          {otherOpen > 0 && (
            <Link to="/insights/cas?yours=1&open=1">
              {count(otherOpen)} less severe {otherOpen === 1 ? "report is" : "reports are"} open
            </Link>
          )}
        </p>
      )}
    </>
  );
}

const usedFor = (c: Schemas["UsedCa"]) =>
  [
    c.integrations.length > 0 && `Connected as ${c.integrations.join(", ")}`,
    c.certificates > 0 && `${count(c.certificates)} certificate${c.certificates === 1 ? "" : "s"}`,
  ]
    .filter(Boolean)
    .join(", ");

function Incidents({ items }: { items: Schemas["CaIncident"][] }) {
  return (
    <table className="incidents">
      <thead>
        <tr>
          <th>CA</th>
          <th>Report</th>
          <th>Severity</th>
          <th>State</th>
        </tr>
      </thead>
      <tbody>
        {items.map((i) => (
          <tr key={i.bug}>
            <td data-label="CA">{i.ca}</td>
            <td data-label="Report">
              <a href={i.url} target="_blank" rel="noreferrer">
                {i.title}
              </a>
              <small>{[...i.topics, `Bug ${i.bug}`].join(", ")}</small>
            </td>
            <td data-label="Severity">
              <span className={`status ${incidentClass[i.severity]}`}>{incidentLabel[i.severity]}</span>
            </td>
            <td data-label="State">
              <span>
                {i.closedAt ? "Closed" : <strong>Open</strong>}
                <small>
                  {i.closedAt ? `${formatDate(i.openedAt)} to ${formatDate(i.closedAt)}` : `Since ${formatDate(i.openedAt)}`}
                </small>
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const orders = {
  yours: "Yours first",
  total: "Most reports",
  lastYear: "Most in the last 12 months",
  open: "Most open",
  late: "Most late revocations",
} as const;
type Order = keyof typeof orders;

export function CaReports() {
  const { params, set, text, setText, offset } = useFilters();
  const [order, setOrder] = useState<Order>("yours");
  const [all, setAll] = useState(false);
  const ca = params.get("ca");
  const query = {
    q: params.get("q") ?? undefined,
    ca: ca ?? undefined,
    severity: (params.get("severity") as Schemas["IncidentSeverity"] | null) ?? undefined,
    open: params.has("open") || undefined,
    yours: params.has("yours") || undefined,
    limit,
    offset,
  };
  const reports = useQuery({ queryKey: ["ca-reports"], queryFn: () => call(api.GET("/ca-reports")) });
  const list = useQuery({
    queryKey: ["ca-incidents", query],
    queryFn: () => call(api.GET("/ca-incidents", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  const data = reports.data;
  const sorted = data && order !== "yours" ? data.cas.toSorted((a, b) => b[order] - a[order]) : (data?.cas ?? []);
  const few = Math.max(10, sorted.filter((c) => c.used).length);
  const cas = all ? sorted : sorted.slice(0, few);
  return (
    <main>
      <div className="title">
        <h1>Insights</h1>
      </div>
      <Tabs />
      <p className="intro">
        CAs have to report their own mistakes in{" "}
        <a href="https://wiki.mozilla.org/CA/Incident_Dashboard" target="_blank" rel="noreferrer">
          Mozilla's public bug tracker
        </a>
        . This list is read from it once a day. The severity comes from the labels there, and is our own reading:
        critical means that a CA loses trust, or that website certificates should have been revoked by now. Big CAs have
        more reports because they issue more, so compare with care.
      </p>
      <ErrorNote error={reports.error} />
      {data && <State state={data.state} />}
      {cas.length > 0 && data && (
        <>
          <div className="filters">
            <select aria-label="Order" value={order} onChange={(e) => setOrder(e.target.value as Order)}>
              {Object.entries(orders).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </div>
          <table className="cas">
            <thead>
              <tr>
                <th>CA</th>
                <th>Reports</th>
                <th>Last 12 months</th>
                <th>Open now</th>
                <th>Late revocations</th>
                <th>
                  {data.firstYear} to {data.firstYear + 9}
                </th>
              </tr>
            </thead>
            <tbody>
              {cas.map((c) => (
                <tr key={c.ca} aria-selected={c.ca === ca}>
                  <td data-label="CA">
                    <button type="button" className="link" onClick={() => set({ ca: c.ca === ca ? null : c.ca, yours: null })}>
                      {c.ca}
                    </button>
                    {c.used && <small>Yours: {usedFor(c.used)}</small>}
                  </td>
                  <td data-label="Reports">
                    <span>
                      {count(c.total)}
                      {c.critical > 0 && <small>{count(c.critical)} critical</small>}
                    </span>
                  </td>
                  <td data-label="12 months">{count(c.lastYear)}</td>
                  <td data-label="Open">{count(c.open)}</td>
                  <td data-label="Late">{count(c.late)}</td>
                  <td data-label="By year">
                    <Years years={c.years} first={data.firstYear} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {sorted.length > few && (
            <button type="button" className="plain" onClick={() => setAll(!all)}>
              {all ? "Show fewer" : `Show all ${sorted.length} CAs`}
            </button>
          )}
        </>
      )}

      <h2 className="section">{ca ? `Reports about ${ca}` : "All reports"}</h2>
      <div className="filters">
        <input
          type="search"
          aria-label="Search reports"
          placeholder="Search CA, title or bug number"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <select aria-label="Severity" value={query.severity ?? ""} onChange={(e) => set({ severity: e.target.value })}>
          <option value="">Any severity</option>
          {Object.entries(incidentLabel).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <label className="check">
          <input type="checkbox" checked={!!query.open} onChange={(e) => set({ open: e.target.checked ? "1" : null })} />
          Open only
        </label>
        {ca ? (
          <button type="button" onClick={() => set({ ca: null })}>
            Show all CAs
          </button>
        ) : (
          <label className="check">
            <input type="checkbox" checked={!!query.yours} onChange={(e) => set({ yours: e.target.checked ? "1" : null })} />
            Your CAs only
          </label>
        )}
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && <p className="empty">No reports match.</p>}
      {!!list.data?.items.length && <Incidents items={list.data.items} />}
      {list.data && (
        <Pager offset={offset} limit={limit} total={list.data.total} onChange={(n) => set({ offset: n ? String(n) : null })} />
      )}
    </main>
  );
}

function Years({ years, first }: { years: number[]; first: number }) {
  const most = Math.max(1, ...years);
  const text = years.map((n, i) => `${first + i}: ${n}`).join(", ");
  return (
    <span className="years" role="img" aria-label={text}>
      {years.map((n, i) => (
        <span key={first + i} title={`${first + i}: ${n}`}>
          <span style={{ height: `${n ? Math.max(8, (n / most) * 100) : 0}%` }} />
        </span>
      ))}
    </span>
  );
}
