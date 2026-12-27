import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { NavLink, useSearchParams } from "react-router";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { useMe } from "./session";
import { Dialog, ErrorNote, every, formatDate, fromNow, intervals, Pager, SearchBox } from "./ui";

type Integration = Schemas["Integration"];
type Kind = Schemas["IntegrationKind"];

const refresh = () =>
  Promise.all(
    ["integrations", "certificates", "deployments", "domains", "zones"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })),
  );

const useIntegrations = () =>
  useQuery({
    queryKey: ["integrations"],
    queryFn: () => call(api.GET("/integrations")),
    refetchInterval: (s) => (s.state.data?.some((i) => i.syncing) ? 2000 : 30_000),
  });

/** The sections under "Connect a system", in order. Alerts have a place of their own. */
const sections: Record<Exclude<Kind["category"], "alerts">, { title: string; about: string }> = {
  certificate_authority: { title: "Certificate Authorities", about: "Issue your certificates." },
  dns: { title: "DNS Platforms", about: "Host your zones, and the records that prove a domain is yours." },
  edge: {
    title: "Edge Services",
    about: "CDNs, WAFs and firewalls that sit between the outside world and your servers.",
  },
  cloud: { title: "Cloud Certificate Stores", about: "Hold certificates for the load balancers and other services of a cloud." },
  monitoring: { title: "Monitoring", about: "Find certificates that nothing else here knows about." },
};

/** When it syncs, for one that is turned on. */
function schedule(i: Integration, kind?: Kind) {
  const minutes = i.syncMinutes ?? kind?.defaultSyncMinutes;
  if (!i.enabled || !minutes) return "";
  const next = i.nextSyncAt && !i.syncing ? `, next ${fromNow(i.nextSyncAt).replace("just now", "in less than a minute")}` : "";
  return ` ${kind?.alerts ? "Checks" : "Syncs"} ${every(minutes)}${next}.`;
}

export function Integrations() {
  const me = useMe();
  const admin = me.role === "admin";
  const kinds = useQuery({ queryKey: ["integration-kinds"], queryFn: () => call(api.GET("/integration-kinds")) });
  const list = useIntegrations();
  const [editing, setEditing] = useState<{ kind: Kind; integration: Integration | null } | null>(null);

  const connect = (kind: Kind) => setEditing({ kind, integration: null });

  // What a sync found belongs on the other pages too.
  const syncing = list.data?.some((i) => i.syncing);
  useEffect(() => {
    if (syncing === false) refresh();
  }, [syncing]);

  return (
    <main>
      <div className="title">
        <h1>Integrations</h1>
      </div>
      <ErrorNote error={list.error ?? kinds.error} />
      {list.data?.length === 0 && (
        <p className="empty">
          Nothing connected yet. {admin ? "Connect a system below" : "An admin can connect a system"} to bring in its
          certificates.
        </p>
      )}
      <ul className="rows">
        {list.data?.map((i) => {
          const kind = kinds.data?.find((k) => k.id === i.kind);
          return (
            <Row
              key={i.id}
              integration={i}
              kind={kind}
              canSync={atLeast(me.role, "operator")}
              onEdit={admin && kind ? () => setEditing({ kind, integration: i }) : undefined}
            />
          );
        })}
      </ul>
      {admin && (
        <>
          <div className="title">
            <h2>Connect a system</h2>
          </div>
          {Object.entries(sections).map(([category, { title, about }]) => (
            <section key={category} className="kinds" aria-label={title}>
              <h3>{title}</h3>
              <small>{about}</small>
              <KindList kinds={kinds.data?.filter((k) => k.category === category)} onConnect={connect} />
            </section>
          ))}
          <div className="title">
            <h2>Send alerts</h2>
          </div>
          <KindList kinds={kinds.data?.filter((k) => k.alerts)} onConnect={connect} />
        </>
      )}
      {editing && <EditDialog {...editing} onClose={() => setEditing(null)} />}
    </main>
  );
}

/** Leaves out what a system does not have, so that a platform without certificates to share does not look broken. */
function found(i: Integration) {
  return [
    [i.certificateCount, "certificate"],
    [i.deploymentCount, "location"],
    [i.domainCount, "domain"],
  ]
    .filter(([n]) => n)
    .map(([n, what]) => `, ${n} ${what}${n === 1 ? "" : "s"}`)
    .join("");
}

/** Which versions of its APIs are called. The name only helps to tell several apart. */
function apis({ apis }: Kind) {
  return apis.length === 1
    ? `API ${apis[0]!.version}`
    : `APIs: ${apis.map((a) => `${a.name} ${a.version}`).join(", ")}`;
}

function KindList({ kinds, onConnect }: { kinds?: Kind[]; onConnect: (k: Kind) => void }) {
  return (
    <ul className="rows">
      {kinds?.map((k) => (
        <li key={k.id}>
          <strong>
            {k.name}{" "}
            {k.apis.length > 0 && <span className="apis">{apis(k)}</span>}
          </strong>
          <small>{k.description}</small>
          <button type="button" onClick={() => onConnect(k)}>
            Connect
          </button>
        </li>
      ))}
    </ul>
  );
}

function Row(props: { integration: Integration; kind?: Kind; canSync: boolean; onEdit?: () => void }) {
  const { integration: i, kind, canSync, onEdit } = props;
  const sync = useMutation({
    mutationFn: () => call(api.POST("/integrations/{id}/sync", { params: { path: { id: i.id } } })),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["integrations"] }),
  });
  const [tone, label] = !i.enabled
    ? ["replaced", "Turned off"]
    : i.syncing
      ? ["replaced", "Syncing"]
      : i.problem
        ? ["expired", i.problem]
        : ["valid", "Healthy"];
  return (
    <li>
      <strong>{i.name}</strong>
      <small>
        <span className={`status ${tone}`}>{label}</span>
      </small>
      <small>
        {kind?.alerts ? (
          `${kind.name}. ${i.lastSuccessAt ? `Last looked for new alerts ${fromNow(i.lastSuccessAt)}.` : "Nothing sent yet."}${schedule(i, kind)}`
        ) : (
          <>
            {kind?.name ?? i.kind}
            {found(i)}.{" "}
            {i.lastSuccessAt ? `Last complete sync ${fromNow(i.lastSuccessAt)}.` : "No complete sync yet."}
            {schedule(i, kind)}
          </>
        )}
      </small>
      <ErrorNote error={sync.error} />
      <span className="actions">
        {canSync && i.enabled && (
          <button type="button" disabled={i.syncing || sync.isPending} onClick={() => sync.mutate()}>
            {kind?.alerts ? "Check now" : "Sync now"}
          </button>
        )}
        {onEdit && (
          <button type="button" onClick={onEdit}>
            Edit
          </button>
        )}
      </span>
    </li>
  );
}

function EditDialog({ kind, integration, onClose }: { kind: Kind; integration: Integration | null; onClose: () => void }) {
  const [name, setName] = useState(integration?.name ?? kind.name);
  const [enabled, setEnabled] = useState(integration?.enabled ?? true);
  const [settings, setSettings] = useState<Record<string, string>>(() =>
    Object.fromEntries(kind.fields.map((f) => [f.name, integration?.settings[f.name] ?? f.options[0] ?? ""])),
  );
  const [syncMinutes, setSyncMinutes] = useState(integration?.syncMinutes ?? null);
  const [confirming, setConfirming] = useState(false);
  const done = async () => {
    await refresh();
    onClose();
  };
  const save = useMutation({
    mutationFn: () =>
      call(
        integration
          ? api.PUT("/integrations/{id}", {
              params: { path: { id: integration.id } },
              body: { name, enabled, settings, syncMinutes },
            })
          : api.POST("/integrations", { body: { kind: kind.id, name, settings, syncMinutes } }),
      ),
    onSuccess: done,
  });
  const remove = useMutation({
    mutationFn: (id: string) => call(api.DELETE("/integrations/{id}", { params: { path: { id } } })),
    onSuccess: done,
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <Dialog title={integration ? `Edit ${integration.name}` : `Connect ${kind.name}`} onClose={onClose}>
      <form onSubmit={submit}>
        {kind.permissions.length > 0 && (
          <section className="permissions">
            <strong>What the credentials need</strong>
            <ul>
              {kind.permissions.map((p) => (
                <li key={p.name}>
                  {p.name}
                  <small>
                    {p.when && `Only if ${p.when}. `}
                    {p.why}
                  </small>
                </li>
              ))}
            </ul>
          </section>
        )}
        <label>
          Name
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        {kind.fields.map((f) => {
          const value = settings[f.name] ?? "";
          const set = (v: string) => setSettings({ ...settings, [f.name]: v });
          const kept = f.secret && !!integration;
          return (
            <label key={f.name}>
              {f.label}
              {f.optional && " (optional)"}
              {f.options.length > 0 ? (
                <select value={value} onChange={(e) => set(e.target.value)}>
                  {f.options.map((o) => (
                    <option key={o}>{o}</option>
                  ))}
                </select>
              ) : f.lines ? (
                <textarea
                  rows={6}
                  spellCheck={false}
                  required={!f.optional}
                  value={value}
                  onChange={(e) => set(e.target.value)}
                />
              ) : (
                <input
                  type={f.secret ? "password" : "text"}
                  autoComplete={f.secret ? "new-password" : "off"}
                  spellCheck={false}
                  required={!f.optional && !kept}
                  value={value}
                  onChange={(e) => set(e.target.value)}
                />
              )}
              {(kept || f.help) && <small>{kept ? "Leave blank to keep the current one." : f.help}</small>}
            </label>
          );
        })}
        <label>
          {kind.alerts ? "Look for new alerts" : "Sync"}
          <select
            value={syncMinutes ?? ""}
            onChange={(e) => setSyncMinutes(e.target.value ? Number(e.target.value) : null)}
          >
            <option value="">Default ({every(kind.defaultSyncMinutes)})</option>
            {/* The API takes any number of minutes, so what is set may not be one of these. */}
            {[...new Set([...intervals, ...(integration?.syncMinutes ? [integration.syncMinutes] : [])])]
              .sort((a, b) => a - b)
              .map((m) => (
                <option key={m} value={m}>
                  {every(m).replace("e", "E")}
                </option>
              ))}
          </select>
          <small>
            {kind.alerts
              ? "Each message holds everything that is new since the last one."
              : "Between syncs, changes there do not show here. A failed sync is tried again after 10 minutes at most."}
          </small>
        </label>
        {integration && (
          <label className="check">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            {kind.alerts ? "Send alerts" : "Sync automatically"}
          </label>
        )}
        {confirming && <p>{kind.alerts ? "Its address will be deleted, and it gets no more alerts." : "Its credentials and domain list will be deleted. Certificates it found stay, unless it only described them, or found them in public logs and nothing else knows them."}</p>}
        <ErrorNote error={save.error ?? remove.error} />
        <span className="actions">
          <button className="primary" disabled={save.isPending}>
            {integration ? "Save" : "Connect"}
          </button>
          {integration && (
            <button
              type="button"
              className="danger"
              disabled={remove.isPending}
              onClick={() => (confirming ? remove.mutate(integration.id) : setConfirming(true))}
            >
              {confirming ? "Confirm disconnect" : "Disconnect"}
            </button>
          )}
        </span>
      </form>
    </Dialog>
  );
}

const limit = 50;
const statusLabel = { valid: "Valid", expiring: "Expiring", expired: "Expired", pending: "Not validated" };
type Status = keyof typeof statusLabel;

export function Domains() {
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get("q") ?? "");
  const [status, setStatus] = useState<Status | "">("");
  const [offset, setOffset] = useState(0);
  const query = { q: q || undefined, status: status || undefined, limit, offset };
  const list = useQuery({
    queryKey: ["domains", query],
    queryFn: () => call(api.GET("/domains", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  return (
    <main>
      <div className="title">
        <h1>Domains</h1>
      </div>
      <DomainTabs />
      <div className="filters">
        <SearchBox
          label="Search domains"
          placeholder="Search domain, DNS provider or account"
          value={q}
          onChange={(text) => {
            setQ(text);
            setOffset(0);
          }}
        />
        <select
          aria-label="Status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as Status | "");
            setOffset(0);
          }}
        >
          <option value="">Any status</option>
          {Object.entries(statusLabel).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && (
        <p className="empty">
          {q || status
            ? "No domains match."
            : "No domains yet. They come from integrations with CAs, which must validate a domain before issuing for it."}
        </p>
      )}
      {!!list.data?.items.length && (
        <table>
          <thead>
            <tr>
              <th>Domain</th>
              <th>Validation</th>
              <th>DNS records at</th>
              <th>Validated for</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((d) => (
              <tr key={d.id}>
                <td data-label="Domain">
                  <strong>{d.name}</strong>
                </td>
                <td data-label="Validation">
                  <span className={`status ${d.status === "pending" ? "expiring" : d.status}`}>
                    {statusLabel[d.status]}
                    {d.validUntil && d.status !== "pending" && `, ${d.status === "expired" ? "ended" : "ends"} ${fromNow(d.validUntil)}`}
                  </span>
                  {d.validUntil && <small>{formatDate(d.validUntil)}</small>}
                </td>
                <td data-label="DNS">
                  <DnsHost dns={d.dns} domain={d.name} />
                </td>
                <td data-label="For">
                  {d.integration}
                  {d.method && <small>{d.method}</small>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.data && <Pager offset={offset} limit={limit} total={list.data.total} onChange={setOffset} />}
    </main>
  );
}

function DomainTabs() {
  return (
    <nav className="tabs" aria-label="Domains">
      <NavLink to="/domains" end>
        Validations
      </NavLink>
      <NavLink to="/domains/zones">DNS zones</NavLink>
    </nav>
  );
}

type ZoneStatus = Schemas["ZoneStatus"];
const zoneStatus: Record<ZoneStatus, { label: string; color: string }> = {
  undelegated: { label: "Undelegated", color: "expiring" },
  elsewhere: { label: "Hosted elsewhere", color: "expiring" },
  in_use: { label: "In use", color: "valid" },
  unknown: { label: "Not known yet", color: "" },
};

/** Every zone in the connected DNS platforms, and whether the world uses it. */
export function Zones() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<ZoneStatus | "">("");
  const [offset, setOffset] = useState(0);
  const query = { q: q || undefined, status: status || undefined, limit, offset };
  const list = useQuery({
    queryKey: ["zones", query],
    queryFn: () => call(api.GET("/zones", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  return (
    <main>
      <div className="title">
        <h1>Domains</h1>
      </div>
      <DomainTabs />
      <div className="filters">
        <SearchBox
          label="Search zones"
          placeholder="Search zone, integration, account or DNS provider"
          value={q}
          onChange={(text) => {
            setQ(text);
            setOffset(0);
          }}
        />
        <select
          aria-label="Status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ZoneStatus | "");
            setOffset(0);
          }}
        >
          <option value="">Any status</option>
          {Object.entries(zoneStatus).map(([k, { label }]) => (
            <option key={k} value={k}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && (
        <p className="empty">
          {q || status ? "No zones match." : "No zones yet. They come from DNS platforms, such as Route 53, NS1 or MarkMonitor."}
        </p>
      )}
      {!!list.data?.items.length && (
        <table>
          <thead>
            <tr>
              <th>Zone</th>
              <th>Held in</th>
              <th>Status</th>
              <th>Public nameservers</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((z) => (
              <tr key={z.id}>
                <td data-label="Zone">
                  <strong>{z.name}</strong>
                </td>
                <td data-label="Held in">
                  {z.integration}
                  {z.place && <small>{z.place}</small>}
                </td>
                <td data-label="Status">
                  <span className={`status ${zoneStatus[z.status].color}`}>{zoneStatus[z.status].label}</span>
                  {z.public && <small>Checked {fromNow(z.public.checkedAt)}</small>}
                </td>
                <td data-label="Nameservers">
                  {z.public?.provider || <span className="muted">{z.public ? "None" : "Not known"}</span>}
                  {z.public?.nameservers.map((ns) => <small key={ns}>{ns}</small>)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.data && <Pager offset={offset} limit={limit} total={list.data.total} onChange={setOffset} />}
    </main>
  );
}

function DnsHost({ dns, domain }: { dns: Schemas["Domain"]["dns"]; domain: string }) {
  if (!dns) return <small>Not known yet</small>;
  if (!dns.zone) return <span className="status expired">No public nameservers</span>;
  return (
    <span title={dns.nameservers.join("\n")}>
      {dns.provider}
      {dns.place && <small>{dns.place}</small>}
      {dns.integration && !dns.place && dns.integration !== dns.provider && <small>{dns.integration}</small>}
      {dns.zone !== domain.replace(/^\*\./, "") && <small>In the zone {dns.zone}</small>}
    </span>
  );
}
