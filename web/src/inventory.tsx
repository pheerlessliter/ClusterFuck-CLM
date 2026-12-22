import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { CertificateFindings } from "./insights";
import { OpenReplacements, ReplaceDialog } from "./replacements";
import { OpenRequests, Renewal, RequestDialog, useIssuers } from "./requests";
import { useMe } from "./session";
import { Dialog, ErrorNote, formatDate, formatTime, fromNow, Life, Pager, SearchBox } from "./ui";

const limit = 50;
const statusLabel = { valid: "Valid", expiring: "Expiring", expired: "Expired", revoked: "Revoked", replaced: "Replaced" };
type Status = keyof typeof statusLabel;
const sorts = {
  notAfter: "Expiring soonest",
  "-notAfter": "Expiring last",
  name: "Name",
  "-firstSeen": "Newest found",
} as const;
type Sort = keyof typeof sorts;

export function Inventory() {
  const me = useMe();
  const [params, setParams] = useSearchParams();
  const [importing, setImporting] = useState(false);
  const [replacing, setReplacing] = useState(false);
  const [requesting, setRequesting] = useState(false);
  const canRequest = useIssuers().length > 0;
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

  const offset = Number(params.get("offset")) || 0;
  const status = params.get("status") as Status | null;
  const query = {
    q: params.get("q") ?? undefined,
    status: status ?? undefined,
    ownerTeamId: params.get("team") ?? undefined,
    unowned: params.has("unowned") || undefined,
    locationUnknown: params.has("unlocated") || undefined,
    // Usually revoked on purpose. Those still being served stay, and the Revoked view has them all.
    withoutRevoked: !status || undefined,
    sort: (params.get("sort") as Sort | null) ?? undefined,
    limit,
    offset,
  };
  const list = useQuery({
    queryKey: ["certificates", "groups", query],
    queryFn: () => call(api.GET("/certificates/groups", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  const hiddenQuery = { ...query, withoutRevoked: undefined, status: "revoked" as const, locationUnknown: true, limit: 1, offset: 0 };
  const hidden = useQuery({
    queryKey: ["certificates", "groups", hiddenQuery],
    queryFn: () => call(api.GET("/certificates/groups", { params: { query: hiddenQuery } })),
    enabled: !status,
    placeholderData: keepPreviousData,
  });
  const revoked = status ? 0 : (hidden.data?.certificateTotal ?? 0);
  const summary = useQuery({
    queryKey: ["certificates", "summary"],
    queryFn: () => call(api.GET("/certificates/summary", { params: { query: { withoutRevoked: true } } })),
  });
  const teams = useQuery({ queryKey: ["teams"], queryFn: () => call(api.GET("/teams")) });

  const count = summary.data;
  const views: { label: string; n?: number; on: boolean; go: Record<string, string | null>; tone?: string }[] = [
    { label: "All", n: count?.total, on: !status && !query.unowned && !query.locationUnknown, go: {} },
    { label: "Expired", n: count?.expired, on: status === "expired", go: { status: "expired" }, tone: "expired" },
    { label: "Expiring", n: count?.expiring, on: status === "expiring", go: { status: "expiring" }, tone: "expiring" },
    { label: "Revoked", n: count?.revoked, on: status === "revoked", go: { status: "revoked" }, tone: "expired" },
    { label: "Location unknown", n: count?.locationUnknown, on: !!query.locationUnknown, go: { unlocated: "1" } },
    { label: "No owner", n: count?.unowned, on: !!query.unowned, go: { unowned: "1" } },
  ];
  const filtered = !!(query.q || query.ownerTeamId || !views[0]?.on);

  return (
    <main>
      <div className="title">
        <h1>Certificates</h1>
        {atLeast(me.role, "member") && (
          <span className="actions">
            <button type="button" className={canRequest ? undefined : "primary"} onClick={() => setImporting(true)}>
              Import certificates
            </button>
            {canRequest && (
              <button type="button" onClick={() => setReplacing(true)}>
                Replace many
              </button>
            )}
            {canRequest && (
              <button type="button" className="primary" onClick={() => setRequesting(true)}>
                Request certificate
              </button>
            )}
          </span>
        )}
      </div>

      {!!count?.deploymentProblems && (
        <p className="notice">
          <strong>
            {count.deploymentProblems} deployment{count.deploymentProblems === 1 ? " needs" : "s need"} attention.
          </strong>{" "}
          <Link to="/locations/platforms?problem=1">See what is stuck</Link>
        </p>
      )}

      <OpenReplacements />
      <OpenRequests />

      <div className="views">
        {views.map((v) => (
          <button
            type="button"
            key={v.label}
            aria-pressed={v.on}
            className={v.n ? v.tone : undefined}
            onClick={() => set({ status: null, unowned: null, unlocated: null, ...v.go })}
          >
            <strong>{v.n ?? "–"}</strong>
            {v.label}
          </button>
        ))}
      </div>

      <div className="filters">
        <SearchBox
          label="Search certificates"
          placeholder="Search name, issuer, serial or fingerprint"
          value={text}
          onChange={setText}
        />
        <select aria-label="Owner" value={query.ownerTeamId ?? ""} onChange={(e) => set({ team: e.target.value })}>
          <option value="">Any owner</option>
          {teams.data?.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
        <select aria-label="Sort by" value={query.sort ?? "notAfter"} onChange={(e) => set({ sort: e.target.value })}>
          {Object.entries(sorts).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </div>

      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && (
        <p className="empty">
          {filtered ? (
            "No certificates match."
          ) : (
            <>
              {!!count?.deployments && (
                <>
                  Your platforms report <Link to="/locations/platforms">{count.deployments} locations</Link>, but not the
                  certificates themselves.{" "}
                </>
              )}
              Nothing here yet. <Link to="/integrations">Connect a CA</Link>, import certificates you already have, or{" "}
              <Link to="/locations">add hostnames</Link> to find the ones being served.
            </>
          )}
        </p>
      )}
      {!!list.data?.items.length && (
        <table className="certificates" aria-busy={list.isPlaceholderData}>
          <thead>
            <tr>
              <th>Name</th>
              <th>Expires</th>
              <th>Seen live by</th>
              <th>Owner</th>
              <th>Issuer</th>
            </tr>
          </thead>
          {list.data.items.map((g) => (
            <Group key={g.certificates[0]?.id} group={g} />
          ))}
        </table>
      )}
      {!!list.data && list.data.certificateTotal > list.data.total && (
        <p className="muted total">
          {list.data.certificateTotal} certificates in {list.data.total} group{list.data.total > 1 ? "s" : ""}. Those for exactly the same
          names are together.
        </p>
      )}
      {revoked > 0 && (
        <p className="muted total">
          {revoked} revoked certificate{revoked > 1 ? "s that nothing serves are" : " that nothing serves is"} hidden.{" "}
          <button type="button" className="link" onClick={() => set({ status: "revoked", unowned: null, unlocated: null })}>
            Show revoked
          </button>
        </p>
      )}
      {list.data && (
        <Pager offset={offset} limit={limit} total={list.data.total} onChange={(o) => set({ offset: String(o) })} />
      )}
      {replacing && <ReplaceDialog onClose={() => setReplacing(false)} />}
      {requesting && <RequestDialog onClose={() => setRequesting(false)} />}
      {importing && <ImportDialog onClose={() => setImporting(false)} />}
    </main>
  );
}

type Certificate = Schemas["Certificate"];
/** A log is among the sources already, so only this needs saying. */
const described = (c: Certificate) => c.reported && !c.serial && "Only described by a platform";

const isLive = (c: Certificate) => c.locationCount > 0;
const unique = (values: string[]) => [...new Set(values.filter(Boolean))];
const urgency = { revoked: 0, expired: 1, expiring: 2, valid: 3, replaced: 4 };

/** The certificates for the same names: one row that sums them up and opens to show each. */
function Group({ group: g }: { group: Schemas["CertificateGroup"] }) {
  const [open, setOpen] = useState(false);
  const [showReplaced, setShowReplaced] = useState(false);
  const only = g.certificates.length === 1 && g.otherCount === 0 ? g.certificates[0] : undefined;
  const names = g.dnsNames.length > 1 && `${g.dnsNames.length} names`;
  if (only) {
    return (
      <tbody>
        <tr>
          <td data-label="Name">
            <Link to={`/certificates/${only.id}`}>{only.name}</Link>
            <small>{[only.keyType, described(only), names].filter(Boolean).join(", ")}</small>
          </td>
          <Cells certificate={only} />
        </tr>
      </tbody>
    );
  }
  const notReplaced = g.certificates.filter((c) => c.status !== "replaced");
  const current = notReplaced.length ? notReplaced : g.certificates;
  const replaced = g.certificates.length - current.length;
  // What is being served counts. The rest only does if nothing is.
  const counted = current.some(isLive) ? current.filter(isLive) : current;
  const first = [...counted].sort((a, b) => urgency[a.status] - urgency[b.status] || Date.parse(a.notAfter) - Date.parse(b.notAfter))[0];
  if (!first) return null;
  const owners = unique(current.map((c) => c.owner?.name ?? ""));
  const issuers = unique([first, ...counted].map((c) => c.issuer));
  const live = unique(current.flatMap((c) => c.sources.filter((s) => s.live).map(sourceName)));
  const known = unique(current.flatMap((c) => c.sources.map(sourceName))).filter((n) => !live.includes(n));
  return (
    <tbody className="group">
      <tr>
        <td data-label="Name">
          <button type="button" className="expand" aria-expanded={open} onClick={() => setOpen(!open)}>
            <svg viewBox="0 0 12 12" aria-hidden="true">
              <path d="m4 2 4 4-4 4" />
            </svg>
            {g.name}
          </button>
          <small>
            {[
              unique(current.map((c) => c.keyType)).join(" and "),
              names,
              `${g.certificates.length + g.otherCount} certificates`,
              g.otherCount > 0 && `${g.otherCount} of them ${g.otherCount === 1 ? "does" : "do"} not match the filter`,
            ]
              .filter(Boolean)
              .join(", ")}
          </small>
        </td>
        <td data-label="Expires">
          <Expires certificate={first} note={counted.some((c) => formatDate(c.notAfter) !== formatDate(first.notAfter)) && "others differ"} />
        </td>
        <td data-label="Seen live by">
          <SeenBy live={live} known={known} />
        </td>
        <td data-label="Owner">{owners.join(", ") || <span className="muted">No owner</span>}</td>
        <td data-label="Issuer">
          {issuers[0] ?? <span className="muted">Not known</span>}
          {issuers.length > 1 && <small>and {issuers.length - 1} more</small>}
        </td>
      </tr>
      {open &&
        (showReplaced ? g.certificates : current).map((c) => (
          <tr key={c.id} className="member">
            <td data-label="Key">
              <Link to={`/certificates/${c.id}`}>{c.keyType || "Key type not known"}</Link>
              {described(c) && <small>{described(c)}</small>}
            </td>
            <Cells certificate={c} />
          </tr>
        ))}
      {open && replaced > 0 && (
        <tr className="member">
          <td colSpan={5} data-label="">
            <button type="button" className="plain" aria-expanded={showReplaced} onClick={() => setShowReplaced(!showReplaced)}>
              {showReplaced ? "Hide" : "Show"} {replaced} replaced
            </button>
          </td>
        </tr>
      )}
    </tbody>
  );
}

/** Everything about one certificate that comes after its name. */
function Cells({ certificate: c }: { certificate: Certificate }) {
  return (
    <>
      <td data-label="Expires">
        <Expires certificate={c} />
      </td>
      <td data-label="Seen live by">
        <SeenBy
          live={c.sources.filter((s) => s.live).map(sourceName)}
          known={c.sources.filter((s) => !s.live).map(sourceName)}
          locations={c.locationCount}
        />
      </td>
      <td data-label="Owner">{c.owner?.name ?? <span className="muted">No owner</span>}</td>
      <td data-label="Issuer">{c.issuer || <span className="muted">Not known</span>}</td>
    </>
  );
}

function Expires({ certificate: c, note }: { certificate: Certificate; note?: string | false }) {
  return (
    <>
      <span className={`status ${c.status}`}>
        {c.status === "valid" ? "" : statusLabel[c.status]}
        {c.status !== "revoked" && `${c.status === "valid" ? "" : ": "}${fromNow(c.notAfter)}`}
      </span>
      <Life from={c.notBefore} to={c.notAfter} status={c.status} />
      <small>{[formatDate(c.notAfter), note].filter(Boolean).join(", ")}</small>
    </>
  );
}

const sourceName = (s: Schemas["CertificateSource"]) =>
  ({ hostnames: "Hostname checks", scanner: `Scanner ${s.name}`, integration: s.name, import: "Import", log: s.name || "Public logs" })[s.kind];

/** Who sees it being served, and who only knows that it exists. */
function SeenBy({ live, known, locations }: { live: string[]; known: string[]; locations?: number }) {
  return (
    <>
      {live.length ? (
        <span>
          <strong>
            {live.length} source{live.length > 1 ? "s" : ""}
          </strong>
          {!!locations && `, ${locations} location${locations > 1 ? "s" : ""}`}
        </span>
      ) : (
        <span className="muted">Not seen</span>
      )}
      {live.length > 0 && <small>{live.join(", ")}</small>}
      {known.length > 0 && <small>Known from {known.join(", ")}</small>}
    </>
  );
}

function ImportDialog({ onClose }: { onClose: () => void }) {
  const [pem, setPem] = useState("");
  const run = useMutation({
    mutationFn: () => call(api.POST("/certificates/import", { body: { pem } })),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["certificates"] }),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run.mutate();
  };
  return (
    <Dialog title="Import certificates" onClose={onClose}>
      {run.data ? (
        <p>
          Added {run.data.added}. {run.data.alreadyKnown > 0 && `${run.data.alreadyKnown} already in the inventory.`}
        </p>
      ) : (
        <form onSubmit={submit}>
          <p>Paste one or more PEM certificates, or choose files. Leave private keys out: they are refused.</p>
          <label>
            Files
            <input
              type="file"
              multiple
              accept=".pem,.crt,.cer,.txt"
              onChange={async (e) => {
                const parts = await Promise.all([...(e.target.files ?? [])].map((f) => f.text()));
                setPem(parts.join("\n"));
              }}
            />
          </label>
          <label>
            Certificates
            <textarea
              rows={9}
              required
              spellCheck={false}
              placeholder="-----BEGIN CERTIFICATE-----"
              value={pem}
              onChange={(e) => setPem(e.target.value)}
            />
          </label>
          <ErrorNote error={run.error} />
          <button className="primary" disabled={run.isPending}>
            Import
          </button>
        </form>
      )}
    </Dialog>
  );
}

export function CertificatePage() {
  const { id = "" } = useParams();
  const detail = useQuery({
    queryKey: ["certificates", id],
    queryFn: () => call(api.GET("/certificates/{id}", { params: { path: { id } } })),
  });
  if (!detail.data) {
    return (
      <main>
        <ErrorNote error={detail.error} />
      </main>
    );
  }
  const { certificate: c, sightings, sameNames } = detail.data;
  const now = sightings.filter((s) => s.current && s.location && s.inUse);
  const stored = sightings.filter((s) => s.current && s.location && !s.inUse);
  const before = sightings.filter((s) => !s.current && s.location);
  const imported = sightings.find((s) => s.source === "import");
  const reported = sightings.filter((s) => s.integration && !s.deploymentId);
  const download = `data:application/x-pem-file,${encodeURIComponent(detail.data.pem)}`;
  return (
    <main>
      <Link to="/" className="back">
        All certificates
      </Link>
      <div className="title">
        <h1>{c.name}</h1>
        {!c.reported && (
          <a className="button" href={download} download={`${c.name.replace(/[^\w.-]+/g, "_")}.pem`}>
            Download PEM
          </a>
        )}
      </div>
      <div className="headline">
        <span className={`status ${c.status}`}>
          {statusLabel[c.status]}
          {c.status !== "replaced" && c.status !== "revoked" && `, ${c.status === "expired" ? "ended" : "ends"} ${fromNow(c.notAfter)}`}
        </span>
        <Life from={c.notBefore} to={c.notAfter} status={c.status} />
        <small>
          {c.notBefore ? `${formatDate(c.notBefore)} to ${formatDate(c.notAfter)}` : `Until ${formatDate(c.notAfter)}`}
        </small>
      </div>

      <CertificateFindings items={detail.data.findings} />

      <div className="columns">
        <section>
          <h2>Where it is served</h2>
          {now.length === 0 && (
            <p className="empty">
              Not seen anywhere right now. <Link to="/locations">Add the hostname</Link> that uses it to track it.
            </p>
          )}
          <SightingList items={now} />
          {stored.length > 0 && (
            <>
              <h3>Stored but not used</h3>
              <SightingList items={stored} />
            </>
          )}
          {before.length > 0 && (
            <>
              <h3>Seen before</h3>
              <SightingList items={before} />
            </>
          )}
          {reported.map((s) => (
            <p key={s.integration} className="muted">
              {s.source === "log"
                ? `Found in the public logs by ${s.integration}, first on ${formatDate(s.firstSeen)}`
                : `Listed in ${s.integration}, last seen there ${fromNow(s.lastSeen)}`}
            </p>
          ))}
          {imported && <p className="muted">Imported {formatTime(imported.firstSeen)}</p>}
          {sameNames.length > 0 && (
            <>
              <h2>Others for the same names</h2>
              <ul className="rows">
                {sameNames.map((o) => (
                  <li key={o.id}>
                    <strong>
                      <Link to={`/certificates/${o.id}`}>
                        {[o.keyType || "Key type not known", o.issuer].filter(Boolean).join(", ")}
                      </Link>
                    </strong>
                    <small>
                      <span className={`status ${o.status}`}>{statusLabel[o.status]}</span>, {o.status === "expired" ? "ended" : "ends"}{" "}
                      {formatDate(o.notAfter)}
                    </small>
                    <small>
                      {o.locationCount
                        ? `Seen live by ${o.sources.filter((s) => s.live).map(sourceName).join(", ")}`
                        : "Not seen live"}
                    </small>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
        <section>
          {c.reported && c.serial ? (
            <p className="empty">
              The public logs only have the precertificate, which a CA logs just before it issues the certificate. So the
              fingerprint and the file are not known. If the certificate comes in from a CA, an import or a hostname
              check, they are added here.
            </p>
          ) : c.reported ? (
            <p className="empty">
              The platform describes this certificate but does not share it.{" "}
              <Link to={`/locations/platforms?q=${encodeURIComponent(c.name)}`}>See its renewal there</Link>. If the same
              certificate comes in from a CA, an import or a hostname check, the two become one.
            </p>
          ) : (
            <Renewal detail={detail.data} />
          )}
          <h2>Details</h2>
          <dl>
            <dt>Owner</dt>
            <dd>
              <Owner detail={detail.data} />
            </dd>
            <dt>Names</dt>
            <dd>{c.dnsNames.length ? c.dnsNames.map((n) => <div key={n}>{n}</div>) : "None"}</dd>
            {detail.data.revokedAt && (
              <>
                <dt>Revoked</dt>
                <dd>{formatTime(detail.data.revokedAt)}</dd>
              </>
            )}
            <dt>Issuer</dt>
            <dd>{c.issuer || "Not known"}</dd>
            {(!c.reported || c.serial) && (
              <>
                <dt>Subject</dt>
                <dd>{detail.data.subject || "Empty"}</dd>
              </>
            )}
            <dt>Key</dt>
            <dd>
              {[c.keyType, detail.data.signatureAlgorithm && `signed with ${detail.data.signatureAlgorithm}`]
                .filter(Boolean)
                .join(", ") || "Not known"}
            </dd>
            {c.serial && (
              <>
                <dt>Serial</dt>
                <dd className="code">{c.serial}</dd>
              </>
            )}
            {!c.reported && (
              <>
                <dt>SHA-256</dt>
                <dd className="code">{c.sha256}</dd>
              </>
            )}
          </dl>
        </section>
      </div>
    </main>
  );
}

function SightingList({ items }: { items: Schemas["Sighting"][] }) {
  return (
    <ul className="rows">
      {items.map((s) => (
        <li key={s.locationId ?? s.deploymentId}>
          <strong>{s.location}</strong>
          {s.deploymentId && <small>Reported by {s.integration}</small>}
          {s.scanner && (
            <small>
              {s.dnsName && `${s.dnsName}, `}found by the scanner {s.scanner}
            </small>
          )}
          <small>
            Since {formatDate(s.firstSeen)}, last seen {fromNow(s.lastSeen)}
          </small>
        </li>
      ))}
    </ul>
  );
}

function Owner({ detail }: { detail: Schemas["CertificateDetail"] }) {
  const { id, owner } = detail.certificate;
  const teams = useQuery({ queryKey: ["teams"], queryFn: () => call(api.GET("/teams")) });
  const save = useMutation({
    mutationFn: (teamId: string | null) =>
      call(api.PUT("/certificates/{id}/owner", { params: { path: { id } }, body: { teamId } })),
    onSuccess: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ["certificates"] }),
        queryClient.invalidateQueries({ queryKey: ["teams"] }),
      ]),
  });
  if (!detail.canSetOwner) return <>{owner?.name ?? "No owner"}</>;
  return (
    <>
      <select
        aria-label="Owner"
        disabled={save.isPending}
        value={owner?.id ?? ""}
        onChange={(e) => save.mutate(e.target.value || null)}
      >
        <option value="">No owner</option>
        {teams.data?.map((t) => (
          <option key={t.id} value={t.id}>
            {t.name}
          </option>
        ))}
      </select>
      <ErrorNote error={save.error} />
    </>
  );
}
