import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link, NavLink, useSearchParams } from "react-router";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { useScanners } from "./scanners";
import { useMe } from "./session";
import { Dialog, ErrorNote, formatDate, fromNow, Pager } from "./ui";

const limit = 50;

const refresh = () =>
  Promise.all([
    queryClient.invalidateQueries({ queryKey: ["locations"] }),
    queryClient.invalidateQueries({ queryKey: ["certificates"] }),
  ]);

export function Hostnames() {
  const me = useMe();
  const canEdit = atLeast(me.role, "member");
  const [adding, setAdding] = useState(false);
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get("q") ?? "");
  const [problem, setProblem] = useState(false);
  const [offset, setOffset] = useState(0);
  const query = { q: q || undefined, problem: problem || undefined, limit, offset };
  const list = useQuery({
    queryKey: ["locations", query],
    queryFn: () => call(api.GET("/locations", { params: { query } })),
    placeholderData: keepPreviousData,
    // Keep looking while first checks are still running.
    refetchInterval: (s) => (s.state.data?.items.some((l) => l.status === "pending") ? 2000 : 30_000),
  });

  return (
    <main>
      <div className="title">
        <h1>Locations</h1>
        {canEdit && (
          <button type="button" className="primary" onClick={() => setAdding(true)}>
            Add hostnames
          </button>
        )}
      </div>
      <Tabs />
      <div className="filters">
        <input
          type="search"
          aria-label="Search hostnames"
          placeholder="Search hostnames"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOffset(0);
          }}
        />
        <label className="check">
          <input
            type="checkbox"
            checked={problem}
            onChange={(e) => {
              setProblem(e.target.checked);
              setOffset(0);
            }}
          />
          Problems only
        </label>
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && (
        <p className="empty">
          {q || problem ? "No hostnames match." : "No hostnames yet. Add some to see which certificates they really serve."}
        </p>
      )}
      {!!list.data?.items.length && (
        <table>
          <thead>
            <tr>
              <th>Hostname</th>
              <th>Last check</th>
              <th>Serving</th>
              {canEdit && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((l) => (
              <Row key={l.id} location={l} canEdit={canEdit} />
            ))}
          </tbody>
        </table>
      )}
      {list.data && <Pager offset={offset} limit={limit} total={list.data.total} onChange={setOffset} />}
      {adding && <AddDialog onClose={() => setAdding(false)} />}
    </main>
  );
}

function Tabs() {
  return (
    <nav className="tabs" aria-label="Kinds of location">
      <NavLink to="/locations" end>
        Hostnames we check
      </NavLink>
      <NavLink to="/locations/platforms">Reported by platforms</NavLink>
      <NavLink to="/locations/scanned">Found by scanners</NavLink>
    </nav>
  );
}

function Serving({ items }: { items: Schemas["LocationCertificate"][] }) {
  if (items.length === 0) return <span className="muted">Nothing found</span>;
  return items.map((c) => (
    <div key={c.id}>
      <Link to={`/certificates/${c.id}`}>{c.name}</Link>{" "}
      <span className={c.status === "valid" ? "muted" : `status ${c.status}`}>
        {c.status === "revoked" ? "revoked" : `${c.status === "expired" ? "ended" : "ends"} ${fromNow(c.notAfter)}`}
      </span>
    </div>
  ));
}

export function Platforms() {
  const [params] = useSearchParams();
  const [q, setQ] = useState(params.get("q") ?? "");
  const [offset, setOffset] = useState(0);
  const [problem, setProblem] = useState(params.has("problem"));
  const query = { q: q || undefined, problem: problem || undefined, limit, offset };
  const list = useQuery({
    queryKey: ["deployments", query],
    queryFn: () => call(api.GET("/deployments", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  return (
    <main>
      <div className="title">
        <h1>Locations</h1>
      </div>
      <Tabs />
      <div className="filters">
        <input
          type="search"
          aria-label="Search deployments"
          placeholder="Search name or platform"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOffset(0);
          }}
        />
        <label className="check">
          <input
            type="checkbox"
            checked={problem}
            onChange={(e) => {
              setProblem(e.target.checked);
              setOffset(0);
            }}
          />
          Problems only
        </label>
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && (
        <p className="empty">
          {q || problem ? (
            "Nothing matches."
          ) : (
            <>
              Nothing reported yet. <Link to="/integrations">Connect a platform</Link> such as Akamai to see where it
              serves your certificates and whether its renewals work.
            </>
          )}
        </p>
      )}
      {!!list.data?.items.length && (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Renewal</th>
              <th>Serving</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((d) => (
              <tr key={d.id}>
                <td data-label="Name">
                  <strong>{d.name}</strong>
                  <small>
                    {d.integration}: {d.place}
                  </small>
                  {!d.inUse && <small>Not used by anything</small>}
                  <Covers names={d.names.filter((n) => n !== d.name)} />
                </td>
                <td data-label="Renewal">
                  <RenewalStatus renewal={d.renewal} inUse={d.inUse} />
                </td>
                <td data-label="Serving">
                  {d.endsAt && d.certificates.length === 0 ? (
                    <ReportedEnd at={d.endsAt} />
                  ) : (
                    <Serving items={d.certificates} />
                  )}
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

export function Scanned() {
  const [params] = useSearchParams();
  const [q, setQ] = useState("");
  const [scannerId, setScannerId] = useState(params.get("scanner") ?? "");
  const [offset, setOffset] = useState(0);
  const scanners = useScanners();
  const query = { q: q || undefined, scannerId: scannerId || undefined, limit, offset };
  const list = useQuery({
    queryKey: ["scanned-servers", query],
    queryFn: () => call(api.GET("/scanned-servers", { params: { query } })),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });
  return (
    <main>
      <div className="title">
        <h1>Locations</h1>
      </div>
      <Tabs />
      <div className="filters">
        <input
          type="search"
          aria-label="Search servers"
          placeholder="Search address, name or certificate"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOffset(0);
          }}
        />
        <select
          aria-label="Scanner"
          value={scannerId}
          onChange={(e) => {
            setScannerId(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">Any scanner</option>
          {scanners.data?.map((s) => (
            <option key={s.id} value={s.id}>
              {s.settings.name}
            </option>
          ))}
        </select>
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && (
        <p className="empty">
          {q || scannerId ? (
            "Nothing matches."
          ) : (
            <>
              Nothing found yet. <Link to="/scanners">Add a scanner</Link> to see which servers inside a network serve your
              certificates.
            </>
          )}
        </p>
      )}
      {!!list.data?.items.length && (
        <table>
          <thead>
            <tr>
              <th>Server</th>
              <th>Last seen</th>
              <th>Serving</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((s) => (
              <tr key={s.id}>
                <td data-label="Server">
                  <span>
                    <strong>{s.address.includes(":") ? `[${s.address}]` : s.address}</strong>:{s.port}
                  </span>
                  {s.dnsName && <small>{s.dnsName}</small>}
                </td>
                <td data-label="Last seen">
                  {s.current ? fromNow(s.lastSeen) : <span className="status replaced">Gone, last seen {fromNow(s.lastSeen)}</span>}
                  <small>Scanner: {s.scanner}</small>
                </td>
                <td data-label="Serving">
                  {s.certificates.length > 0 && <Serving items={s.certificates} />}
                  {s.leftOut.map((c) => (
                    <div key={c.sha256}>
                      {c.name} <span className="muted">{new Date(c.notAfter) < new Date() ? "ended" : "ends"} {fromNow(c.notAfter)}</span>
                      <small>Not in the inventory. Issuer: {c.issuer || "not known"}</small>
                    </div>
                  ))}
                  {!s.current && s.leftOut.length === 0 && <span className="muted">Nothing now</span>}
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

/** For a certificate that the platform describes but does not share. */
function ReportedEnd({ at }: { at: string }) {
  const days = (new Date(at).getTime() - Date.now()) / 86_400_000;
  return (
    <>
      <span className={days <= 0 ? "status expired" : days <= 30 ? "status expiring" : undefined}>
        {days <= 0 ? "Ended" : "Ends"} {fromNow(at)}
      </span>
      <small>{formatDate(at)}</small>
    </>
  );
}

function Covers({ names }: { names: string[] }) {
  if (names.length === 0) return null;
  const more = names.length - 3;
  return (
    <small title={names.join("\n")}>
      Also covers {names.slice(0, 3).join(", ")}
      {more > 0 && ` and ${more} more`}
    </small>
  );
}

function RenewalStatus({ renewal: r, inUse }: { renewal: Schemas["Renewal"]; inUse: boolean }) {
  const [tone, label] = {
    idle: r.automatic ? ["valid", "Automatic"] : ["replaced", "By hand"],
    running: ["valid", "In progress"],
    needs_action: ["expired", "Waiting for you"],
    failed: ["expired", "Failed"],
  }[r.state] as [string, string];
  return (
    <>
      <span className={`status ${inUse ? tone : "replaced"}`}>{label}</span>
      {r.detail && <div>{r.detail}</div>}
      {r.state === "idle"
        ? r.startsAt && <small>Starts {formatDate(r.startsAt)}</small>
        : <small>Since {formatDate(r.since)}</small>}
    </>
  );
}

function Row({ location: l, canEdit }: { location: Schemas["Location"]; canEdit: boolean }) {
  const path = { params: { path: { id: l.id } } };
  const check = useMutation({
    mutationFn: async () => {
      let job = await call(api.POST("/locations/{id}/check", path));
      while (!job.finishedAt) {
        await new Promise((r) => setTimeout(r, 1000));
        job = await call(api.GET("/jobs/{id}", { params: { path: { id: job.id } } }));
      }
      if (job.status === "failed") throw new Error(job.error ?? "The check failed");
    },
    onSettled: refresh,
  });
  const remove = useMutation({
    mutationFn: () => call(api.DELETE("/locations/{id}", path)),
    onSuccess: refresh,
  });
  const [confirming, setConfirming] = useState(false);
  return (
    <tr>
      <td data-label="Hostname">
        <strong>{l.host}</strong>
        {l.port !== 443 && `:${l.port}`}
      </td>
      <td data-label="Last check">
        <span className={`status ${{ ok: "valid", problem: "expired", pending: "replaced" }[l.status]}`}>
          {{ ok: "Healthy", problem: l.problem, pending: "Checking" }[l.status]}
        </span>
        {l.lastCheckedAt && <small>{fromNow(l.lastCheckedAt)}</small>}
        <ErrorNote error={check.error ?? remove.error} />
      </td>
      <td data-label="Serving">
        <Serving items={l.certificates} />
      </td>
      {canEdit && (
        <td data-label="Actions">
          <span className="actions">
            <button type="button" disabled={check.isPending} onClick={() => check.mutate()}>
              {check.isPending ? "Checking" : "Check now"}
            </button>
            {l.canDelete && (
              <button
                type="button"
                className={confirming ? "danger" : undefined}
                onBlur={() => setConfirming(false)}
                onClick={() => (confirming ? remove.mutate() : setConfirming(true))}
              >
                {confirming ? "Confirm remove" : "Remove"}
              </button>
            )}
          </span>
        </td>
      )}
    </tr>
  );
}

function AddDialog({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState("");
  const run = useMutation({
    mutationFn: () =>
      call(api.POST("/locations", { body: { endpoints: text.split(/[\s,]+/).filter(Boolean) } })),
    onSuccess: refresh,
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run.mutate();
  };
  return (
    <Dialog title="Add hostnames" onClose={onClose}>
      {run.data ? (
        <p>
          Added {run.data.added}, now being checked.{" "}
          {run.data.alreadyKnown > 0 && `${run.data.alreadyKnown} already monitored.`}
        </p>
      ) : (
        <form onSubmit={submit}>
          <p>One per line. Port 443 is used unless you add another, such as example.com:8443.</p>
          <label>
            Hostnames
            <textarea
              rows={8}
              required
              spellCheck={false}
              placeholder="www.example.com"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
          </label>
          <ErrorNote error={run.error} />
          <button className="primary" disabled={run.isPending}>
            Add and check
          </button>
        </form>
      )}
    </Dialog>
  );
}
