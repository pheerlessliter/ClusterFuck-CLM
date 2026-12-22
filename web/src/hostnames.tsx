import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link } from "react-router";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { useMe } from "./session";
import { Dialog, ErrorNote, fromNow, Pager } from "./ui";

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
  const [q, setQ] = useState("");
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
        <h1>Hostnames</h1>
        {canEdit && (
          <button type="button" className="primary" onClick={() => setAdding(true)}>
            Add hostnames
          </button>
        )}
      </div>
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
        {l.certificates.map((c) => (
          <div key={c.id}>
            <Link to={`/certificates/${c.id}`}>{c.name}</Link> <span className={c.status === "valid" ? "muted" : `status ${c.status}`}>
              {c.status === "expired" ? "ended" : "ends"} {fromNow(c.notAfter)}
            </span>
          </div>
        ))}
        {l.certificates.length === 0 && <span className="muted">Nothing found</span>}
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
