import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, call, queryClient, type Schemas } from "./api";
import { ProfileFields, useIssuers } from "./requests";
import { useMe } from "./session";
import { Dialog, ErrorNote, formatDate, fromNow, Pager } from "./ui";

type Replacement = Schemas["Replacement"];
type State = Schemas["ReplacementState"];

const limit = 50;
const refresh = () =>
  Promise.all(["replacements", "certificates"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })));

const statuses: Record<Replacement["status"], [string, string]> = {
  needs_approval: ["expiring", "Waiting for approval"],
  running: ["valid", "Running"],
  paused: ["expired", "Paused"],
  finished: ["valid", "Finished"],
  stopped: ["replaced", "Stopped"],
  rejected: ["replaced", "Turned down"],
};
const every = (p?: Replacement) => (p?.status === "running" || p?.counts.working ? 3000 : 30_000);

const totalOf = (n: Replacement["counts"]) =>
  n.pending + n.working + n.needsGoAhead + n.failed + n.stillServed + n.notSeen + n.done;

function Progress({ counts: n }: { counts: Replacement["counts"] }) {
  const total = totalOf(n);
  const width = (part: number) => ({ width: `${(100 * part) / Math.max(1, total)}%` });
  return (
    <span className="progress" role="img" aria-label={`${n.done} of ${total} done, ${n.failed} failed`}>
      <span className="done" style={width(n.done)} />
      <span className="attention" style={width(n.stillServed + n.notSeen + n.needsGoAhead)} />
      <span className="failed" style={width(n.failed)} />
    </span>
  );
}

function summary({ counts: n }: Replacement) {
  const total = totalOf(n);
  return [
    `${n.done} of ${total} done`,
    n.needsGoAhead && `${n.needsGoAhead} waiting for a go-ahead`,
    n.stillServed && `${n.stillServed} still to be installed`,
    n.notSeen && `${n.notSeen} issued, but not seen in use anywhere`,
    n.failed && `${n.failed} failed`,
  ]
    .filter(Boolean)
    .join(", ");
}

/** Replacements under way, on top of the inventory. */
export function OpenReplacements() {
  const list = useQuery({
    queryKey: ["replacements", "open"],
    queryFn: () => call(api.GET("/replacements", { params: { query: { open: true } } })),
    refetchInterval: (q) => Math.min(30_000, ...(q.state.data?.items.map(every) ?? [])),
  });
  if (!list.data?.items.length) return <ErrorNote error={list.error} />;
  return (
    <section className="requests">
      <h2>Replacements</h2>
      <ul className="rows">
        {list.data.items.map((p) => (
          <li key={p.id}>
            <strong>
              <Link to={`/replacements/${p.id}`}>{p.note}</Link>
            </strong>
            <small>
              <span className={`status ${statuses[p.status][0]}`}>{statuses[p.status][1]}</span>. {summary(p)}
            </small>
            <Progress counts={p.counts} />
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ReplaceDialog({ onClose }: { onClose: () => void }) {
  const go = useNavigate();
  const cas = useIssuers();
  const issuers = useQuery({
    queryKey: ["certificates", "issuers"],
    queryFn: () => call(api.GET("/certificates/issuers")),
  });
  const [chosen, setChosen] = useState<string[]>([]);
  const [before, setBefore] = useState("");
  const [inUseOnly, setInUseOnly] = useState(false);
  const [ca, setCa] = useState("");
  const [profileId, setProfile] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [note, setNote] = useState("");

  const profiles = useQuery({
    queryKey: ["profiles", ca],
    queryFn: () => call(api.GET("/integrations/{id}/profiles", { params: { path: { id: ca } } })),
    enabled: !!ca,
    staleTime: 60_000,
  });
  const profile = profiles.data?.find((p) => p.id === profileId);
  const scope: Schemas["ReplacementScope"] = {
    issuers: chosen,
    inUseOnly,
    ...(before && { issuedBefore: new Date(`${before}T00:00`).toISOString() }),
    ...(ca && { integrationId: ca }),
  };
  const preview = useQuery({
    queryKey: ["replacements", "preview", scope],
    queryFn: () => call(api.POST("/replacements/preview", { body: scope })),
    enabled: chosen.length > 0,
    placeholderData: chosen.length ? keepPreviousData : undefined,
  });
  const found = chosen.length ? preview.data : undefined;
  const run = useMutation({
    mutationFn: () =>
      call(
        api.POST("/replacements", {
          body: {
            ...scope,
            ...(ca && {
              profileId,
              fields: Object.fromEntries(profile?.fields.map((f) => [f.name, fields[f.name] ?? ""]) ?? []),
            }),
            note,
            expected: found?.total ?? 0,
          },
        }),
      ),
    onSuccess: async (p) => {
      await refresh();
      go(`/replacements/${p.id}`);
    },
    // The numbers may have changed.
    onError: () => preview.refetch(),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run.mutate();
  };
  return (
    <Dialog title="Replace many certificates" onClose={onClose}>
      <form onSubmit={submit}>
        <fieldset className="scroll">
          <legend>Issued by</legend>
          {issuers.data?.map((i) => (
            <label key={i.name} className="check">
              <input
                type="checkbox"
                checked={chosen.includes(i.name)}
                onChange={(e) =>
                  setChosen(e.target.checked ? [...chosen, i.name] : chosen.filter((name) => name !== i.name))
                }
              />
              {i.name} ({i.count})
            </label>
          ))}
        </fieldset>
        <ErrorNote error={issuers.error} />
        <label>
          Issued before (optional)
          <input type="date" value={before} onChange={(e) => setBefore(e.target.value)} />
        </label>
        <label className="check">
          <input type="checkbox" checked={inUseOnly} onChange={(e) => setInUseOnly(e.target.checked)} />
          Only certificates that are seen in use
        </label>
        <label>
          New certificates from
          <select
            value={ca}
            onChange={(e) => {
              setCa(e.target.value);
              setProfile("");
            }}
          >
            <option value="">The same CA, as a renewal</option>
            {cas.map((i) => (
              <option key={i.id} value={i.id}>
                {i.name}, as new certificates
              </option>
            ))}
          </select>
        </label>
        {ca && (
          <label>
            Kind of certificate
            <select required disabled={!profiles.data} value={profileId} onChange={(e) => setProfile(e.target.value)}>
              <option value="">{profiles.isLoading ? "Asking the CA" : "Choose one"}</option>
              {profiles.data?.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <ErrorNote error={profiles.error} />
        {profile && <ProfileFields profile={profile} values={fields} onChange={setFields} />}
        <label>
          Why
          <input
            required
            maxLength={500}
            placeholder="The CA revokes these on Friday"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </label>
        {found && (
          <div className="secret" aria-live="polite">
            <strong>
              {found.total} certificate{found.total === 1 ? "" : "s"} to replace
            </strong>
            <ul className="facts">
              {found.installed > 0 && <li>{found.installed} installed from here</li>}
              {found.manual > 0 && <li>{found.manual} for their owners to install</li>}
              {found.skipped.map((s) => (
                <li key={s.reason} className="muted">
                  {s.count} left out: {s.reason}
                </li>
              ))}
            </ul>
            {found.needsApproval && found.total > 0 && (
              <p>Your teams do not own all of them, so an operator other than you has to approve this first.</p>
            )}
          </div>
        )}
        <ErrorNote error={preview.error ?? run.error} />
        <button className="primary" disabled={run.isPending || !found?.total || preview.isFetching || (!!ca && !profile)}>
          {found?.needsApproval ? "Ask for approval" : "Start replacing"}
        </button>
      </form>
    </Dialog>
  );
}

const states: [State, keyof Replacement["counts"], string, string?][] = [
  ["done", "done", "Done"],
  ["failed", "failed", "Failed", "expired"],
  ["needs_go_ahead", "needsGoAhead", "Need a go-ahead", "expiring"],
  ["still_served", "stillServed", "Old one still served", "expiring"],
  ["not_seen", "notSeen", "Not seen in use", "expiring"],
  ["working", "working", "In progress"],
  ["pending", "pending", "Not started"],
  ["skipped", "skipped", "Left out"],
];
const tones: Record<State, [string, string]> = {
  done: ["valid", "Done"],
  failed: ["expired", "Failed"],
  needs_go_ahead: ["expiring", "Needs a go-ahead"],
  still_served: ["expiring", "The new one is ready, but the old one is still served"],
  not_seen: ["expiring", "The new one is ready. Nobody knows where it goes, so check that it is installed"],
  working: ["replaced", "In progress"],
  pending: ["replaced", "Not started"],
  skipped: ["replaced", "Left out"],
};

export function ReplacementPage() {
  const me = useMe();
  const { id = "" } = useParams();
  const params = { path: { id } };
  const [state, setState] = useState<State>();
  const [offset, setOffset] = useState(0);
  const [reason, setReason] = useState("");
  const [asking, setAsking] = useState<"approve" | "stop" | null>(null);
  const one = useQuery({
    queryKey: ["replacements", id],
    queryFn: () => call(api.GET("/replacements/{id}", { params })),
    refetchInterval: (q) => every(q.state.data),
  });
  const p = one.data;
  const list = useQuery({
    queryKey: ["replacements", id, "certificates", state, offset],
    queryFn: () =>
      call(api.GET("/replacements/{id}/certificates", { params: { ...params, query: { state, limit, offset } } })),
    placeholderData: keepPreviousData,
    refetchInterval: every(p),
  });
  const done = {
    onSuccess: () => {
      setAsking(null);
      return refresh();
    },
  };
  const decide = useMutation({
    mutationFn: (approve: boolean) =>
      call(api.POST("/replacements/{id}/decision", { params, body: { approve, reason } })),
    ...done,
  });
  const control = useMutation({
    mutationFn: (action: "pause" | "resume" | "stop" | "retry") =>
      call(api.POST("/replacements/{id}/control", { params, body: { action } })),
    ...done,
  });
  const goAhead = useMutation({
    mutationFn: (question: string) => call(api.POST("/replacements/{id}/go-ahead", { params, body: { question } })),
    ...done,
  });
  if (!p) {
    return (
      <main>
        <ErrorNote error={one.error} />
      </main>
    );
  }
  const waiting = p.status === "needs_approval";
  const active = p.status === "running" || p.status === "paused";
  const mine = p.requester === me.username;
  return (
    <main>
      <Link to="/" className="back">
        All certificates
      </Link>
      <div className="title">
        <h1>{p.note}</h1>
        <span className="actions">
          {waiting && p.canApprove && (
            <button type="button" className="primary" onClick={() => (p.needsReason ? setAsking("approve") : decide.mutate(true))}>
              Approve
            </button>
          )}
          {waiting && (p.canApprove || mine) && (
            <button type="button" onClick={() => decide.mutate(false)}>
              {mine ? "Withdraw" : "Turn down"}
            </button>
          )}
          {p.canControl && p.counts.failed > 0 && (active || p.status === "finished") && (
            <button type="button" onClick={() => control.mutate("retry")}>
              Retry the failed ones
            </button>
          )}
          {p.canControl && p.status === "running" && (
            <button type="button" onClick={() => control.mutate("pause")}>
              Pause
            </button>
          )}
          {p.canControl && p.status === "paused" && (
            <button type="button" className="primary" onClick={() => control.mutate("resume")}>
              Resume
            </button>
          )}
          {p.canControl && active && (
            <button type="button" onClick={() => setAsking("stop")}>
              Stop
            </button>
          )}
        </span>
      </div>
      <div className="headline">
        <span className={`status ${statuses[p.status][0]}`}>{statuses[p.status][1]}</span>. {summary(p)}
        <Progress counts={p.counts} />
        {p.detail && <p>{p.detail}</p>}
        <small>
          From {p.issuers.join(", ")} to {p.target ?? "renewals by the same CA"}. Started by {p.requester}{" "}
          {fromNow(p.createdAt)}
          {p.decidedBy && `, ${p.status === "rejected" ? "turned down" : "approved"} by ${p.decidedBy}`}
          {p.decisionNote && `: ${p.decisionNote}`}
        </small>
      </div>
      <ErrorNote error={decide.error ?? control.error ?? goAhead.error} />

      {p.questions.length > 0 && (
        <section className="requests">
          <h2>Ready when you are</h2>
          <ul className="rows">
            {p.questions.map((q) => (
              <li key={q.question}>
                <strong>
                  {q.count} certificate{q.count === 1 ? "" : "s"}
                </strong>
                <small>{q.question}</small>
                <span className="actions">
                  <button type="button" className="primary" disabled={goAhead.isPending} onClick={() => goAhead.mutate(q.question)}>
                    Go ahead with {q.count === 1 ? "it" : `all ${q.count}`}
                  </button>
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <div className="views">
        {states.map(([key, count, label, tone]) => (
          <button
            type="button"
            key={key}
            aria-pressed={state === key}
            className={p.counts[count] ? tone : undefined}
            onClick={() => {
              setState(state === key ? undefined : key);
              setOffset(0);
            }}
          >
            <strong>{p.counts[count]}</strong>
            {label}
          </button>
        ))}
      </div>
      <ErrorNote error={list.error} />
      {list.data?.items.length === 0 && <p className="empty">None right now.</p>}
      {!!list.data?.items.length && (
        <table aria-busy={list.isPlaceholderData}>
          <thead>
            <tr>
              <th>Name</th>
              <th>State</th>
              <th>Owner</th>
              <th>Old one ends</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((c) => (
              <tr key={c.certificateId}>
                <td data-label="Name">
                  <Link to={`/certificates/${c.certificateId}`}>{c.name}</Link>
                </td>
                <td data-label="State">
                  <span className={`status ${tones[c.state][0]}`}>{tones[c.state][1]}</span>
                  {c.detail && <small>{c.detail}</small>}
                  {c.newId && ["done", "still_served", "not_seen"].includes(c.state) && (
                    <small>
                      <Link to={`/certificates/${c.newId}`}>See the new one</Link>
                    </small>
                  )}
                </td>
                <td data-label="Owner">{c.owner ?? <span className="muted">No owner</span>}</td>
                <td data-label="Old one ends">{formatDate(c.notAfter)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.data && <Pager offset={offset} limit={limit} total={list.data.total} onChange={setOffset} />}

      {asking === "stop" && (
        <Dialog title="Stop this replacement" onClose={() => setAsking(null)}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              control.mutate("stop");
            }}
          >
            <p>
              The {p.counts.pending} certificates that have not started keep what they have. Those in progress go on. This
              cannot be resumed, but you can start a new one.
            </p>
            <button className="danger">Stop for good</button>
          </form>
        </Dialog>
      )}
      {asking === "approve" && (
        <Dialog title="Approve your own request" onClose={() => setAsking(null)}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              decide.mutate(true);
            }}
          >
            <p>Someone else should approve this. In an emergency you can do it yourself. Your reason goes in the activity log and in an alert.</p>
            <label>
              Reason
              <input required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>
            <ErrorNote error={decide.error} />
            <button className="danger">Approve my own request</button>
          </form>
        </Dialog>
      )}
    </main>
  );
}
