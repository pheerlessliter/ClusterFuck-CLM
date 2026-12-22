import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { useMe } from "./session";
import { Dialog, ErrorNote, fromNow } from "./ui";

type Request = Schemas["CertificateRequest"];
type KeyType = Schemas["KeyType"];

const keyTypes: KeyType[] = ["ECDSA P-256", "ECDSA P-384", "RSA 2048", "RSA 3072", "RSA 4096"];
const moving = (r?: Request | null) => !!r && ["queued", "sending", "waiting"].includes(r.status);

const refresh = () =>
  Promise.all(["requests", "certificates"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })));

export function useIssuers() {
  const list = useQuery({ queryKey: ["integrations"], queryFn: () => call(api.GET("/integrations")) });
  return list.data?.filter((i) => i.canIssue) ?? [];
}

/** Everything that is not finished, on top of the inventory. */
export function OpenRequests() {
  const list = useQuery({
    queryKey: ["requests"],
    queryFn: () => call(api.GET("/certificate-requests", { params: { query: { open: true, limit: 100 } } })),
    refetchInterval: (q) => (q.state.data?.items.some(moving) ? 2000 : 30_000),
  });
  // What was just issued belongs in the inventory.
  const count = list.data?.items.filter(moving).length;
  const before = useRef(count);
  useEffect(() => {
    if (count !== undefined && before.current !== undefined && count < before.current)
      queryClient.invalidateQueries({ queryKey: ["certificates"] });
    before.current = count;
  }, [count]);
  if (!list.data?.items.length) return <ErrorNote error={list.error} />;
  return (
    <section className="requests">
      <h2>Requests</h2>
      <ul className="rows">
        {list.data.items.map((r) => (
          <li key={r.id}>
            <strong>{r.replaces ? <Link to={`/certificates/${r.replaces}`}>{r.names[0]}</Link> : r.names[0]}</strong>
            <RequestState request={r} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function RequestState({ request: r }: { request: Request }) {
  const [deciding, setDeciding] = useState<"approve" | "reject" | null>(null);
  const [tone, label] = {
    needs_approval: ["expiring", "Waiting for approval"],
    queued: ["replaced", "About to ask the CA"],
    sending: ["replaced", "Asking the CA"],
    waiting: ["replaced", `Waiting for ${r.integration ?? "the CA"}`],
    issued: ["valid", "Issued"],
    failed: ["expired", "Failed"],
    rejected: ["replaced", r.decidedBy === r.requester ? "Withdrawn" : "Turned down"],
  }[r.status] as [string, string];
  return (
    <>
      <small>
        <span className={`status ${tone}`}>{label}</span>
        {r.detail && `: ${r.detail}`}
      </small>
      <small>
        {r.renewal ? "Renewal" : "New certificate"}, {r.requester === "Automatic renewal" ? "started automatically" : `asked for by ${r.requester}`}{" "}
        {fromNow(r.createdAt)}
        {r.owner && `. Owner: ${r.owner.name}`}
        {r.status === "rejected" && r.decidedBy !== r.requester && `. Turned down by ${r.decidedBy}`}
        {r.status === "rejected" && r.decisionNote && `: ${r.decisionNote}`}
      </small>
      {(r.canApprove || r.canWithdraw) && (
        <span className="actions">
          {r.canApprove && (
            <button type="button" className="primary" onClick={() => setDeciding("approve")}>
              Approve
            </button>
          )}
          <button type="button" onClick={() => setDeciding("reject")}>
            {r.canWithdraw ? "Withdraw" : "Turn down"}
          </button>
        </span>
      )}
      {deciding && <DecisionDialog request={r} approve={deciding === "approve"} onClose={() => setDeciding(null)} />}
    </>
  );
}

function DecisionDialog({ request: r, approve, onClose }: { request: Request; approve: boolean; onClose: () => void }) {
  const [reason, setReason] = useState("");
  const run = useMutation({
    mutationFn: () =>
      call(
        api.POST("/certificate-requests/{id}/decision", { params: { path: { id: r.id } }, body: { approve, reason } }),
      ),
    onSuccess: async () => {
      await refresh();
      onClose();
    },
  });
  const verb = approve ? "Approve" : r.canWithdraw ? "Withdraw" : "Turn down";
  const alone = approve && r.needsReason;
  return (
    <Dialog title={`${verb} the renewal of ${r.names[0]}`} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run.mutate();
        }}
      >
        {alone && (
          <p>
            This is your own request, so someone else should approve it. In an emergency you can do it yourself. Your
            reason goes in the activity log and in an alert.
          </p>
        )}
        {approve && !alone && <p>{r.requester} gets a new certificate for these names. Nothing is installed yet.</p>}
        {!(r.canWithdraw && !approve) && (
          <label>
            {alone ? "Reason" : "Note (optional)"}
            <input required={alone} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
        )}
        <ErrorNote error={run.error} />
        <button className={alone ? "danger" : "primary"} disabled={run.isPending}>
          {alone ? "Approve my own request" : verb}
        </button>
      </form>
    </Dialog>
  );
}

export function RequestDialog({ onClose }: { onClose: () => void }) {
  const me = useMe();
  const issuers = useIssuers();
  const teams = useQuery({ queryKey: ["teams"], queryFn: () => call(api.GET("/teams")) });
  const mine = atLeast(me.role, "operator") ? teams.data : me.teams;
  const [issuer, setIssuer] = useState(issuers[0]?.id ?? "");
  const [profileId, setProfile] = useState("");
  const [owner, setOwner] = useState(me.teams[0]?.id ?? "");
  const [names, setNames] = useState("");
  const [keyType, setKeyType] = useState<KeyType>("ECDSA P-256");
  const [own, setOwn] = useState(false);
  const [csr, setCsr] = useState("");
  const [automatic, setAutomatic] = useState(true);
  const [fields, setFields] = useState<Record<string, string>>({});
  // Pressing the button twice, or again after a lost connection, orders once.
  const [once] = useState(() => crypto.getRandomValues(new Uint32Array(4)).join("-"));

  const profiles = useQuery({
    queryKey: ["profiles", issuer],
    queryFn: () => call(api.GET("/integrations/{id}/profiles", { params: { path: { id: issuer } } })),
    enabled: !!issuer,
    staleTime: 60_000,
  });
  const profile = profiles.data?.find((p) => p.id === profileId);
  const run = useMutation({
    mutationFn: () =>
      call(
        api.POST("/certificate-requests", {
          params: { header: { "Idempotency-Key": once } },
          body: {
            integrationId: issuer,
            profileId,
            ownerTeamId: owner,
            fields: Object.fromEntries(profile?.fields.map((f) => [f.name, fields[f.name] ?? ""]) ?? []),
            ...(own ? { csr } : { names: names.split(/[\s,]+/).filter(Boolean), keyType, automatic }),
          },
        }),
      ),
    onSuccess: async () => {
      await refresh();
      onClose();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run.mutate();
  };
  if (mine?.length === 0) {
    return (
      <Dialog title="Request a certificate" onClose={onClose}>
        <p>A certificate belongs to a team, and you are not in one yet. An admin can add you on the Teams page.</p>
      </Dialog>
    );
  }
  return (
    <Dialog title="Request a certificate" onClose={onClose}>
      <form onSubmit={submit}>
        {issuers.length > 1 && (
          <label>
            CA
            <select
              value={issuer}
              onChange={(e) => {
                setIssuer(e.target.value);
                setProfile("");
              }}
            >
              {issuers.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.name}
                </option>
              ))}
            </select>
          </label>
        )}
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
        <ErrorNote error={profiles.error} />
        {profiles.data?.length === 0 && <p className="error">The CA offers nothing that can be requested here.</p>}
        {!own && (
          <label>
            Hostnames
            <textarea
              rows={3}
              required
              spellCheck={false}
              placeholder={"www.example.com\nexample.com"}
              value={names}
              onChange={(e) => setNames(e.target.value)}
            />
            <small>One on each line, the main one first</small>
          </label>
        )}
        {profile?.fields.map((f) => {
          const set = (v: string) => setFields({ ...fields, [f.name]: v });
          return (
            <label key={f.name}>
              {f.label}
              {!f.required && " (optional)"}
              {f.options.length > 0 ? (
                <select required={f.required} value={fields[f.name] ?? ""} onChange={(e) => set(e.target.value)}>
                  <option value="">Choose one</option>
                  {f.options.map((o) => (
                    <option key={o}>{o}</option>
                  ))}
                </select>
              ) : (
                <input
                  required={f.required}
                  maxLength={1000}
                  value={fields[f.name] ?? ""}
                  onChange={(e) => set(e.target.value)}
                />
              )}
            </label>
          );
        })}
        <label>
          Owner
          <select required value={owner} onChange={(e) => setOwner(e.target.value)}>
            <option value="">Choose a team</option>
            {mine?.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Private key
          <select
            value={own ? "own" : keyType}
            onChange={(e) => {
              setOwn(e.target.value === "own");
              if (e.target.value !== "own") setKeyType(e.target.value as KeyType);
            }}
          >
            {keyTypes.map((k) => (
              <option key={k} value={k}>
                Make an {k} key here
              </option>
            ))}
            <option value="own">I have my own signing request</option>
          </select>
          <small>
            {own ? "The key stays where you made it." : "Stored encrypted. Only the owning team can download it."}
          </small>
        </label>
        {own ? (
          <label>
            Signing request
            <textarea
              rows={7}
              required
              spellCheck={false}
              placeholder="-----BEGIN CERTIFICATE REQUEST-----"
              value={csr}
              onChange={(e) => setCsr(e.target.value)}
            />
            <small>The hostnames come from it</small>
          </label>
        ) : (
          <label className="check">
            <input type="checkbox" checked={automatic} onChange={(e) => setAutomatic(e.target.checked)} />
            Renew it automatically before it ends
          </label>
        )}
        <ErrorNote error={run.error} />
        <button className="primary" disabled={run.isPending || !profile}>
          Request certificate
        </button>
      </form>
    </Dialog>
  );
}

export function Renewal({ detail }: { detail: Schemas["CertificateDetail"] }) {
  const me = useMe();
  const { certificate: c, renewal: r } = detail;
  const [asking, setAsking] = useState(false);
  const running = moving(r.request);
  const undecided = r.request?.status === "needs_approval";
  // The page of a certificate follows its own renewal.
  useEffect(() => {
    if (!running && !undecided) return;
    const again = () => queryClient.invalidateQueries({ queryKey: ["certificates", c.id] });
    const timer = setInterval(again, running ? 2000 : 10_000);
    return () => clearInterval(timer);
  }, [running, undecided, c.id]);
  const automatic = useMutation({
    mutationFn: (on: boolean) =>
      call(
        api.PUT("/certificates/{id}/automatic-renewal", {
          params: { path: { id: c.id } },
          body: { automatic: on },
        }),
      ),
    onSuccess: refresh,
  });
  return (
    <>
      <h2>Renewal</h2>
      {r.newerId ? (
        <p>
          Renewed. <Link to={`/certificates/${r.newerId}`}>See the newer certificate</Link>
        </p>
      ) : !r.available ? (
        <p className="muted">{r.reason}.</p>
      ) : r.canChange ? (
        <label className="check">
          <input
            type="checkbox"
            checked={r.automatic}
            disabled={automatic.isPending}
            onChange={(e) => automatic.mutate(e.target.checked)}
          />
          Renew automatically before it ends
        </label>
      ) : (
        <p>{r.automatic ? "Renewed automatically before it ends." : "Not renewed automatically."}</p>
      )}
      <ErrorNote error={automatic.error} />
      {r.request && (
        <ul className="rows">
          <li>
            <strong>Latest renewal</strong>
            <RequestState request={r.request} />
          </li>
        </ul>
      )}
      <span className="actions">
        {r.available && !running && !undecided && atLeast(me.role, "member") && (
          <button type="button" onClick={() => setAsking(true)}>
            {r.needsApproval ? "Ask to renew" : "Renew now"}
          </button>
        )}
        {r.canGetKey && <KeyButton certificate={c} />}
      </span>
      {asking && <RenewDialog detail={detail} onClose={() => setAsking(false)} />}
    </>
  );
}

function RenewDialog({ detail, onClose }: { detail: Schemas["CertificateDetail"]; onClose: () => void }) {
  const { certificate: c, renewal: r } = detail;
  const [own, setOwn] = useState(false);
  const [csr, setCsr] = useState("");
  const run = useMutation({
    mutationFn: () =>
      call(
        api.POST("/certificates/{id}/renew", { params: { path: { id: c.id } }, body: own ? { csr } : {} }),
      ),
    onSuccess: async () => {
      await refresh();
      onClose();
    },
  });
  return (
    <Dialog title={`Renew ${c.name}`} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run.mutate();
        }}
      >
        <p>
          The CA issues a new certificate with the same names. Nothing changes where this one is served until the new
          one is installed there.
        </p>
        {r.needsApproval && (
          <p>
            Your teams do not own this certificate, so {c.owner ? `${c.owner.name} or an operator` : "an operator"} has
            to approve it first.
          </p>
        )}
        <label className="check">
          <input type="checkbox" checked={own} onChange={(e) => setOwn(e.target.checked)} />
          Use my own signing request, instead of a key made here
        </label>
        {own && (
          <label>
            Signing request
            <textarea
              rows={7}
              required
              spellCheck={false}
              placeholder="-----BEGIN CERTIFICATE REQUEST-----"
              value={csr}
              onChange={(e) => setCsr(e.target.value)}
            />
          </label>
        )}
        <ErrorNote error={run.error} />
        <button className="primary" disabled={run.isPending}>
          {r.needsApproval ? "Ask to renew" : "Renew"}
        </button>
      </form>
    </Dialog>
  );
}

function KeyButton({ certificate: c }: { certificate: Schemas["Certificate"] }) {
  const run = useMutation({
    mutationFn: () => call(api.POST("/certificates/{id}/private-key", { params: { path: { id: c.id } } })),
    onSuccess: (b) => {
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([b.privateKey, b.certificate, b.chain], { type: "application/x-pem-file" }));
      link.download = `${c.name.replace(/[^\w.-]+/g, "_")}-with-key.pem`;
      link.click();
      URL.revokeObjectURL(link.href);
      run.reset(); // do not keep the key in memory
    },
  });
  return (
    <>
      <button type="button" disabled={run.isPending} onClick={() => run.mutate()}>
        Download with private key
      </button>
      <ErrorNote error={run.error} />
    </>
  );
}
