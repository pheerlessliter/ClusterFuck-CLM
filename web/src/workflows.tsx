import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { useMe } from "./session";
import { Dialog, ErrorNote } from "./ui";

type Workflow = Schemas["Workflow"];
type Input = Schemas["WorkflowInput"];
type Step = Schemas["WorkflowStep"];
type Hours = Schemas["LiveHours"];

const refresh = () =>
  Promise.all(["workflows", "certificates", "requests"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })));

export function useWorkflows() {
  return useQuery({ queryKey: ["workflows"], queryFn: () => call(api.GET("/workflows")) });
}

const titles: Record<Step, string> = {
  start: "Start",
  approval: "Approval",
  issue: "New certificate",
  go_ahead: "Go-ahead",
  live: "Go live",
  hand_over: "Install it yourself",
};
const all: Step[] = ["start", "approval", "issue", "go_ahead", "live"];
const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

const hoursText = (h: Hours) =>
  `${h.days.length === 7 ? "Every day" : [...h.days].sort().map((d) => days[d]).join(", ")}, ${h.from} to ${h.to}, ${h.zone}`;

function describe(step: Step, f: Input) {
  switch (step) {
    case "start":
      if (!f.automatic) return "When someone asks";
      return f.startDays ? `By itself, ${f.startDays} days before the end` : "By itself, once it is expiring";
    case "approval":
      return f.secondPerson ? "Always by a second person" : "Only if you do not own it";
    case "issue":
      return "From its CA";
    case "go_ahead":
      return f.goesLive ? "Only after a warning" : "Asks the owners";
    case "live":
      return f.liveHours ? hoursText(f.liveHours) : "At any time";
    case "hand_over":
      return "Nothing changes where it is served until you do";
  }
}

const states: Record<Schemas["RequestStep"]["state"], string> = {
  done: "Done",
  not_needed: "Not needed",
  current: "In progress",
  ahead: "",
  failed: "Failed",
  stopped: "Stopped",
};

/** The steps of a workflow. With onPick, each one can be chosen. */
export function Path(props: { workflow: Input; picked: Step; onPick: (step: Step) => void } | { workflow: Input }) {
  return (
    <ol className="path">
      {all.map((step) => {
        const text = (
          <>
            <strong>{titles[step]}</strong>
            <small>{describe(step, props.workflow)}</small>
          </>
        );
        return (
          <li key={step}>
            {"onPick" in props ? (
              <button type="button" aria-pressed={props.picked === step} onClick={() => props.onPick(step)}>
                {text}
              </button>
            ) : (
              <div>{text}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/** The same steps for one certificate, and how far its renewal has come. */
export function RenewalPath(props: { workflow: Input; installs: boolean; run?: Schemas["RequestStep"][] }) {
  const steps: Step[] = props.installs ? all : ["start", "approval", "issue", "hand_over"];
  const list = props.run ?? steps.map((step) => ({ step, state: "ahead" as const }));
  return (
    <ol className={props.run ? "timeline run" : "timeline"}>
      {list.map((s) => (
        <li key={s.step} className={s.state} aria-current={s.state === "current" ? "step" : undefined}>
          <strong>{titles[s.step]}</strong>
          {states[s.state] && <span>{states[s.state]}</span>}
          <small>{describe(s.step, props.workflow)}</small>
        </li>
      ))}
    </ol>
  );
}

const blank: Input = {
  name: "",
  automatic: true,
  startDays: null,
  secondPerson: false,
  goesLive: false,
  liveHours: null,
  adminOnly: false,
  isDefault: false,
};

export function Workflows() {
  const me = useMe();
  const list = useWorkflows();
  const [editing, setEditing] = useState<string | null>(null);
  const [using, setUsing] = useState<Workflow | null>(null);
  const admin = me.role === "admin";
  return (
    <main>
      <div className="title">
        <h1>Workflows</h1>
        {admin && editing !== "new" && (
          <button type="button" className="primary" onClick={() => setEditing("new")}>
            Add workflow
          </button>
        )}
      </div>
      <p className="muted intro">
        How certificates get renewed. The last two steps are for platforms where new certificates get installed from here.
        Everywhere else, the owners install them.
      </p>
      <ErrorNote error={list.error} />
      {editing === "new" && <Editor start={blank} onClose={() => setEditing(null)} />}
      {list.data?.map((f) =>
        editing === f.id ? (
          <Editor key={f.id} id={f.id} start={f} used={f.certificates} onClose={() => setEditing(null)} />
        ) : (
          <section key={f.id} className="workflow" aria-label={f.name}>
            <div className="title">
              <h2>{f.name}</h2>
              <span className="actions">
                {(admin || (atLeast(me.role, "member") && !f.adminOnly && me.teams.length > 0)) && (
                  <button type="button" onClick={() => setUsing(f)}>
                    Use for a team
                  </button>
                )}
                {admin && (
                  <button type="button" onClick={() => setEditing(f.id)}>
                    Edit
                  </button>
                )}
              </span>
            </div>
            <Path workflow={f} />
            <small>
              {f.isDefault
                ? "For every certificate without another one"
                : `Chosen for ${f.certificates} certificate${f.certificates === 1 ? "" : "s"}`}
              {f.adminOnly && ". Only admins can put certificates in or take them out"}
            </small>
          </section>
        ),
      )}
      {using && <TeamDialog workflow={using} onClose={() => setUsing(null)} />}
    </main>
  );
}

function Editor(props: { id?: string; start: Input; used?: number; onClose: () => void }) {
  const { id, start, used, onClose } = props;
  const [f, setF] = useState<Input>({
    name: start.name,
    automatic: start.automatic,
    startDays: start.startDays,
    secondPerson: start.secondPerson,
    goesLive: start.goesLive,
    liveHours: start.liveHours,
    adminOnly: start.adminOnly,
    isDefault: start.isDefault,
  });
  const [step, setStep] = useState<Step>("start");
  const set = (change: Partial<Input>) => setF({ ...f, ...change });
  const done = {
    onSuccess: async () => {
      await refresh();
      onClose();
    },
  };
  const save = useMutation({
    mutationFn: async () => {
      if (id) return call(api.PUT("/workflows/{id}", { params: { path: { id } }, body: f }));
      return call(api.POST("/workflows", { body: f }));
    },
    ...done,
  });
  const remove = useMutation({
    mutationFn: () => call(api.DELETE("/workflows/{id}", { params: { path: { id: id ?? "" } } })),
    ...done,
  });
  return (
    <form
      className="workflow editing"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <label>
        Name
        <input required maxLength={80} autoFocus={!id} value={f.name} onChange={(e) => set({ name: e.target.value })} />
      </label>
      <Path workflow={f} picked={step} onPick={setStep} />
      <fieldset>
        <legend>{titles[step]}</legend>
        <Options step={step} f={f} set={set} />
      </fieldset>
      <label className="check">
        <input type="checkbox" checked={f.adminOnly} onChange={(e) => set({ adminOnly: e.target.checked })} />
        Only admins can put certificates in or take them out
      </label>
      <label className="check">
        <input
          type="checkbox"
          checked={f.isDefault}
          disabled={start.isDefault || f.automatic}
          onChange={(e) => set({ isDefault: e.target.checked })}
        />
        Use it for every certificate without another one{f.automatic && " (not for one that starts by itself)"}
      </label>
      <ErrorNote error={save.error ?? remove.error} />
      <span className="actions">
        <button className="primary" disabled={save.isPending}>
          Save
        </button>
        <button type="button" onClick={onClose}>
          Cancel
        </button>
        {id && !start.isDefault && used === 0 && (
          <button type="button" className="danger" disabled={remove.isPending} onClick={() => remove.mutate()}>
            Remove
          </button>
        )}
      </span>
      {!!used && <small>Changes also apply to renewals that are under way.</small>}
    </form>
  );
}

function Choice(props: { name: string; value: boolean; onChange: (v: boolean) => void; no: string; yes: string; stuck?: boolean }) {
  return [false, true].map((v) => (
    <label key={String(v)} className="check">
      <input
        type="radio"
        name={props.name}
        checked={props.value === v}
        disabled={v && props.stuck}
        onChange={() => props.onChange(v)}
      />
      {v ? props.yes : props.no}
    </label>
  ));
}

function Options({ step, f, set }: { step: Step; f: Input; set: (change: Partial<Input>) => void }) {
  switch (step) {
    case "start":
      return (
        <>
          <Choice
            name="start"
            value={f.automatic}
            stuck={f.isDefault}
            onChange={(automatic) => set({ automatic, startDays: null })}
            no="When someone asks"
            yes="By itself, and as soon as the platform wants a new certificate"
          />
          {f.isDefault && <small>The default workflow cannot start by itself. It would renew everything a CA ever issued.</small>}
          {f.automatic && (
            <label>
              Days before the end (optional)
              <input
                type="number"
                min={1}
                max={90}
                value={f.startDays ?? ""}
                onChange={(e) => set({ startDays: e.target.value ? Number(e.target.value) : null })}
              />
              <small>
                Leave it empty for the last third of its life, and 30 days at most. It never starts before half of its life
                is over.
              </small>
            </label>
          )}
        </>
      );
    case "approval":
      return (
        <Choice
          name="approval"
          value={f.secondPerson}
          onChange={(secondPerson) => set({ secondPerson })}
          no="Only if your team does not own the certificate"
          yes="Always by someone else, from the owning team or an operator"
        />
      );
    case "issue":
      return <p>The CA that issued the current certificate makes the new one, with the same names.</p>;
    case "go_ahead":
      return (
        <Choice
          name="go_ahead"
          value={f.goesLive}
          onChange={(goesLive) => set({ goesLive })}
          no="Ask the owning team or an operator before it goes live"
          yes="Go live without asking, unless there is a warning"
        />
      );
    case "live":
      return <LiveHours hours={f.liveHours} onChange={(liveHours) => set({ liveHours })} />;
    case "hand_over":
      return null;
  }
}

function LiveHours({ hours, onChange }: { hours: Hours | null; onChange: (h: Hours | null) => void }) {
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const zones = [...new Set([hours?.zone ?? here, here, "UTC", ...Intl.supportedValuesOf("timeZone")])];
  return (
    <>
      <Choice
        name="live"
        value={!!hours}
        onChange={(v) => onChange(v ? { days: [1, 2, 3, 4], from: "09:00", to: "16:00", zone: here } : null)}
        no="At any time"
        yes="Only in these hours"
      />
      {hours && (
        <>
          <div className="days" role="group" aria-label="Days on which the hours begin">
            {[1, 2, 3, 4, 5, 6, 0].map((d) => (
              <button
                type="button"
                key={d}
                aria-pressed={hours.days.includes(d)}
                onClick={() =>
                  onChange({ ...hours, days: hours.days.includes(d) ? hours.days.filter((x) => x !== d) : [...hours.days, d] })
                }
              >
                {days[d]}
              </button>
            ))}
          </div>
          <div className="times">
            <label>
              From
              <input type="time" required value={hours.from} onChange={(e) => onChange({ ...hours, from: e.target.value })} />
            </label>
            <label>
              To
              <input type="time" required value={hours.to} onChange={(e) => onChange({ ...hours, to: e.target.value })} />
            </label>
            <label>
              Time zone
              <select value={hours.zone} onChange={(e) => onChange({ ...hours, zone: e.target.value })}>
                {zones.map((z) => (
                  <option key={z}>{z}</option>
                ))}
              </select>
            </label>
          </div>
          {hours.to <= hours.from && <small>Ends on the next day.</small>}
        </>
      )}
    </>
  );
}

function TeamDialog({ workflow: f, onClose }: { workflow: Workflow; onClose: () => void }) {
  const me = useMe();
  const teams = useQuery({ queryKey: ["teams"], queryFn: () => call(api.GET("/teams")), enabled: me.role === "admin" });
  const mine = me.role === "admin" ? teams.data : me.teams;
  const [team, setTeam] = useState("");
  const run = useMutation({
    mutationFn: () => call(api.POST("/workflows/{id}/team", { params: { path: { id: f.id } }, body: { teamId: team } })),
    onSuccess: refresh,
  });
  return (
    <Dialog title={`Use “${f.name}” for a team`} onClose={onClose}>
      {run.data ? (
        <>
          <p>
            {run.data.changed} certificate{run.data.changed === 1 ? " uses" : "s use"} it now.
            {run.data.skipped > 0 && ` ${run.data.skipped} left as they were, because they cannot be renewed from here or only admins may change them.`}
          </p>
          <button type="button" className="primary" onClick={onClose}>
            Done
          </button>
        </>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            run.mutate();
          }}
        >
          <p>
            All current certificates of the team get this workflow. Those that come later do not.
            {f.automatic && " Renewals that are due start right away."}
          </p>
          <label>
            Team
            <select required value={team} onChange={(e) => setTeam(e.target.value)}>
              <option value="">Choose a team</option>
              {mine?.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </label>
          <ErrorNote error={run.error ?? teams.error} />
          <button className="primary" disabled={run.isPending}>
            Use it
          </button>
        </form>
      )}
    </Dialog>
  );
}
