import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { api, atLeast, call, queryClient, type Role, roles, type Schemas } from "./api";
import { useMe } from "./session";
import { Dialog, ErrorNote, formatDate, formatTime, fromNow, Pager } from "./ui";

const roleHelp: Record<Role, string> = {
  viewer: "Sees everything, changes nothing",
  member: "Imports, scans, and manages what their teams own",
  operator: "Manages every certificate and reads the activity log",
  admin: "Everything, including people and teams",
};

function RolePicker({ value, onChange, max = "admin" }: { value: Role; onChange: (r: Role) => void; max?: Role }) {
  return (
    <label>
      Role
      <select value={value} onChange={(e) => onChange(e.target.value as Role)}>
        {roles
          .filter((r) => atLeast(max, r))
          .map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
      </select>
      <small>{roleHelp[value]}</small>
    </label>
  );
}

const refresh = () =>
  Promise.all(["users", "teams", "me", "certificates"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })));

export function People() {
  const admin = useMe().role === "admin";
  const teams = useQuery({ queryKey: ["teams"], queryFn: () => call(api.GET("/teams")) });
  const users = useQuery({ queryKey: ["users"], queryFn: () => call(api.GET("/users")), enabled: admin });
  const [team, setTeam] = useState<Schemas["Team"] | "new" | null>(null);
  const [user, setUser] = useState<Schemas["User"] | "new" | null>(null);
  return (
    <main>
      <div className="title">
        <h1>Teams</h1>
        {admin && (
          <button type="button" className="primary" onClick={() => setTeam("new")}>
            New team
          </button>
        )}
      </div>
      <ErrorNote error={teams.error} />
      {teams.data?.length === 0 && (
        <p className="empty">No teams yet. A team owns certificates, and its members can manage them without approval.</p>
      )}
      <ul className="rows">
        {teams.data?.map((t) => (
          <li key={t.id}>
            <strong>{t.name}</strong>
            <small>
              {t.certificateCount} certificate{t.certificateCount === 1 ? "" : "s"}.{" "}
              {t.members.map((m) => m.displayName).join(", ") || "No members"}
            </small>
            {admin && (
              <button type="button" onClick={() => setTeam(t)}>
                Edit
              </button>
            )}
          </li>
        ))}
      </ul>
      {admin && (
        <>
          <div className="title">
            <h2>People</h2>
            <button type="button" onClick={() => setUser("new")}>
              New user
            </button>
          </div>
          <ErrorNote error={users.error} />
          <ul className="rows">
            {users.data?.map((u) => (
              <li key={u.id} className={u.disabled ? "muted" : undefined}>
                <strong>{u.displayName}</strong>
                <small>
                  {u.username}, {u.role}
                  {u.disabled && ", disabled"}
                </small>
                <button type="button" onClick={() => setUser(u)}>
                  Edit
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
      {team && <TeamDialog team={team === "new" ? null : team} users={users.data ?? []} onClose={() => setTeam(null)} />}
      {user && <UserDialog user={user === "new" ? null : user} onClose={() => setUser(null)} />}
    </main>
  );
}

function TeamDialog(props: { team: Schemas["Team"] | null; users: Schemas["User"][]; onClose: () => void }) {
  const { team, users, onClose } = props;
  const [name, setName] = useState(team?.name ?? "");
  const [members, setMembers] = useState(new Set(team?.members.map((m) => m.id)));
  const done = async () => {
    await refresh();
    onClose();
  };
  const save = useMutation({
    mutationFn: () => {
      const body = { name, memberIds: [...members] };
      return call(
        team ? api.PUT("/teams/{id}", { params: { path: { id: team.id } }, body }) : api.POST("/teams", { body }),
      );
    },
    onSuccess: done,
  });
  const remove = useMutation({
    mutationFn: (id: string) => call(api.DELETE("/teams/{id}", { params: { path: { id } } })),
    onSuccess: done,
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <Dialog title={team ? "Edit team" : "New team"} onClose={onClose}>
      <form onSubmit={submit}>
        <label>
          Name
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <fieldset>
          <legend>Members</legend>
          {users.map((u) => (
            <label key={u.id} className="check">
              <input
                type="checkbox"
                checked={members.has(u.id)}
                onChange={(e) => {
                  const next = new Set(members);
                  e.target.checked ? next.add(u.id) : next.delete(u.id);
                  setMembers(next);
                }}
              />
              {u.displayName}
            </label>
          ))}
        </fieldset>
        <ErrorNote error={save.error ?? remove.error} />
        <span className="actions">
          <button className="primary" disabled={save.isPending}>
            Save
          </button>
          {team && (
            <button type="button" className="danger" disabled={remove.isPending} onClick={() => remove.mutate(team.id)}>
              Delete team
            </button>
          )}
        </span>
      </form>
    </Dialog>
  );
}

function UserDialog({ user, onClose }: { user: Schemas["User"] | null; onClose: () => void }) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState(user?.displayName ?? "");
  const [role, setRole] = useState<Role>(user?.role ?? "viewer");
  const [password, setPassword] = useState("");
  const [disabled, setDisabled] = useState(user?.disabled ?? false);
  const save = useMutation({
    mutationFn: () =>
      call(
        user
          ? api.PATCH("/users/{id}", {
              params: { path: { id: user.id } },
              body: { displayName, role, disabled, ...(password && { password }) },
            })
          : api.POST("/users", { body: { username, displayName, role, password } }),
      ),
    onSuccess: async () => {
      await refresh();
      onClose();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <Dialog title={user ? `Edit ${user.username}` : "New user"} onClose={onClose}>
      <form onSubmit={submit}>
        {!user && (
          <label>
            Username
            <input
              required
              autoComplete="off"
              pattern="[A-Za-z0-9._@\-]{1,100}"
              title="Letters, numbers and . _ @ -"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </label>
        )}
        <label>
          Display name
          <input required maxLength={100} value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </label>
        <RolePicker value={role} onChange={setRole} />
        <label>
          {user ? "New password (optional)" : "Password"}
          <input
            type="password"
            autoComplete="new-password"
            required={!user}
            minLength={12}
            maxLength={200}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <small>At least 12 characters</small>
        </label>
        {user && (
          <label className="check">
            <input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} />
            Disabled: cannot sign in or use API tokens
          </label>
        )}
        <ErrorNote error={save.error} />
        <button className="primary" disabled={save.isPending}>
          Save
        </button>
      </form>
    </Dialog>
  );
}

const describe = (value: unknown) =>
  value === null ? "none" : Array.isArray(value) ? value.join(", ") || "none" : String(value);

export function Activity() {
  const [offset, setOffset] = useState(0);
  const limit = 50;
  const log = useQuery({
    queryKey: ["audit", offset],
    queryFn: () => call(api.GET("/audit", { params: { query: { limit, offset } } })),
  });
  return (
    <main>
      <div className="title">
        <h1>Activity</h1>
      </div>
      <ErrorNote error={log.error} />
      {log.data && (
        <>
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Who</th>
                <th>What</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {log.data.items.map((e) => (
                <tr key={e.id}>
                  <td data-label="When">{formatTime(e.at)}</td>
                  <td data-label="Who">{e.actor}</td>
                  <td data-label="What">
                    {e.action.replace(/[._]/g, " ")}
                    <small>{e.target}</small>
                  </td>
                  <td data-label="Details">
                    {Object.entries(e.detail).map(([k, v]) => (
                      <div key={k}>
                        <span className="muted">{k}:</span> {describe(v)}
                      </div>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pager offset={offset} limit={limit} total={log.data.total} onChange={setOffset} />
        </>
      )}
    </main>
  );
}

export function Account() {
  const me = useMe();
  return (
    <main>
      <div className="title">
        <h1>{me.displayName}</h1>
      </div>
      <p>
        Signed in as {me.username} with the {me.role} role.{" "}
        {me.teams.length > 0 && `Teams: ${me.teams.map((t) => t.name).join(", ")}.`}
      </p>
      <div className="columns">
        <Tokens max={me.role} />
        <Password />
      </div>
    </main>
  );
}

function Tokens({ max }: { max: Role }) {
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => call(api.GET("/tokens")) });
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [expiresInDays, setDays] = useState(90);
  const reload = () => queryClient.invalidateQueries({ queryKey: ["tokens"] });
  const create = useMutation({
    mutationFn: () => call(api.POST("/tokens", { body: { name, role, expiresInDays } })),
    onSuccess: () => {
      setName("");
      return reload();
    },
  });
  const remove = useMutation({
    mutationFn: (id: string) => call(api.DELETE("/tokens/{id}", { params: { path: { id } } })),
    onSuccess: reload,
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  return (
    <section>
      <h2>API tokens</h2>
      <p>
        Anything this site does, a script can do too. See the <a href="/api/v1/openapi.yaml">API description</a>.
      </p>
      {create.data && (
        <div className="secret" role="status">
          <strong>Copy this token now. It will not be shown again.</strong>
          <code>{create.data.secret}</code>
          <button type="button" onClick={() => create.reset()}>
            Done
          </button>
        </div>
      )}
      <ul className="rows">
        {tokens.data?.map((t) => (
          <li key={t.id}>
            <strong>{t.name}</strong>
            <small>
              {t.role}, ends {formatDate(t.expiresAt)}, {t.lastUsedAt ? `used ${fromNow(t.lastUsedAt)}` : "never used"}
            </small>
            <button type="button" onClick={() => remove.mutate(t.id)}>
              Revoke
            </button>
          </li>
        ))}
      </ul>
      <form onSubmit={submit}>
        <label>
          Token name
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <RolePicker value={role} onChange={setRole} max={max} />
        <label>
          Days until it expires
          <input type="number" required min={1} max={366} value={expiresInDays} onChange={(e) => setDays(e.target.valueAsNumber)} />
        </label>
        <ErrorNote error={create.error ?? remove.error ?? tokens.error} />
        <button className="primary" disabled={create.isPending}>
          Create token
        </button>
      </form>
    </section>
  );
}

function Password() {
  const [currentPassword, setCurrent] = useState("");
  const [newPassword, setNew] = useState("");
  const save = useMutation({
    mutationFn: () => call(api.PUT("/me/password", { body: { currentPassword, newPassword } })),
    onSuccess: () => {
      setCurrent("");
      setNew("");
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <section>
      <h2>Password</h2>
      <form onSubmit={submit}>
        <label>
          Current password
          <input type="password" autoComplete="current-password" required value={currentPassword} onChange={(e) => setCurrent(e.target.value)} />
        </label>
        <label>
          New password
          <input type="password" autoComplete="new-password" required minLength={12} maxLength={200} value={newPassword} onChange={(e) => setNew(e.target.value)} />
          <small>At least 12 characters. Your other sessions will be signed out.</small>
        </label>
        <ErrorNote error={save.error} />
        {save.isSuccess && <p role="status">Password changed.</p>}
        <button className="primary" disabled={save.isPending}>
          Change password
        </button>
      </form>
    </section>
  );
}
