import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { ApiError, api, call, queryClient, type Schemas } from "./api";
import { ErrorNote } from "./ui";

export function useSession() {
  return useQuery<Schemas["Me"] | null>({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await call(api.GET("/me"));
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
  });
}

/** The signed-in user. Only for components shown after sign-in. */
export function useMe() {
  const { data } = useSession();
  if (!data) throw new Error("Not signed in");
  return data;
}

export async function signOut() {
  await call(api.DELETE("/session"));
  queryClient.clear();
  window.location.assign("/");
}

export const useMeta = () =>
  useQuery({ queryKey: ["meta"], queryFn: () => call(api.GET("/meta")), staleTime: Number.POSITIVE_INFINITY });

const ssoProblems: Record<string, string> = {
  expired: "That sign-in took too long. Try again.",
  refused: "The identity provider refused the sign-in. You may not have access to this app.",
  disabled: "Your account here is disabled. Ask an admin.",
  unavailable: "The identity provider cannot be reached right now.",
  failed: "The sign-in did not work. An admin can find the reason in the server's log.",
};

export function SignIn() {
  const meta = useMeta();
  const [problem] = useState(() => ssoProblems[new URLSearchParams(window.location.search).get("sso") ?? ""]);
  const here = problem ? "/" : window.location.pathname + window.location.search;
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const run = useMutation({
    mutationFn: () => call(api.POST("/session", { body: { username, password } })),
    onSuccess: (me) => queryClient.setQueryData(["me"], me),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run.mutate();
  };
  return (
    <main className="signin">
      <img src="/icon.svg" alt="" width="44" height="44" />
      <h1>ClusterFuck CLM</h1>
      <p className="muted">Know where every certificate lives.</p>
      {problem && (
        <p className="error" role="alert">
          {problem}
        </p>
      )}
      {meta.data?.sso && (
        <>
          <a className="button primary" href={`/api/v1/session/sso?return=${encodeURIComponent(here)}`}>
            Sign in with {meta.data.sso}
          </a>
          <p className="muted">or with a local account</p>
        </>
      )}
      <form onSubmit={submit}>
        <label>
          Username
          <input autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          Password
          <input
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        <ErrorNote error={run.error} />
        <button className={meta.data?.sso ? undefined : "primary"} disabled={run.isPending}>
          Sign in
        </button>
      </form>
    </main>
  );
}
