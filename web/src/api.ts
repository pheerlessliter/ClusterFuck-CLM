import { QueryClient } from "@tanstack/react-query";
import createClient from "openapi-fetch";
import type { components, paths } from "./api.gen";

export type Schemas = components["schemas"];
export type Role = Schemas["Role"];

export const api = createClient<paths>({ baseUrl: "/api/v1" });

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
    },
  },
});

/** Unwraps a response, turning an API error into an exception with its message. */
export async function call<T>(
  request: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await request;
  if (response.ok) return data as T;
  const body = error as Partial<Schemas["Error"]> | undefined;
  // A session that ends mid-use sends the person back to the sign-in page.
  if (response.status === 401 && body?.code === "signed_out") {
    queryClient.setQueryData(["me"], null);
  }
  throw new ApiError(
    response.status,
    body?.code ?? "unknown",
    body?.message ?? `The server answered with an error (${response.status})`,
  );
}

const roles: Role[] = ["viewer", "member", "operator", "admin"];
export const atLeast = (role: Role, minimum: Role) => roles.indexOf(role) >= roles.indexOf(minimum);
export { roles };
