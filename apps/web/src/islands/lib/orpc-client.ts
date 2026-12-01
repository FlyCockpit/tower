import { createORPCClient, ORPCError } from "@orpc/client";
import { RPCLink } from "@orpc/client/fetch";
import type { TowerRouterClient } from "@tower/contracts";

/**
 * Creates a strictly browser-safe, contract-typed oRPC client bound to Tower's `/rpc` endpoint.
 * Never imports `@tower/api`, `@tower/core`, or `@tower/db`.
 */
export function createTowerOrpcClient(baseUrl?: string): TowerRouterClient {
  const link = new RPCLink({
    url: () =>
      baseUrl ??
      (typeof window !== "undefined" ? `${window.location.origin}/rpc` : "http://localhost/rpc"),
    fetch: (input, init) => fetch(input, { ...init, credentials: "same-origin" }),
  });

  return createORPCClient<TowerRouterClient>(link);
}

/**
 * Shared singleton typed oRPC client for browser islands.
 */
export const towerRpc: TowerRouterClient = createTowerOrpcClient();

/**
 * Returns true when an error thrown by `towerRpc` represents an HTTP 401 / UNAUTHORIZED response.
 */
export function isOrpcUnauthorizedError(err: unknown): boolean {
  if (err instanceof ORPCError) {
    return err.status === 401 || err.code === "UNAUTHORIZED";
  }
  if (err && typeof err === "object") {
    const candidate = err as { status?: unknown; code?: unknown };
    return candidate.status === 401 || candidate.code === "UNAUTHORIZED";
  }
  return false;
}

/**
 * Extracts a clean, human-readable message from an `ORPCError`, standard `Error`, or unknown rejection.
 */
export function getOrpcErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof ORPCError) {
    const msg = err.message.trim();
    if (msg.length > 0) return msg;
    const data = err.data as { message?: unknown; error?: unknown } | undefined;
    if (typeof data?.message === "string" && data.message.trim().length > 0) {
      return data.message.trim();
    }
    if (typeof data?.error === "string" && data.error.trim().length > 0) {
      return data.error.trim();
    }
    return fallback;
  }
  if (err instanceof Error) {
    const msg = err.message.trim();
    if (msg.length > 0) return msg;
  }
  return fallback;
}
