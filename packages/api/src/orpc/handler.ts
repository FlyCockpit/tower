import { OpenAPIGenerator } from "@orpc/openapi";
import { OpenAPIHandler } from "@orpc/openapi/fetch";
import { RPCHandler } from "@orpc/server/fetch";
import { ZodToJsonSchemaConverter } from "@orpc/zod/zod4";
import { towerContract } from "@tower/contracts";
import type { TowerRuntime } from "../context.ts";
import { createTowerOrpcRouter, type TowerOrpcContext } from "./router.ts";

let cachedOpenApiSpecPromise: Promise<Record<string, unknown>> | null = null;

/**
 * Generates and caches the OpenAPI 3.1.1 specification derived directly from `towerContract`
 * using Zod v4 JSON Schema conversion.
 */
export function generateOrpcOpenApiSpec(): Promise<Record<string, unknown>> {
  if (!cachedOpenApiSpecPromise) {
    const generator = new OpenAPIGenerator({
      schemaConverters: [new ZodToJsonSchemaConverter()],
    });
    cachedOpenApiSpecPromise = generator
      .generate(towerContract, {
        info: {
          title: "Cockpit Tower Typed oRPC & OpenAPI 3.1",
          version: "2.0.0",
          description:
            "Contract-first typed RPC (/rpc/*) and OpenAPI 3.1.1 REST (/api/v2/*) surface for Cockpit Tower.",
        },
        servers: [{ url: "/api/v2" }],
      })
      .then((doc) => ({
        ...doc,
        openapi: "3.1.1",
      }))
      .catch((err) => {
        cachedOpenApiSpecPromise = null;
        throw err;
      });
  }
  return cachedOpenApiSpecPromise;
}

export function createTowerOrpcHandlers(runtime: TowerRuntime) {
  const router = createTowerOrpcRouter(runtime);
  const rpcHandler = new RPCHandler<TowerOrpcContext>(router);
  const openApiHandler = new OpenAPIHandler<TowerOrpcContext>(router);

  return {
    router,
    rpcHandler,
    openApiHandler,
    getOpenApiSpec: generateOrpcOpenApiSpec,
  };
}
