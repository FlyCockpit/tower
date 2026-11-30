import type { APIRoute } from "astro";
import { getSharedTowerApi } from "../../lib/tower-api-instance.ts";

export const ALL: APIRoute = async ({ request }) => {
  return getSharedTowerApi().fetch(request);
};
