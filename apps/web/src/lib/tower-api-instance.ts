import { createTowerApi } from "@tower/api";
import type { TowerEnvBindings } from "@tower/db";

let cachedApi: ReturnType<typeof createTowerApi> | null = null;
let currentEnv: TowerEnvBindings = {};

export function getSharedTowerApi(env?: TowerEnvBindings) {
  if (env) {
    currentEnv = env;
  }
  if (!cachedApi) {
    cachedApi = createTowerApi(() => currentEnv);
  }
  return cachedApi;
}
