import "hono";

import { createVercelApp } from "./application.js";
import { getSupabaseExecutor, loadLocalEnvFiles } from "./lib/supabase.js";
import {
  createMemoryStore,
  createSupabaseStore,
  type StockShocksStore,
} from "./lib/store.js";

if (process.env.VERCEL !== "1") {
  loadLocalEnvFiles();
}

function createAppStore(): StockShocksStore {
  try {
    return createSupabaseStore(getSupabaseExecutor());
  } catch (err) {
    console.warn(
      "[AI Studio] PostgreSQL not configured — using in-memory store:",
      err instanceof Error ? err.message : String(err),
    );
    return createMemoryStore();
  }
}

const app = createVercelApp({
  getStore: createAppStore,
});

export default app;
