import "hono";

import { createVercelApp } from "./application.js";
import { getSupabaseExecutor, loadLocalEnvFiles } from "./lib/supabase.js";
import { createSupabaseStore } from "./lib/store.js";

if (process.env.VERCEL !== "1") {
  loadLocalEnvFiles();
}

const app = createVercelApp({
  getStore: () => createSupabaseStore(getSupabaseExecutor()),
});

export default app;
