import { Hono, type Context } from "hono";
import { z } from "zod";
import {
  buildClientBroadcast,
  computeEtag,
  generateReadablePassword,
  generateSessionId,
  hashPassword,
  isBroadcastActive,
  isQuietModeActive,
  normalizeQuietCode,
  resolveSessionSecret,
  signQuietOverrideToken,
  signSessionToken,
  timingSafeEqualStrings,
  verifyDummyPassword,
  verifyPassword,
  verifyQuietOverrideToken,
  verifySessionToken,
} from "./lib/crypto.js";
import {
  DEFAULT_QUIET_MESSAGE,
  isMissingTableError,
  isRoundTimerExpired,
  type AdminDoc,
  type StockShocksStore,
  type TeamDoc,
} from "./lib/store.js";
import { roundCurrency, type MarketStatus } from "./lib/trading.js";

export interface VercelAppOptions {
  store?: StockShocksStore;
  getStore?: () => StockShocksStore;
  sessionSecret?: string;
  superAdminPassword?: string;
  allowTeamDelete?: boolean;
}

type Variables = {
  team?: TeamDoc;
  marketVer?: number;
  marketStatus?: MarketStatus;
  roundEndsAt?: string | null;
  broadcastTag?: string;
  admin?: AdminDoc;
  adminVer?: number;
};

const MAX_JSON_BYTES = 65_536;
const MAX_MIGRATION_IMPORT_BYTES = 10 * 1024 * 1024;

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const workerCount = Math.min(Math.max(1, concurrency), items.length);
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIndex < items.length) {
        const idx = nextIndex++;
        results[idx] = await fn(items[idx], idx);
      }
    }),
  );
  return results;
}

const loginSchema = z
  .object({
    team_code: z
      .string()
      .trim()
      .min(2)
      .max(24)
      .regex(/^[A-Za-z0-9_-]+$/),
    password: z.string().min(1).max(128),
  })
  .strict();

const tradeSchema = z
  .object({
    company_id: z.number().int().positive().max(1_000_000_000),
    side: z.enum(["BUY", "SELL"]),
    shares: z.number().int().positive().max(1_000_000),
  })
  .strict();

const adminBootstrapSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/),
    password: z.string().min(8).max(128),
  })
  .strict();

const adminLoginSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(2)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/),
    password: z.string().min(1).max(128),
  })
  .strict();

const durationSecondsSchema = z
  .number()
  .int()
  .min(10)
  .max(86_400)
  .nullable()
  .optional();

const marketUpdateSchema = z
  .object({
    status: z.enum(["OPEN", "CLOSED"]),
    announcement: z.string().max(240).optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

const timerUpdateSchema = z
  .object({
    action: z.enum(["set", "extend", "clear"]),
    seconds: z.number().int().min(-3600).max(86_400).optional(),
    open_market: z.boolean().optional(),
  })
  .strict();

const createRoundSchema = z
  .object({
    title: z.string().trim().min(2).max(80).optional(),
    preset_name: z.string().trim().min(1).max(80).optional(),
    announcement: z.string().max(240).optional(),
    prices: z
      .record(z.string().regex(/^\d+$/), z.number().positive().max(1_000_000))
      .optional(),
    open_immediately: z.boolean().optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

const activateRoundSchema = z
  .object({
    open_immediately: z.boolean().optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

const resetRoundsSchema = z
  .object({
    reset_portfolios: z.boolean().optional(),
    open_immediately: z.boolean().optional(),
    prices: z
      .record(z.string().regex(/^\d+$/), z.number().positive().max(1_000_000))
      .optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

const bulkPricesSchema = z
  .object({
    prices: z.record(
      z.string().regex(/^\d+$/),
      z.number().positive().max(1_000_000),
    ),
    preset_name: z.string().trim().min(1).max(80).optional(),
    open_market: z.boolean().optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

const companyCreateSchema = z
  .object({
    ticker: z
      .string()
      .trim()
      .min(1)
      .max(10)
      .regex(/^[A-Za-z0-9.-]+$/),
    name: z.string().trim().min(2).max(80),
    sector: z.string().trim().min(2).max(40),
    current_price: z.number().positive().max(1_000_000),
  })
  .strict();

const companyBulkImportSchema = z
  .object({
    companies: z
      .array(
        z
          .object({
            ticker: z
              .string()
              .trim()
              .min(1)
              .max(10)
              .regex(/^[A-Za-z0-9.-]+$/),
            name: z.string().trim().min(2).max(80),
            sector: z.string().trim().min(2).max(40),
            current_price: z.number().positive().max(1_000_000),
            is_active: z.boolean().optional(),
          })
          .strict(),
      )
      .min(1)
      .max(100),
    update_existing: z.boolean().optional().default(false),
  })
  .strict();

const companyUpdateSchema = z
  .object({
    ticker: z
      .string()
      .trim()
      .min(1)
      .max(10)
      .regex(/^[A-Za-z0-9.-]+$/)
      .optional(),
    name: z.string().trim().min(2).max(80).optional(),
    sector: z.string().trim().min(2).max(40).optional(),
    current_price: z.number().positive().max(1_000_000).optional(),
    is_active: z.boolean().optional(),
  })
  .strict();

const presetCreateSchema = z
  .object({
    name: z.string().trim().min(2).max(60),
    description: z.string().trim().max(200).optional(),
    prices: z.record(
      z.string().regex(/^\d+$/),
      z.number().positive().max(1_000_000),
    ),
  })
  .strict();

const presetUpdateSchema = z
  .object({
    name: z.string().trim().min(2).max(60).optional(),
    description: z.string().trim().max(200).optional(),
    prices: z
      .record(z.string().regex(/^\d+$/), z.number().positive().max(1_000_000))
      .optional(),
  })
  .strict();

const createTeamSchema = z
  .object({
    team_code: z
      .string()
      .trim()
      .min(2)
      .max(24)
      .regex(/^[A-Za-z0-9_-]+$/),
    name: z.string().trim().min(2).max(60),
    password: z.string().min(6).max(128),
    starting_fund: z.number().min(0).max(10_000_000).optional(),
  })
  .strict();

const bulkCreateTeamsSchema = z
  .object({
    teams: z
      .array(
        z
          .object({
            team_code: z
              .string()
              .trim()
              .min(2)
              .max(24)
              .regex(/^[A-Za-z0-9_-]+$/),
            name: z.string().trim().min(2).max(60),
            starting_fund: z.number().min(0).max(10_000_000).optional(),
            password: z
              .string()
              .min(6)
              .max(128)
              .refine(
                (val) => val.trim().length >= 6,
                "Password must contain at least 6 non-whitespace characters.",
              )
              .optional(),
          })
          .strict(),
      )
      .min(1)
      .max(100),
    password_length: z.number().int().min(8).max(24).optional().default(10),
    default_password: z
      .string()
      .min(6)
      .max(128)
      .refine(
        (val) => val.trim().length >= 6,
        "Default password must contain at least 6 non-whitespace characters.",
      )
      .optional(),
    skip_duplicates: z.boolean().optional().default(true),
  })
  .strict();

const bulkFundsSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(500).optional(),
    all: z.boolean().optional(),
    mode: z.enum(["add", "subtract", "set"]),
    amount: z.number().finite().min(0).max(100_000_000),
    also_update_starting: z.boolean().optional().default(false),
  })
  .strict();

const bulkLogoutSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(500).optional(),
    all: z.boolean().optional(),
  })
  .strict();

const bulkResetPasswordsSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(100),
    password_length: z.number().int().min(8).max(24).optional().default(10),
  })
  .strict();

const bulkDeleteTeamsSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(500).optional(),
    all: z.boolean().optional(),
  })
  .strict()
  .refine(
    (v) =>
      (v.all === true && v.team_ids === undefined) ||
      (!v.all && v.team_ids !== undefined && v.team_ids.length > 0),
    {
      message: "Provide either team_ids or all: true (not both).",
    }
  );

const updateFundsSchema = z
  .object({
    cash_balance: z.number().min(0).max(100_000_000),
    starting_fund: z.number().min(0).max(100_000_000).optional(),
  })
  .strict();

const globalFundSchema = z
  .object({
    starting_fund: z.number().min(0).max(100_000_000),
    reset_cash_to_starting: z.boolean().optional(),
  })
  .strict();

const resetPasswordSchema = z
  .object({
    new_password: z.string().min(6).max(128),
  })
  .strict();

const createModeratorSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/),
    password: z.string().min(8).max(128),
  })
  .strict();

const quietModeAdminSchema = z
  .object({
    action: z.enum(["start", "extend", "update", "regenerate", "stop"]),
    duration_seconds: z.number().int().min(-3600).max(86_400).optional(),
    message: z.string().trim().max(300).optional(),
  })
  .strict();

const broadcastAdminSchema = z
  .object({
    action: z.enum(["start", "extend", "update", "stop"]),
    duration_seconds: z.number().int().min(-3600).max(86_400).nullable().optional(),
    message: z.string().max(300).optional(),
  })
  .strict();

const quietOverrideSchema = z
  .object({
    code: z.string().trim().min(4).max(32),
  })
  .strict();

const adminTradesQuerySchema = z
  .object({
    limit: z.coerce.number().int().min(1).max(200).optional(),
    offset: z.coerce.number().int().min(0).max(1_000_000).optional(),
    round_number: z.coerce.number().int().min(1).max(10_000).optional(),
    round_id: z.coerce.number().int().min(1).max(1_000_000).optional(),
    side: z.enum(["BUY", "SELL"]).optional(),
    company_id: z.coerce.number().int().min(1).max(1_000_000).optional(),
    min_value: z.coerce.number().finite().min(0).max(1_000_000_000).optional(),
    search: z.string().trim().max(80).optional(),
  })
  .strict();

const TEAM_SESSION_COOKIE = "stock_shocks_team_session";
const ADMIN_SESSION_COOKIE = "stock_shocks_admin_session";
const QUIET_OVERRIDE_COOKIE = "stock_shocks_quiet_override";
const SESSION_TTL_SECONDS = 60 * 60 * 12;

function parseBooleanEnv(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value !== "string") return false;
  const normalized = value
    .trim()
    .replace(/^['"]+|['"]+$/g, "")
    .trim()
    .toLowerCase();
  return (
    normalized === "true" ||
    normalized === "1" ||
    normalized === "yes" ||
    normalized === "on"
  );
}

const VALID_IP_RE = /^[a-fA-F0-9:.]{2,64}$/;

function sanitizeClientIp(raw: string): string {
  const trimmed = raw.trim();
  if (VALID_IP_RE.test(trimmed)) return trimmed;
  return `hdr-${computeEtag(trimmed).slice(3, -1).replace(/"/g, "")}`;
}

function getClientIp(c: Context): string {
  const realIp = c.req.header("x-real-ip");
  if (realIp && realIp.trim()) return sanitizeClientIp(realIp);
  const xff = c.req.header("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return sanitizeClientIp(first);
  }
  return "local-client";
}

function extractBearerToken(c: Context): string | null {
  const auth = c.req.header("authorization");
  if (!auth) return null;
  const match = auth.match(/^Bearer\s+([^\s]+)$/i);
  return match ? match[1] : null;
}

function readCookie(c: Context, name: string): string | null {
  const raw = c.req.header("cookie");
  if (!raw) return null;
  const pairs = raw.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx <= 0) continue;
    const key = pair.slice(0, idx).trim();
    if (key === name) {
      const value = pair.slice(idx + 1).trim();
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return null;
}

function isSecureRequest(c: Context): boolean {
  const xfProto = c.req
    .header("x-forwarded-proto")
    ?.split(",")[0]
    ?.trim()
    .toLowerCase();
  if (xfProto === "https") return true;
  if (xfProto === "http") return false;
  return c.req.url.startsWith("https://");
}

function setSessionCookie(
  c: Context,
  name: string,
  token: string,
  maxAge = SESSION_TTL_SECONDS,
): void {
  const safeMaxAge = Math.max(1, Math.floor(maxAge));
  const secure = isSecureRequest(c);
  const attrs = secure
    ? `Path=/; Max-Age=${safeMaxAge}; HttpOnly; Secure; SameSite=None; Partitioned`
    : `Path=/; Max-Age=${safeMaxAge}; HttpOnly; SameSite=Lax`;
  c.header("Set-Cookie", `${name}=${encodeURIComponent(token)}; ${attrs}`, {
    append: true,
  });
}

function clearSessionCookie(c: Context, name: string): void {
  const secure = isSecureRequest(c);
  const attrs = secure
    ? "Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned"
    : "Path=/; Max-Age=0; HttpOnly; SameSite=Lax";
  c.header("Set-Cookie", `${name}=; ${attrs}`, { append: true });
}

function maybeBuildQuietModeResponse(
  c: Context,
  quiet: {
    quiet_until?: string | null;
    quiet_message?: string;
    quiet_override_code?: string | null;
  },
  secret: string,
): Response | null {
  if (!isQuietModeActive(quiet.quiet_until)) return null;
  const headerToken = c.req.header("x-quiet-override")?.trim() || null;
  const cookieToken = readCookie(c, QUIET_OVERRIDE_COOKIE);
  if (
    verifyQuietOverrideToken(headerToken, quiet.quiet_override_code, secret) ||
    verifyQuietOverrideToken(cookieToken, quiet.quiet_override_code, secret)
  ) {
    return null;
  }
  const nowMs = Date.now();
  const endMs = Date.parse(quiet.quiet_until!);
  const retryAfter = Math.max(1, Math.ceil((endMs - nowMs) / 1000));
  const msg = quiet.quiet_message?.trim() || DEFAULT_QUIET_MESSAGE;
  c.header("Retry-After", String(retryAfter));
  c.header("Cache-Control", "no-store, no-cache, must-revalidate, private");
  return c.json(
    {
      error: msg,
      code: "SERVER_QUIET_MODE",
      quiet_until: quiet.quiet_until,
      quiet_message: msg,
      server_time: new Date(nowMs).toISOString(),
    },
    503,
  );
}

function hasCustomRequestHeader(c: Context): boolean {
  return c.req.header("x-requested-with") === "StockShocks";
}

async function readSafeJson(
  c: Context,
  allowEmpty = false,
  maxBytes = MAX_JSON_BYTES,
): Promise<
  | { ok: true; data: unknown }
  | { ok: false; status: 400 | 413 | 415; error: string }
> {
  const contentLength = Number(c.req.header("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return { ok: false, status: 413, error: "Request payload too large." };
  }

  const rawText = await c.req.text();
  if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
    return { ok: false, status: 413, error: "Request payload too large." };
  }

  if (!rawText.trim()) {
    return allowEmpty
      ? { ok: true, data: {} }
      : { ok: false, status: 400, error: "JSON request body is required." };
  }

  const ct = c.req.header("content-type")?.toLowerCase() ?? "";
  if (ct && !ct.includes("application/json")) {
    return {
      ok: false,
      status: 415,
      error: "Content-Type must be application/json.",
    };
  }

  try {
    return { ok: true, data: JSON.parse(rawText) as unknown };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON request body." };
  }
}

function computeParticipantEtag(
  team: TeamDoc,
  marketVer: number,
  broadcastTag = "0",
): string {
  const nameTag = computeEtag(team.name).slice(3, -1);
  return `W/"m-${marketVer}-${team.id}-${team.state_ver ?? 0}-${roundCurrency(team.cash_balance)}-${roundCurrency(team.starting_fund)}-${nameTag}-${broadcastTag}"`;
}

function computeAdminOverviewEtag(
  admin: AdminDoc,
  adminVer: number,
  allowTeamDelete: boolean,
): string {
  const userTag = computeEtag(admin.username).slice(3, -1);
  return `W/"a-${adminVer}-${admin.id}-${admin.role}-${allowTeamDelete ? 1 : 0}-${userTag}"`;
}

function respondCachedJson(c: Context, etag: string, json: string): Response {
  const ifNoneMatch = c.req.header("if-none-match");
  c.header("ETag", etag);
  if (ifNoneMatch && ifNoneMatch.trim() === etag) {
    return c.body(null, 304);
  }
  c.header("Content-Type", "application/json; charset=utf-8");
  return c.body(json, 200);
}

function setBoundedCache<K, V>(
  map: Map<K, V>,
  key: K,
  value: V,
  maxEntries: number,
): void {
  if (map.has(key)) {
    map.delete(key);
  } else if (map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

function isTransientPgError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = String((err as { code?: unknown }).code ?? "");
  if (
    code === "53300" ||
    code === "57P01" ||
    code === "57P02" ||
    code === "57P03" ||
    code === "08001" ||
    code === "08006" ||
    code === "ETIMEDOUT" ||
    code === "ECONNREFUSED" ||
    code === "ENOTFOUND" ||
    code === "ECONNRESET"
  ) {
    return true;
  }
  const message = String(
    (err as { message?: unknown }).message ?? "",
  ).toLowerCase();
  return (
    message.includes("connection terminated") ||
    message.includes("timeout exceeded when trying to connect") ||
    message.includes("remaining connection slots are reserved") ||
    message.includes("sorry, too many clients already") ||
    message.includes("max clients reached") ||
    message.includes("server_login_retry") ||
    message.includes("db_termination")
  );
}

export function createVercelApp(options: VercelAppOptions = {}) {
  let cachedStore: StockShocksStore | undefined = options.store;
  let initializationPromise: Promise<void> | undefined;

  const participantCache = new Map<
    number,
    {
      etag: string;
      payload: Awaited<ReturnType<StockShocksStore["getParticipantState"]>>;
    }
  >();
  const adminOverviewCache = new Map<
    string,
    { etag: string; payload: Record<string, unknown> }
  >();
  let publicMarketCache: {
    expiresAt: number;
    staleUntil: number;
    marketState: Awaited<ReturnType<StockShocksStore["getMarketState"]>>;
  } | null = null;
  const hotRateLimits = new Map<string, { hits: number; resetAt: number }>();
  const checkHotMemoryLimit = (
    key: string,
    maxRequests: number,
    windowSeconds: number,
  ): { allowed: boolean; retryAfterSeconds: number } => {
    const now = Math.floor(Date.now() / 1000);
    const existing = hotRateLimits.get(key);
    if (!existing || existing.resetAt <= now) {
      if (hotRateLimits.size >= 2000) {
        const oldest = hotRateLimits.keys().next().value;
        if (oldest !== undefined) hotRateLimits.delete(oldest);
      }
      hotRateLimits.set(key, { hits: 1, resetAt: now + windowSeconds });
      return { allowed: true, retryAfterSeconds: 0 };
    }
    existing.hits += 1;
    if (existing.hits > maxRequests) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, existing.resetAt - now),
      };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  };
  const invalidateMarketCaches = () => {
    publicMarketCache = null;
    participantCache.clear();
    adminOverviewCache.clear();
  };

  const resolveStore = (): StockShocksStore => {
    if (!cachedStore) {
      if (!options.getStore) {
        throw new Error("StockShocksStore is not configured.");
      }
      cachedStore = options.getStore();
    }

    return cachedStore;
  };

  const ensureStoreInitialized = (): Promise<void> => {
    if (!initializationPromise) {
      const store = resolveStore();

      initializationPromise = Promise.resolve()
        .then(() => store.ensureInitialized())
        .catch((error: unknown) => {
          // Allow another request to retry if initialization fails.
          initializationPromise = undefined;
          throw error;
        });
    }

    return initializationPromise;
  };
  const app = new Hono<{ Variables: Variables }>();

  const getSecret = () =>
    resolveSessionSecret(options.sessionSecret ?? process.env.SESSION_SECRET);
  const getSuperAdminPass = () =>
    (options.superAdminPassword ?? process.env.SUPER_ADMIN_PASSWORD)?.trim() ||
    "";
  const isTeamDeleteAllowed = () =>
    options.allowTeamDelete !== undefined
      ? options.allowTeamDelete
      : parseBooleanEnv(process.env.ALLOW_TEAM_DELETE);

  const getAllowedOrigins = (): Set<string> | null => {
    const raw = process.env.CORS_ORIGINS ?? process.env.ALLOWED_ORIGINS ?? "";
    const entries = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    return entries.length > 0 ? new Set(entries) : null;
  };

  const applySecurityHeaders = (c: Context) => {
    c.header("X-Content-Type-Options", "nosniff");
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
    c.header(
      "Permissions-Policy",
      "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
    c.header(
      "Content-Security-Policy",
      "default-src 'none'; frame-ancestors 'none'",
    );
    c.header("Cache-Control", "no-store, no-cache, must-revalidate, private");
    c.header("Pragma", "no-cache");
    if (isSecureRequest(c)) {
      c.header(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
      );
    }
  };

  app.use("*", async (c, next) => {
    // Enforce explicit CORS allowlist when CORS_ORIGINS or ALLOWED_ORIGINS is configured;
    // otherwise reflect Origin for standalone preview/dev compatibility.
    const allowedOrigins = getAllowedOrigins();
    const origin = c.req.header("origin");
    if (origin) {
      if (!allowedOrigins || allowedOrigins.has(origin)) {
        c.header("Access-Control-Allow-Origin", origin);
        c.header("Access-Control-Allow-Credentials", "true");
      }
      c.header("Vary", "Origin");
    } else if (!allowedOrigins) {
      c.header("Access-Control-Allow-Origin", "*");
    }
    c.header(
      "Access-Control-Allow-Methods",
      "GET, POST, PATCH, DELETE, OPTIONS",
    );
    c.header(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, If-None-Match, X-Requested-With, X-Quiet-Override",
    );
    c.header("Access-Control-Expose-Headers", "ETag, Retry-After");
    c.header("Access-Control-Max-Age", "600");

    if (c.req.method === "OPTIONS") {
      applySecurityHeaders(c);
      return c.body(null, 204);
    }

    const isHealthPath =
      c.req.path === "/" ||
      c.req.path === "/api/health" ||
      c.req.path === "/favicon.ico";
    if (!isHealthPath) {
      await ensureStoreInitialized();
    }

    try {
      await next();
    } finally {
      applySecurityHeaders(c);
    }
  });

  app.onError(async (err, c) => {
    applySecurityHeaders(c);
    if (isMissingTableError(err)) {
      initializationPromise = undefined;
      invalidateMarketCaches();
      try {
        await ensureStoreInitialized();
      } catch (recoveryErr) {
        console.error("Failed to recover Vercel DB schema:", recoveryErr);
      }
      return c.json(
        {
          error:
            "Database schema was missing and has been recreated. Please retry your request.",
        },
        503,
      );
    }
    if (isTransientPgError(err)) {
      return c.json(
        {
          error:
            "Database temporarily unavailable. Please retry in a moment.",
        },
        503,
      );
    }
    console.error("Unhandled Vercel API error:", err);
    return c.json({ error: "Internal server error." }, 500);
  });

  app.notFound((c) => c.json({ error: "Endpoint not found." }, 404));

  app.get("/", (c) => {
    return c.json({
      ok: true,
      app: "Stock Shocks",
      event: "ACE",
      service: "stock-shocks-api",
      platform: "vercel-hono-supabase",
      endpoints: {
        health: "/api/health",
        public_market: "/api/market/public",
        auth: "/api/auth/login",
        admin: "/api/admin/status",
      },
    });
  });

  app.get("/api/health", (c) => {
    return c.json({
      ok: true,
      app: "Stock Shocks",
      event: "ACE",
      service: "stock-shocks-api",
      platform: "vercel-hono-supabase",
    });
  });

  app.get("/favicon.ico", (c) => c.body(null, 204));

  app.post("/api/quiet/override", async (c) => {
    const ip = getClientIp(c);
    const limit = await resolveStore().checkRateLimit(
      `quiet:override:${ip}`,
      6,
      60,
    );
    if (!limit.allowed) {
      c.header("Retry-After", String(limit.retryAfterSeconds));
      return c.json(
        { error: "Too many override attempts. Please wait a minute." },
        429,
      );
    }

    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = quietOverrideSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json({ error: "Enter a valid override code." }, 400);
    }

    const marketState = await resolveStore().getMarketState();
    const nowIso = new Date().toISOString();
    if (
      !isQuietModeActive(marketState.quiet_until) ||
      !marketState.quiet_override_code
    ) {
      clearSessionCookie(c, QUIET_OVERRIDE_COOKIE);
      return c.json({
        ok: true,
        active: false,
        quiet_until: null,
        server_time: nowIso,
      });
    }

    const submitted = normalizeQuietCode(parsed.data.code);
    const expected = normalizeQuietCode(marketState.quiet_override_code);
    if (!submitted || !expected || !timingSafeEqualStrings(submitted, expected)) {
      return c.json(
        { error: "Invalid override code. Check the admin portal." },
        403,
      );
    }

    const overrideToken = signQuietOverrideToken(
      marketState.quiet_override_code,
      getSecret(),
    );
    const remainingSec = Math.max(
      60,
      Math.ceil((Date.parse(marketState.quiet_until!) - Date.now()) / 1000) + 60,
    );
    setSessionCookie(c, QUIET_OVERRIDE_COOKIE, overrideToken, remainingSec);
    return c.json({
      ok: true,
      active: true,
      override_token: overrideToken,
      quiet_until: marketState.quiet_until,
      server_time: nowIso,
    });
  });

  app.get("/api/market/public", async (c) => {
    const store = resolveStore();
    const nowMs = Date.now();
    let marketState: Awaited<ReturnType<StockShocksStore["getMarketState"]>> | null =
      null;
    if (publicMarketCache && nowMs < publicMarketCache.expiresAt) {
      const candidate = publicMarketCache.marketState;
      const timerExpired = isRoundTimerExpired(
        candidate.status,
        candidate.round_ends_at,
      );
      const quietEnded =
        Boolean(candidate.quiet_until) &&
        !isQuietModeActive(candidate.quiet_until);
      const broadcastEnded =
        Boolean(candidate.broadcast_until) &&
        !isBroadcastActive(
          candidate.broadcast_message,
          candidate.broadcast_until,
          nowMs,
        );
      if (!timerExpired && !quietEnded && !broadcastEnded) {
        marketState = candidate;
      }
    }

    if (!marketState) {
      try {
        marketState = await store.getMarketState();
        if (isRoundTimerExpired(marketState.status, marketState.round_ends_at)) {
          const closed = await store.finalizeExpiredRoundIfNeeded();
          if (closed) {
            invalidateMarketCaches();
          }
          marketState = await store.getMarketState();
        }
        const refreshedNow = Date.now();
        publicMarketCache = {
          expiresAt: refreshedNow + 4_000,
          staleUntil: refreshedNow + 30_000,
          marketState,
        };
      } catch (err) {
        if (
          publicMarketCache &&
          Date.now() <= publicMarketCache.staleUntil &&
          isTransientPgError(err)
        ) {
          marketState = publicMarketCache.marketState;
        } else {
          throw err;
        }
      }
    }

    const quietResp = maybeBuildQuietModeResponse(c, marketState, getSecret());
    if (quietResp) return quietResp;
    const closesAt =
      marketState.status === "OPEN" ? marketState.round_ends_at ?? null : null;
    const broadcast = buildClientBroadcast(marketState, nowMs);
    const etag = computeEtag(
      `${marketState.status}|${marketState.announcement}|${closesAt ?? ""}|${broadcast?.id ?? ""}|${marketState.updated_at}`,
    );
    const ifNoneMatch = c.req.header("if-none-match");
    c.header("ETag", etag);
    if (ifNoneMatch && ifNoneMatch.trim() === etag) {
      return c.body(null, 304);
    }
    const nowIso = new Date().toISOString();
    return c.json({
      server_time: nowIso,
      market_state: {
        status: marketState.status,
        announcement: marketState.announcement,
        market_closes_at: closesAt,
        broadcast,
      },
    });
  });

  app.post("/api/auth/login", async (c) => {
    const store = resolveStore();
    let syncVersions = await store.getSyncVersions();
    const quietResp = maybeBuildQuietModeResponse(c, syncVersions, getSecret());
    if (quietResp) return quietResp;

    const ip = getClientIp(c);
    const [ipLimit, bodyRes] = await Promise.all([
      store.checkRateLimit(`login:ip:${ip}`, 15, 60),
      readSafeJson(c),
    ]);
    if (!ipLimit.allowed) {
      c.header("Retry-After", String(ipLimit.retryAfterSeconds));
      return c.json(
        { error: "Too many login attempts. Please wait briefly." },
        429,
      );
    }

    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = loginSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json({ error: "Enter a valid Team ID and password." }, 400);
    }

    const teamCode = parsed.data.team_code.toUpperCase();
    const [codeLimit, team] = await Promise.all([
      store.checkRateLimit(`login:code:${teamCode}`, 8, 60),
      store.getTeamByCode(teamCode),
    ]);
    if (!codeLimit.allowed) {
      c.header("Retry-After", String(codeLimit.retryAfterSeconds));
      return c.json(
        { error: "Too many login attempts for this Team ID." },
        429,
      );
    }

    if (!team) {
      await verifyDummyPassword(parsed.data.password);
      return c.json({ error: "Invalid Team ID or password." }, 401);
    }

    const ok = await verifyPassword(parsed.data.password, team.password_hash);
    if (!ok) {
      return c.json({ error: "Invalid Team ID or password." }, 401);
    }

    const sessionId = generateSessionId();
    await store.setTeamSession(team.id, sessionId);

    const token = signSessionToken(
      { sub: team.id, kind: "TEAM", sid: sessionId },
      getSecret(),
    );
    if (
      isRoundTimerExpired(
        syncVersions.market_status ?? "CLOSED",
        syncVersions.round_ends_at,
      )
    ) {
      const closed = await store.finalizeExpiredRoundIfNeeded();
      if (closed) {
        invalidateMarketCaches();
        syncVersions = await store.getSyncVersions();
      }
    }
    const refreshedTeam = { ...team, active_session_id: sessionId };
    const state = await store.getParticipantState(
      refreshedTeam,
      syncVersions.market_ver,
    );
    const etag = computeParticipantEtag(
      refreshedTeam,
      syncVersions.market_ver,
      state.market_state.broadcast?.id ?? "0",
    );
    setBoundedCache(participantCache, team.id, { etag, payload: state }, 300);

    setSessionCookie(c, TEAM_SESSION_COOKIE, token);
    c.header("ETag", etag);
    return c.json({ token, ...state, server_time: new Date().toISOString() });
  });

  app.get("/api/auth/session", async (c) => {
    const store = resolveStore();
    const token = readCookie(c, TEAM_SESSION_COOKIE);
    if (!token) {
      const ms = await store.getMarketState();
      const quietResp = maybeBuildQuietModeResponse(c, ms, getSecret());
      if (quietResp) return quietResp;
      return c.json(
        { error: "Authentication required.", code: "UNAUTHENTICATED" },
        401,
      );
    }

    const payload = verifySessionToken(token, getSecret());
    if (!payload || payload.kind !== "TEAM") {
      clearSessionCookie(c, TEAM_SESSION_COOKIE);
      const ms = await store.getMarketState();
      const quietResp = maybeBuildQuietModeResponse(c, ms, getSecret());
      if (quietResp) return quietResp;
      return c.json(
        { error: "Invalid or expired session token.", code: "INVALID_TOKEN" },
        401,
      );
    }

    const row = await store.getTeamWithSyncVersion(payload.sub);
    if (!row) {
      clearSessionCookie(c, TEAM_SESSION_COOKIE);
      const ms = await store.getMarketState();
      const quietResp = maybeBuildQuietModeResponse(c, ms, getSecret());
      if (quietResp) return quietResp;
      return c.json(
        { error: "Team account unavailable.", code: "UNAUTHENTICATED" },
        401,
      );
    }
    const quietResp = maybeBuildQuietModeResponse(c, row, getSecret());
    if (quietResp) return quietResp;
    const { team, market_ver } = row;

    if (
      !team.active_session_id ||
      !timingSafeEqualStrings(team.active_session_id, payload.sid)
    ) {
      clearSessionCookie(c, TEAM_SESSION_COOKIE);
      return c.json(
        {
          error:
            "Your team signed in on another device or your credentials were reset.",
          code: "SESSION_SUPERSEDED",
        },
        401,
      );
    }

    let activeRow = row;
    if (isRoundTimerExpired(row.market_status, row.round_ends_at)) {
      const closed = await store.finalizeExpiredRoundIfNeeded();
      if (closed) {
        participantCache.clear();
        adminOverviewCache.clear();
        const reloaded = await store.getTeamWithSyncVersion(payload.sub);
        if (reloaded) activeRow = reloaded;
      }
    }

    const broadcastTag = isBroadcastActive(
      activeRow.broadcast_message,
      activeRow.broadcast_until,
    )
      ? activeRow.broadcast_id || "1"
      : "0";
    const etag = computeParticipantEtag(
      activeRow.team,
      activeRow.market_ver,
      broadcastTag,
    );
    const cached = participantCache.get(activeRow.team.id);
    const nowIso = new Date().toISOString();
    let state: Awaited<ReturnType<StockShocksStore["getParticipantState"]>>;
    if (cached && cached.etag === etag) {
      state = cached.payload;
    } else {
      state = await store.getParticipantState(
        activeRow.team,
        activeRow.market_ver,
      );
      setBoundedCache(
        participantCache,
        activeRow.team.id,
        { etag, payload: state },
        300,
      );
    }
    c.header("ETag", etag);
    return c.json({ token, ...state, server_time: nowIso });
  });

  app.post("/api/auth/logout", async (c) => {
    const bearer = extractBearerToken(c);
    const cookieToken = hasCustomRequestHeader(c)
      ? readCookie(c, TEAM_SESSION_COOKIE)
      : null;
    const token = bearer ?? cookieToken;
    if (token) {
      const payload = verifySessionToken(token, getSecret());
      if (payload?.kind === "TEAM") {
        await resolveStore().setTeamSession(payload.sub, null, payload.sid);
      }
    }
    clearSessionCookie(c, TEAM_SESSION_COOKIE);
    return c.json({ ok: true });
  });

  const requireTeamAuth = async (
    c: Context<{ Variables: Variables }>,
    next: () => Promise<void>,
  ) => {
    const token = extractBearerToken(c);
    if (!token) {
      return c.json(
        { error: "Authentication required.", code: "UNAUTHENTICATED" },
        401,
      );
    }
    const payload = verifySessionToken(token, getSecret());
    if (!payload || payload.kind !== "TEAM") {
      return c.json(
        { error: "Invalid or expired session token.", code: "INVALID_TOKEN" },
        401,
      );
    }
    const row = await resolveStore().getTeamWithSyncVersion(payload.sub);
    if (!row) {
      return c.json(
        { error: "Team account unavailable.", code: "UNAUTHENTICATED" },
        401,
      );
    }
    const quietResp = maybeBuildQuietModeResponse(c, row, getSecret());
    if (quietResp) return quietResp;
    const { team, market_ver } = row;
    if (
      !team.active_session_id ||
      !timingSafeEqualStrings(team.active_session_id, payload.sid)
    ) {
      return c.json(
        {
          error:
            "Your team signed in on another device or your credentials were reset.",
          code: "SESSION_SUPERSEDED",
        },
        401,
      );
    }
    c.set("team", team);
    c.set("marketVer", market_ver);
    c.set("marketStatus", row.market_status);
    c.set("roundEndsAt", row.round_ends_at);
    c.set(
      "broadcastTag",
      isBroadcastActive(row.broadcast_message, row.broadcast_until)
        ? row.broadcast_id || "1"
        : "0",
    );
    await next();
  };

  app.get("/api/market/state", requireTeamAuth, async (c) => {
    const store = resolveStore();
    let team = c.get("team")!;
    let marketVer = c.get("marketVer") ?? 1;
    const marketStatus = c.get("marketStatus") ?? "CLOSED";
    const roundEndsAt = c.get("roundEndsAt") ?? null;
    let broadcastTag = c.get("broadcastTag") ?? "0";

    if (isRoundTimerExpired(marketStatus, roundEndsAt)) {
      const closed = await store.finalizeExpiredRoundIfNeeded();
      if (closed) {
        participantCache.clear();
        adminOverviewCache.clear();
        const reloaded = await store.getTeamWithSyncVersion(team.id);
        if (reloaded) {
          team = reloaded.team;
          marketVer = reloaded.market_ver;
          broadcastTag = isBroadcastActive(
            reloaded.broadcast_message,
            reloaded.broadcast_until,
          )
            ? reloaded.broadcast_id || "1"
            : "0";
        }
      }
    }

    const etag = computeParticipantEtag(team, marketVer, broadcastTag);
    const ifNoneMatch = c.req.header("if-none-match");
    if (ifNoneMatch && ifNoneMatch.trim() === etag) {
      c.header("ETag", etag);
      return c.body(null, 304);
    }

    const nowIso = new Date().toISOString();
    const cached = participantCache.get(team.id);
    if (cached && cached.etag === etag) {
      return respondCachedJson(
        c,
        etag,
        JSON.stringify({ ...cached.payload, server_time: nowIso }),
      );
    }

    const state = await store.getParticipantState(team, marketVer);
    setBoundedCache(participantCache, team.id, { etag, payload: state }, 300);
    return respondCachedJson(
      c,
      etag,
      JSON.stringify({ ...state, server_time: nowIso }),
    );
  });

  app.post("/api/trade", requireTeamAuth, async (c) => {
    const team = c.get("team")!;
    const marketVer = c.get("marketVer") ?? 1;
    const ip = getClientIp(c);

    // Memory rate limit on hot trade endpoint avoids 2 DB reads + 2 writes per trade
    const teamLimit = checkHotMemoryLimit(`trade:team:${team.id}`, 30, 60);
    const ipLimit = checkHotMemoryLimit(`trade:ip:${ip}`, 60, 60);

    if (!teamLimit.allowed || !ipLimit.allowed) {
      const retry = Math.max(
        teamLimit.retryAfterSeconds,
        ipLimit.retryAfterSeconds,
      );
      c.header("Retry-After", String(retry));
      return c.json(
        { error: "Trade rate limit exceeded. Slow down briefly." },
        429,
      );
    }

    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = tradeSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Invalid trade order." },
        400,
      );
    }

    const store = resolveStore();
    const result = await store.executeTrade({
      teamId: team.id,
      companyId: parsed.data.company_id,
      side: parsed.data.side,
      shares: parsed.data.shares,
    });

    if (!result.ok) {
      if (result.expired) {
        invalidateMarketCaches();
        return c.json(
          { error: result.error, code: "MARKET_CLOSED" },
          result.status,
        );
      }
      if (result.status === 409 && /closed|paused/i.test(result.error)) {
        return c.json(
          { error: result.error, code: "MARKET_CLOSED" },
          result.status,
        );
      }
      return c.json({ error: result.error }, result.status);
    }

    adminOverviewCache.clear();
    const state = await store.getParticipantState(result.updatedTeam, marketVer);
    const etag = computeParticipantEtag(
      result.updatedTeam,
      marketVer,
      state.market_state.broadcast?.id ?? "0",
    );
    setBoundedCache(participantCache, team.id, { etag, payload: state }, 300);

    c.header("ETag", etag);
    return c.json({
      trade_executed: result.trade_executed,
      ...state,
      server_time: new Date().toISOString(),
    });
  });

  app.get("/api/admin/status", async (c) => {
    const hasEnvSuperPass = getSuperAdminPass().length > 0;
    const bootstrapLocked = await resolveStore().isBootstrapLocked();
    return c.json({
      needs_bootstrap: !hasEnvSuperPass && !bootstrapLocked,
      allow_team_delete: isTeamDeleteAllowed(),
    });
  });

  app.post("/api/admin/bootstrap", async (c) => {
    const ip = getClientIp(c);
    const limit = await resolveStore().checkRateLimit(
      `admin:bootstrap:${ip}`,
      10,
      60,
    );
    if (!limit.allowed) {
      return c.json({ error: "Too many bootstrap attempts." }, 429);
    }

    if (getSuperAdminPass().length > 0) {
      return c.json(
        {
          error:
            "Super Admin password is managed via environment configuration.",
        },
        403,
      );
    }

    const bootstrapLocked = await resolveStore().isBootstrapLocked();
    if (bootstrapLocked) {
      return c.json(
        { error: "Super Admin account has already been initialized." },
        403,
      );
    }

    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = adminBootstrapSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid admin credentials.",
        },
        400,
      );
    }

    const username = parsed.data.username.toLowerCase();
    const passwordHash = await hashPassword(parsed.data.password);
    const sessionId = generateSessionId();

    const created = await resolveStore().createAdmin({
      username,
      password_hash: passwordHash,
      role: "SUPER_ADMIN",
      active_session_id: sessionId,
    });

    if (!created.ok) {
      return c.json(
        { error: "Super Admin account has already been initialized." },
        403,
      );
    }

    const token = signSessionToken(
      {
        sub: created.admin.id,
        kind: "ADMIN",
        role: "SUPER_ADMIN",
        sid: sessionId,
      },
      getSecret(),
    );

    setSessionCookie(c, ADMIN_SESSION_COOKIE, token);
    return c.json(
      {
        token,
        admin: {
          id: created.admin.id,
          username: created.admin.username,
          role: created.admin.role,
        },
      },
      201,
    );
  });

  app.post("/api/admin/login", async (c) => {
    const ip = getClientIp(c);
    const [limit, bodyRes] = await Promise.all([
      resolveStore().checkRateLimit(`admin:login:${ip}`, 10, 60),
      readSafeJson(c),
    ]);
    if (!limit.allowed) {
      c.header("Retry-After", String(limit.retryAfterSeconds));
      return c.json(
        { error: "Too many admin login attempts. Please wait." },
        429,
      );
    }

    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = adminLoginSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json({ error: "Enter a valid username and password." }, 400);
    }

    const username = parsed.data.username.toLowerCase();
    const envPass = getSuperAdminPass();
    let admin = await resolveStore().getAdminByUsername(username);

    if (envPass.length > 0 && admin?.role === "SUPER_ADMIN") {
      if (!timingSafeEqualStrings(parsed.data.password, envPass)) {
        return c.json({ error: "Invalid admin credentials." }, 401);
      }
      const sessionId = generateSessionId();
      await resolveStore().setAdminSession(admin.id, sessionId);
      const token = signSessionToken(
        { sub: admin.id, kind: "ADMIN", role: admin.role, sid: sessionId },
        getSecret(),
      );
      setSessionCookie(c, ADMIN_SESSION_COOKIE, token);
      return c.json({
        token,
        admin: { id: admin.id, username: admin.username, role: admin.role },
      });
    }

    if (envPass.length > 0 && !admin && username === "admin") {
      const passwordMatches = timingSafeEqualStrings(parsed.data.password, envPass);
      const bootstrapLocked = await resolveStore().isBootstrapLocked();
      if (!passwordMatches || bootstrapLocked) {
        return c.json({ error: "Invalid admin credentials." }, 401);
      }
      const sessionId = generateSessionId();
      const created = await resolveStore().createAdmin({
        username: "admin",
        password_hash: await hashPassword(envPass),
        role: "SUPER_ADMIN",
        active_session_id: sessionId,
      });
      if (!created.ok) {
        const raced = await resolveStore().getAdminByUsername("admin");
        if (!raced || raced.role !== "SUPER_ADMIN") {
          return c.json({ error: "Invalid admin credentials." }, 401);
        }
        await resolveStore().setAdminSession(raced.id, sessionId);
        admin = raced;
      } else {
        admin = created.admin;
      }
      const token = signSessionToken(
        { sub: admin.id, kind: "ADMIN", role: admin.role, sid: sessionId },
        getSecret(),
      );
      setSessionCookie(c, ADMIN_SESSION_COOKIE, token);
      return c.json({
        token,
        admin: { id: admin.id, username: admin.username, role: admin.role },
      });
    }

    if (!admin) {
      await verifyDummyPassword(parsed.data.password);
      return c.json({ error: "Invalid admin credentials." }, 401);
    }

    const valid = await verifyPassword(
      parsed.data.password,
      admin.password_hash,
    );
    if (!valid) {
      return c.json({ error: "Invalid admin credentials." }, 401);
    }

    const sessionId = generateSessionId();
    await resolveStore().setAdminSession(admin.id, sessionId);

    const token = signSessionToken(
      { sub: admin.id, kind: "ADMIN", role: admin.role, sid: sessionId },
      getSecret(),
    );

    setSessionCookie(c, ADMIN_SESSION_COOKIE, token);
    return c.json({
      token,
      admin: { id: admin.id, username: admin.username, role: admin.role },
    });
  });

  app.get("/api/admin/session", async (c) => {
    const token = readCookie(c, ADMIN_SESSION_COOKIE);
    if (!token) {
      return c.json(
        { error: "Admin authentication required.", code: "UNAUTHENTICATED" },
        401,
      );
    }

    const payload = verifySessionToken(token, getSecret());
    if (!payload || payload.kind !== "ADMIN") {
      clearSessionCookie(c, ADMIN_SESSION_COOKIE);
      return c.json(
        { error: "Invalid or expired admin session.", code: "INVALID_TOKEN" },
        401,
      );
    }

    const admin = await resolveStore().getAdminById(payload.sub);
    if (!admin) {
      clearSessionCookie(c, ADMIN_SESSION_COOKIE);
      return c.json(
        { error: "Admin account unavailable.", code: "UNAUTHENTICATED" },
        401,
      );
    }

    if (
      !admin.active_session_id ||
      !timingSafeEqualStrings(admin.active_session_id, payload.sid)
    ) {
      clearSessionCookie(c, ADMIN_SESSION_COOKIE);
      return c.json(
        {
          error: "Admin session signed in on another device or expired.",
          code: "SESSION_SUPERSEDED",
        },
        401,
      );
    }

    return c.json({
      token,
      admin: { id: admin.id, username: admin.username, role: admin.role },
    });
  });

  app.post("/api/admin/logout", async (c) => {
    const bearer = extractBearerToken(c);
    const cookieToken = hasCustomRequestHeader(c)
      ? readCookie(c, ADMIN_SESSION_COOKIE)
      : null;
    const token = bearer ?? cookieToken;
    if (token) {
      const payload = verifySessionToken(token, getSecret());
      if (payload?.kind === "ADMIN") {
        await resolveStore().setAdminSession(payload.sub, null, payload.sid);
      }
    }
    clearSessionCookie(c, ADMIN_SESSION_COOKIE);
    return c.json({ ok: true });
  });

  const requireAdminAuth =
    (requiredRole?: "SUPER_ADMIN") =>
    async (c: Context<{ Variables: Variables }>, next: () => Promise<void>) => {
      const token = extractBearerToken(c);
      if (!token) {
        return c.json(
          { error: "Admin authentication required.", code: "UNAUTHENTICATED" },
          401,
        );
      }
      const payload = verifySessionToken(token, getSecret());
      if (!payload || payload.kind !== "ADMIN") {
        return c.json(
          { error: "Invalid or expired admin token.", code: "INVALID_TOKEN" },
          401,
        );
      }

      const row = await resolveStore().getAdminWithSyncVersion(payload.sub);
      if (!row) {
        return c.json(
          { error: "Admin account unavailable.", code: "UNAUTHENTICATED" },
          401,
        );
      }
      const { admin, admin_ver } = row;
      if (
        !admin.active_session_id ||
        !timingSafeEqualStrings(admin.active_session_id, payload.sid)
      ) {
        return c.json(
          {
            error: "Admin session signed in on another device or expired.",
            code: "SESSION_SUPERSEDED",
          },
          401,
        );
      }
      if (requiredRole === "SUPER_ADMIN" && admin.role !== "SUPER_ADMIN") {
        return c.json(
          { error: "Super Admin privileges required for this action." },
          403,
        );
      }

      c.set("admin", admin);
      c.set("adminVer", admin_ver);
      c.set("marketStatus", row.market_status);
      c.set("roundEndsAt", row.round_ends_at);
      await next();
    };

  app.get("/api/admin/overview", requireAdminAuth(), async (c) => {
    const store = resolveStore();
    let admin = c.get("admin")!;
    let adminVer = c.get("adminVer") ?? 1;
    const marketStatus = c.get("marketStatus") ?? "CLOSED";
    const roundEndsAt = c.get("roundEndsAt") ?? null;

    if (isRoundTimerExpired(marketStatus, roundEndsAt)) {
      const closed = await store.finalizeExpiredRoundIfNeeded();
      if (closed) {
        participantCache.clear();
        adminOverviewCache.clear();
        const reloaded = await store.getAdminWithSyncVersion(admin.id);
        if (reloaded) {
          admin = reloaded.admin;
          adminVer = reloaded.admin_ver;
        }
      }
    }

    const allowTeamDelete = isTeamDeleteAllowed();
    const etag = computeAdminOverviewEtag(admin, adminVer, allowTeamDelete);
    const ifNoneMatch = c.req.header("if-none-match");
    if (ifNoneMatch && ifNoneMatch.trim() === etag) {
      c.header("ETag", etag);
      return c.body(null, 304);
    }

    const cacheKey = `${admin.id}:${admin.role}:${admin.username}:${allowTeamDelete ? 1 : 0}`;
    const nowIso = new Date().toISOString();
    const cached = adminOverviewCache.get(cacheKey);
    if (cached && cached.etag === etag) {
      const ms = cached.payload.market_state as Record<string, unknown>;
      const quietActive = isQuietModeActive(
        typeof ms.quiet_until === "string" ? ms.quiet_until : null,
      );
      const broadcastActive = isBroadcastActive(
        typeof ms.broadcast_message === "string" ? ms.broadcast_message : "",
        typeof ms.broadcast_until === "string" ? ms.broadcast_until : null,
      );
      const fresh = {
        ...cached.payload,
        server_time: nowIso,
        market_state: {
          ...ms,
          quiet_until: quietActive ? ms.quiet_until : null,
          quiet_message: quietActive ? ms.quiet_message : "",
          quiet_override_code: quietActive ? ms.quiet_override_code : null,
          broadcast_id: broadcastActive ? ms.broadcast_id ?? null : null,
          broadcast_message: broadcastActive ? ms.broadcast_message ?? "" : "",
          broadcast_until: broadcastActive ? ms.broadcast_until ?? null : null,
          server_time: nowIso,
        },
      };
      return respondCachedJson(c, etag, JSON.stringify(fresh));
    }

    const overview = await store.getAdminOverview(admin, allowTeamDelete);
    setBoundedCache(
      adminOverviewCache,
      cacheKey,
      { etag, payload: overview },
      40,
    );
    return respondCachedJson(
      c,
      etag,
      JSON.stringify({ ...overview, server_time: nowIso }),
    );
  });

  app.post("/api/admin/timer", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = timerUpdateSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Invalid timer request." },
        400,
      );
    }
    const res = await resolveStore().updateTimer(parsed.data);
    if (!res.ok) {
      return c.json({ error: res.error }, res.status);
    }
    invalidateMarketCaches();
    return c.json({
      ok: true,
      status: res.status,
      round_ends_at: res.round_ends_at,
      server_time: new Date().toISOString(),
    });
  });

  app.post("/api/admin/quiet-mode", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = quietModeAdminSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid quiet mode settings.",
        },
        400,
      );
    }
    const res = await resolveStore().updateQuietMode(parsed.data);
    if (!res.ok) {
      return c.json({ error: res.error }, res.status);
    }
    invalidateMarketCaches();
    return c.json({
      ok: true,
      active: res.active,
      quiet_until: res.quiet_until,
      quiet_message: res.quiet_message,
      quiet_override_code: res.quiet_override_code,
      server_time: new Date().toISOString(),
    });
  });

  app.post("/api/admin/broadcast", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = broadcastAdminSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid broadcast settings.",
        },
        400,
      );
    }
    const res = await resolveStore().updateBroadcast(parsed.data);
    if (!res.ok) {
      return c.json({ error: res.error }, res.status);
    }
    invalidateMarketCaches();
    return c.json({
      ok: true,
      active: res.active,
      broadcast_id: res.broadcast_id,
      broadcast_message: res.broadcast_message,
      broadcast_until: res.broadcast_until,
      server_time: new Date().toISOString(),
    });
  });

  app.post("/api/admin/rounds", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c, true);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = createRoundSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid round configuration.",
        },
        400,
      );
    }

    const created = await resolveStore().createRound({
      title: parsed.data.title,
      preset_name: parsed.data.preset_name,
      announcement: parsed.data.announcement,
      prices: parsed.data.prices,
      open_immediately: Boolean(parsed.data.open_immediately),
      duration_seconds: parsed.data.duration_seconds,
    });
    invalidateMarketCaches();

    return c.json(created, 201);
  });

  app.post("/api/admin/rounds/reset", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c, true);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = resetRoundsSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid reset configuration.",
        },
        400,
      );
    }

    const result = await resolveStore().resetToRoundOne({
      reset_portfolios: parsed.data.reset_portfolios !== false,
      open_immediately: Boolean(parsed.data.open_immediately),
      prices: parsed.data.prices,
      duration_seconds: parsed.data.duration_seconds,
    });
    invalidateMarketCaches();

    return c.json(result);
  });

  app.post("/api/admin/rounds/:id/activate", requireAdminAuth(), async (c) => {
    const roundId = Number(c.req.param("id"));
    if (!Number.isInteger(roundId) || roundId <= 0) {
      return c.json({ error: "Invalid round ID." }, 400);
    }

    const bodyRes = await readSafeJson(c, true);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }

    const parsed = activateRoundSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ??
            "Invalid round activation options.",
        },
        400,
      );
    }

    const res = await resolveStore().activateRound(
      roundId,
      Boolean(parsed.data.open_immediately),
      parsed.data.duration_seconds,
    );
    if (!res.ok) {
      return c.json({ error: "Round not found." }, 404);
    }
    invalidateMarketCaches();

    return c.json({
      round: res.round,
      market_status: res.market_status,
      round_ends_at: res.round_ends_at,
    });
  });

  app.post("/api/admin/market", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = marketUpdateSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Invalid market state." },
        400,
      );
    }

    const res = await resolveStore().setMarketStatus(
      parsed.data.status,
      parsed.data.announcement,
      parsed.data.duration_seconds,
    );
    if (res.changed !== false) {
      invalidateMarketCaches();
    }
    return c.json({
      ok: true,
      status: parsed.data.status,
      round_ends_at: res.round_ends_at,
    });
  });

  app.post("/api/admin/prices/bulk", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = bulkPricesSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json({ error: "Invalid price map." }, 400);
    }

    const res = await resolveStore().applyBulkPrices(parsed.data);
    if (res?.changed !== false) {
      invalidateMarketCaches();
    }
    return c.json({ ok: true });
  });

  app.post("/api/admin/presets", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = presetCreateSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Invalid preset." },
        400,
      );
    }

    const res = await resolveStore().upsertPreset({
      name: parsed.data.name,
      description: parsed.data.description ?? "",
      prices: parsed.data.prices,
    });
    if (res?.changed !== false) {
      adminOverviewCache.clear();
    }
    return c.json({ ok: true }, 201);
  });

  app.patch("/api/admin/presets/:id", requireAdminAuth(), async (c) => {
    const id = Number(c.req.param("id"));
    if (!Number.isInteger(id) || id <= 0) {
      return c.json({ error: "Invalid preset ID." }, 400);
    }
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = presetUpdateSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Invalid preset update." },
        400,
      );
    }
    if (
      parsed.data.name === undefined &&
      parsed.data.description === undefined &&
      parsed.data.prices === undefined
    ) {
      return c.json({ error: "Provide at least one field to update." }, 400);
    }
    const res = await resolveStore().updatePreset(id, parsed.data);
    if (!res.ok) {
      if (res.reason === "DUPLICATE") {
        return c.json(
          { error: `Preset "${parsed.data.name ?? ""}" already exists.` },
          409,
        );
      }
      return c.json({ error: "Preset not found." }, 404);
    }
    if (res.changed !== false) {
      adminOverviewCache.clear();
    }
    return c.json({ ok: true });
  });

  app.delete(
    "/api/admin/presets/:id",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid preset ID." }, 400);
      }
      await resolveStore().deletePreset(id);
      adminOverviewCache.clear();
      return c.json({ ok: true });
    },
  );

  app.post(
    "/api/admin/companies/bulk",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const bodyRes = await readSafeJson(c, false, 256_000);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = companyBulkImportSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        const issue = parsed.error.issues[0];
        const field = issue?.path?.length ? `${issue.path.join(".")}: ` : "";
        return c.json(
          { error: `${field}${issue?.message ?? "Invalid company batch."}` },
          400,
        );
      }
      const res = await resolveStore().bulkImportCompanies({
        companies: parsed.data.companies,
        update_existing: parsed.data.update_existing,
      });
      if (res.created > 0 || res.updated > 0) {
        invalidateMarketCaches();
      }
      return c.json({ ok: true, ...res }, 201);
    },
  );

  app.post(
    "/api/admin/companies",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = companyCreateSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          {
            error:
              parsed.error.issues[0]?.message ?? "Invalid company details.",
          },
          400,
        );
      }

      const ticker = parsed.data.ticker.toUpperCase();
      const res = await resolveStore().createCompany({
        ticker,
        name: parsed.data.name,
        sector: parsed.data.sector,
        current_price: roundCurrency(parsed.data.current_price),
      });

      if (!res.ok) {
        return c.json({ error: `Ticker "${ticker}" already exists.` }, 409);
      }

      invalidateMarketCaches();
      return c.json({ ok: true }, 201);
    },
  );

  app.patch(
    "/api/admin/companies/:id",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid company ID." }, 400);
      }
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = companyUpdateSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          {
            error: parsed.error.issues[0]?.message ?? "Invalid update payload.",
          },
          400,
        );
      }

      const res = await resolveStore().updateCompany(id, parsed.data);
      if (!res.ok) {
        if (res.reason === "DUPLICATE") {
          const dupTicker = parsed.data.ticker?.toUpperCase() ?? "";
          return c.json({ error: `Ticker "${dupTicker}" already exists.` }, 409);
        }
        return c.json({ error: "Company not found." }, 404);
      }
      if (res.changed !== false) {
        invalidateMarketCaches();
      }
      return c.json({ ok: true });
    },
  );

  app.delete(
    "/api/admin/companies/:id",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid company ID." }, 400);
      }
      const delRes = await resolveStore().deleteCompany(id);
      if (!delRes.deleted) {
        return c.json({ error: "Company not found." }, 404);
      }
      invalidateMarketCaches();
      return c.json({ ok: true });
    },
  );

  app.post("/api/admin/teams", requireAdminAuth("SUPER_ADMIN"), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = createTeamSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Invalid team details." },
        400,
      );
    }

    const code = parsed.data.team_code.toUpperCase();
    const fund = roundCurrency(parsed.data.starting_fund ?? 10000);
    const passwordHash = await hashPassword(parsed.data.password);

    const res = await resolveStore().createTeam({
      team_code: code,
      name: parsed.data.name,
      password_hash: passwordHash,
      starting_fund: fund,
    });

    if (!res.ok) {
      return c.json({ error: `Team ID "${code}" already exists.` }, 409);
    }

    adminOverviewCache.clear();
    return c.json({ ok: true, team_code: code }, 201);
  });

  app.patch(
    "/api/admin/teams/:id/funds",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid team ID." }, 400);
      }
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = updateFundsSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json({ error: "Invalid fund amounts." }, 400);
      }

      const fundRes = await resolveStore().updateTeamFunds(
        id,
        roundCurrency(parsed.data.cash_balance),
        parsed.data.starting_fund !== undefined
          ? roundCurrency(parsed.data.starting_fund)
          : undefined,
      );
      if (!fundRes.ok) {
        return c.json({ error: "Team not found." }, 404);
      }
      if (fundRes.changed !== false) {
        participantCache.delete(id);
        adminOverviewCache.clear();
      }
      return c.json({ ok: true });
    },
  );

  app.post(
    "/api/admin/teams/global-fund",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = globalFundSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json({ error: "Invalid starting fund." }, 400);
      }

      await resolveStore().updateGlobalStartingFund(
        roundCurrency(parsed.data.starting_fund),
        Boolean(parsed.data.reset_cash_to_starting),
      );
      invalidateMarketCaches();
      return c.json({ ok: true });
    },
  );

  app.post(
    "/api/admin/teams/bulk",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const admin = c.get("admin")!;
      const store = resolveStore();
      const limit = await store.checkRateLimit(
        `bulk:teams:${admin.id}`,
        20,
        60,
      );
      if (!limit.allowed) {
        c.header("Retry-After", String(limit.retryAfterSeconds));
        return c.json(
          { error: "Too many bulk creation requests. Please wait briefly." },
          429,
        );
      }
      const bodyRes = await readSafeJson(c, false, 256_000);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = bulkCreateTeamsSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        const issue = parsed.error.issues[0];
        const field = issue?.path?.length ? `${issue.path.join(".")}: ` : "";
        return c.json(
          { error: `${field}${issue?.message ?? "Invalid bulk team request."}` },
          400,
        );
      }

      const passwordByCode = new Map<string, string>();
      const prepared = await mapWithConcurrency(
        parsed.data.teams,
        4,
        async (item) => {
          const code = item.team_code.trim().toUpperCase();
          const password =
            item.password ??
            parsed.data.default_password ??
            generateReadablePassword(parsed.data.password_length);
          if (!passwordByCode.has(code)) {
            passwordByCode.set(code, password);
          }
          const password_hash = await hashPassword(password);
          return {
            team_code: code,
            name: item.name.trim(),
            starting_fund: roundCurrency(item.starting_fund ?? 10000),
            password_hash,
          };
        },
      );

      const res = await store.bulkCreateTeams({
        teams: prepared,
        skip_duplicates: parsed.data.skip_duplicates,
      });
      if (!res.ok) {
        return c.json(
          { error: `Team ID "${res.duplicateCode}" already exists.` },
          409,
        );
      }

      if (res.created.length > 0) {
        adminOverviewCache.clear();
      }

      return c.json(
        {
          ok: true,
          created: res.created.map((t) => ({
            ...t,
            password: passwordByCode.get(t.team_code) ?? "",
          })),
          skipped: res.skipped,
        },
        201,
      );
    },
  );

  app.post(
    "/api/admin/teams/bulk-funds",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = bulkFundsSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          {
            error:
              parsed.error.issues[0]?.message ??
              "Invalid bulk fund adjustment.",
          },
          400,
        );
      }
      if (
        !parsed.data.all &&
        (!parsed.data.team_ids || parsed.data.team_ids.length === 0)
      ) {
        return c.json(
          { error: "Select at least one team or set all: true." },
          400,
        );
      }
      const res = await resolveStore().bulkAdjustTeamFunds({
        team_ids: parsed.data.team_ids,
        all: parsed.data.all,
        mode: parsed.data.mode,
        amount: roundCurrency(parsed.data.amount),
        also_update_starting: parsed.data.also_update_starting,
      });
      if (parsed.data.all) participantCache.clear();
      else for (const id of res.updatedIds) participantCache.delete(id);
      if (res.updated > 0) adminOverviewCache.clear();
      return c.json({ ok: true, updated: res.updated });
    },
  );

  app.post("/api/admin/teams/bulk-logout", requireAdminAuth(), async (c) => {
    const bodyRes = await readSafeJson(c);
    if (!bodyRes.ok) {
      return c.json({ error: bodyRes.error }, bodyRes.status);
    }
    const parsed = bulkLogoutSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid bulk logout payload.",
        },
        400,
      );
    }
    if (
      !parsed.data.all &&
      (!parsed.data.team_ids || parsed.data.team_ids.length === 0)
    ) {
      return c.json(
        { error: "Select at least one team or set all: true." },
        400,
      );
    }
    const res = await resolveStore().bulkLogoutTeams({
      team_ids: parsed.data.team_ids,
      all: parsed.data.all,
    });
    if (parsed.data.all) participantCache.clear();
    else for (const id of res.updatedIds) participantCache.delete(id);
    if (res.logged_out > 0) adminOverviewCache.clear();
    return c.json({ ok: true, logged_out: res.logged_out });
  });

  app.post(
    "/api/admin/teams/bulk-reset-passwords",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const admin = c.get("admin")!;
      const store = resolveStore();
      const limit = await store.checkRateLimit(
        `bulk:reset:${admin.id}`,
        20,
        60,
      );
      if (!limit.allowed) {
        c.header("Retry-After", String(limit.retryAfterSeconds));
        return c.json(
          { error: "Too many bulk password resets. Please wait briefly." },
          429,
        );
      }
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = bulkResetPasswordsSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          {
            error:
              parsed.error.issues[0]?.message ??
              "Invalid bulk password reset payload.",
          },
          400,
        );
      }
      const found = await store.getTeamsByIds(parsed.data.team_ids);
      const pwById = new Map<number, string>();
      const updates = await mapWithConcurrency(found, 4, async (t) => {
        const password = generateReadablePassword(parsed.data.password_length);
        pwById.set(t.id, password);
        return { id: t.id, password_hash: await hashPassword(password) };
      });
      const res = await store.bulkResetTeamPasswords(updates);
      for (const t of res.reset) participantCache.delete(t.id);
      if (res.reset.length > 0) adminOverviewCache.clear();
      return c.json({
        ok: true,
        reset: res.reset.map((t) => ({
          ...t,
          password: pwById.get(t.id) ?? "",
        })),
      });
    },
  );

  app.get("/api/admin/trades", requireAdminAuth(), async (c) => {
    const rawQuery: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(c.req.query())) {
      rawQuery[k] = v === "" ? undefined : v;
    }
    const parsed = adminTradesQuerySchema.safeParse(rawQuery);
    if (!parsed.success) {
      return c.json(
        {
          error:
            parsed.error.issues[0]?.message ?? "Invalid trade filter parameters.",
        },
        400,
      );
    }
    const result = await resolveStore().listAdminTrades({
      limit: parsed.data.limit ?? 50,
      offset: parsed.data.offset ?? 0,
      round_number: parsed.data.round_number,
      round_id: parsed.data.round_id,
      side: parsed.data.side,
      company_id: parsed.data.company_id,
      min_value: parsed.data.min_value,
      search: parsed.data.search || undefined,
    });
    return c.json(result);
  });

  app.get("/api/admin/trades/export", requireAdminAuth(), async (c) => {
    const admin = c.get("admin")!;
    const store = resolveStore();
    const limit = await store.checkRateLimit(
      `trades:export:${admin.id}`,
      15,
      60,
    );
    if (!limit.allowed) {
      c.header("Retry-After", String(limit.retryAfterSeconds));
      return c.json(
        { error: "Too many trade exports. Please wait briefly." },
        429,
      );
    }
    const res = await store.exportAllTrades(50_000);
    return c.json({
      exported_at: new Date().toISOString(),
      total: res.trades.length,
      truncated: res.truncated,
      trades: res.trades,
    });
  });

  app.post(
    "/api/admin/teams/:id/reset-password",
    requireAdminAuth(),
    async (c) => {
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid team ID." }, 400);
      }
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = resetPasswordSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          { error: "Password must be at least 6 characters." },
          400,
        );
      }

      const resetRes = await resolveStore().resetTeamPassword(
        id,
        await hashPassword(parsed.data.new_password),
      );
      if (!resetRes.ok) {
        return c.json({ error: "Team not found." }, 404);
      }
      participantCache.delete(id);
      adminOverviewCache.clear();
      return c.json({ ok: true });
    },
  );

  app.delete(
    "/api/admin/teams/:id",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      if (!isTeamDeleteAllowed()) {
        return c.json(
          {
            error:
              "Team deletion is disabled by default. Set ALLOW_TEAM_DELETE=true in backend environment to unlock.",
          },
          403,
        );
      }
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid team ID." }, 400);
      }
      const delRes = await resolveStore().deleteTeam(id);
      if (!delRes.deleted) {
        return c.json({ error: "Team not found." }, 404);
      }
      participantCache.delete(id);
      adminOverviewCache.clear();
      return c.json({ ok: true });
    },
  );

  app.post(
    "/api/admin/teams/bulk-delete",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      if (!isTeamDeleteAllowed()) {
        return c.json(
          {
            error:
              "Team deletion is disabled by default. Set ALLOW_TEAM_DELETE=true in backend environment to unlock.",
          },
          403,
        );
      }
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = bulkDeleteTeamsSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          {
            error:
              parsed.error.issues[0]?.message ?? "Invalid bulk delete payload.",
          },
          400,
        );
      }
      const res = await resolveStore().bulkDeleteTeams({
        team_ids: parsed.data.team_ids,
        all: parsed.data.all,
      });
      if (parsed.data.all) participantCache.clear();
      else for (const id of res.deletedIds) participantCache.delete(id);
      if (res.deleted > 0) adminOverviewCache.clear();
      return c.json({ ok: true, deleted: res.deleted });
    },
  );

  app.post(
    "/api/admin/moderators",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const bodyRes = await readSafeJson(c);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }
      const parsed = createModeratorSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        return c.json(
          {
            error:
              parsed.error.issues[0]?.message ?? "Invalid moderator input.",
          },
          400,
        );
      }

      const username = parsed.data.username.toLowerCase();
      const res = await resolveStore().createAdmin({
        username,
        password_hash: await hashPassword(parsed.data.password),
        role: "MODERATOR",
        active_session_id: null,
      });

      if (!res.ok) {
        return c.json({ error: `Username "${username}" already exists.` }, 409);
      }

      adminOverviewCache.clear();
      return c.json({ ok: true }, 201);
    },
  );

  app.delete(
    "/api/admin/moderators/:id",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const caller = c.get("admin")!;
      const id = Number(c.req.param("id"));
      if (!Number.isInteger(id) || id <= 0) {
        return c.json({ error: "Invalid moderator ID." }, 400);
      }
      if (id === caller.id) {
        return c.json(
          { error: "Cannot delete your own active Super Admin account." },
          400,
        );
      }
      await resolveStore().deleteModerator(id);
      adminOverviewCache.clear();
      return c.json({ ok: true });
    },
  );

  // ── Cross-backend portable snapshot export / import (SUPER_ADMIN only) ─────
  app.get(
    "/api/admin/migrate/export",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const admin = c.get("admin")!;
      const store = resolveStore();
      const limit = await store.checkRateLimit(
        `migrate:export:${admin.id}`,
        10,
        60,
      );
      if (!limit.allowed) {
        c.header("Retry-After", String(limit.retryAfterSeconds));
        return c.json(
          { error: "Too many snapshot exports. Please wait briefly." },
          429,
        );
      }
      const snapshot = await store.exportSnapshot();
      const stamp = snapshot.exported_at.replace(/[:.]/g, "-");
      c.header(
        "Content-Disposition",
        `attachment; filename="stock-shocks-snapshot-${stamp}.json"`,
      );
      return c.json(snapshot);
    },
  );

  app.post(
    "/api/admin/migrate/import",
    requireAdminAuth("SUPER_ADMIN"),
    async (c) => {
      const admin = c.get("admin")!;
      const store = resolveStore();
      const limit = await store.checkRateLimit(
        `migrate:import:${admin.id}`,
        5,
        60,
      );
      if (!limit.allowed) {
        c.header("Retry-After", String(limit.retryAfterSeconds));
        return c.json(
          { error: "Too many snapshot imports. Please wait briefly." },
          429,
        );
      }

      const bodyRes = await readSafeJson(c, false, MAX_MIGRATION_IMPORT_BYTES);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }

      const { migrationImportRequestSchema, validateSnapshotIntegrity } =
        await import("./lib/migration.js");
      const parsed = migrationImportRequestSchema.safeParse(bodyRes.data);
      if (!parsed.success) {
        const issue = parsed.error.issues[0];
        const fieldPath = issue?.path?.length
          ? `${issue.path.join(".")}: `
          : "";
        return c.json(
          {
            error: `${fieldPath}${issue?.message ?? "Invalid migration snapshot."}`,
          },
          400,
        );
      }

      const { dry_run, snapshot } = parsed.data;
      const integrity = validateSnapshotIntegrity(snapshot);
      if (!integrity.ok) {
        return c.json({ error: integrity.error }, 400);
      }

      const { summary } = await store.importSnapshot(snapshot, {
        dryRun: dry_run,
      });

      if (dry_run) {
        return c.json({
          ok: true,
          dry_run: true,
          target_platform: "vercel-hono-supabase",
          summary,
          warnings: [],
        });
      }

      participantCache.clear();
      adminOverviewCache.clear();
      clearSessionCookie(c, ADMIN_SESSION_COOKIE);

      return c.json({
        ok: true,
        dry_run: false,
        target_platform: "vercel-hono-supabase",
        requires_relogin: true,
        summary,
        warnings: [],
      });
    },
  );

  return app;
}
