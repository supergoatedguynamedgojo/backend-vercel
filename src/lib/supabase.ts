import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg, { type Pool, type PoolConfig } from 'pg';
import { attachDatabasePool } from '@vercel/functions';
import { addDbTiming, nowMs } from './timing.js';

const { Pool: PgPool } = pg;

export interface PgQueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number | null;
}

export interface PgQueryClient {
  query<T = Record<string, unknown>>(text: string, params?: unknown[]): Promise<PgQueryResult<T>>;
  exec?(sql: string): Promise<void>;
}

export interface PgExecutor {
  query<T = Record<string, unknown>>(text: string, params?: unknown[]): Promise<PgQueryResult<T>>;
  withTransaction<T>(fn: (tx: PgQueryClient) => Promise<T>): Promise<T>;
  exec(sql: string): Promise<void>;
}

export interface SupabasePoolConfig {
  connectionString: string;
  poolMax: number;
  idleTimeoutMs: number;
  connectionTimeoutMs: number;
  statementTimeoutMs: number;
  ssl: boolean;
  sslRejectUnauthorized: boolean;
}

const SUPABASE_URL_ENV_KEYS = [
  'SUPABASE_DB_URL',
  'DATABASE_URL',
  'POSTGRES_URL',
  'SUPABASE_POSTGRES_URL',
] as const;

let localEnvLoaded = false;
let cachedPool: Pool | null = null;
let cachedExecutor: PgExecutor | null = null;

function cleanEnv(value: string | undefined): string | undefined {
  if (!value) return undefined;
  let trimmed = value.replace(/^\uFEFF/, '').trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith('`') && trimmed.endsWith('`')))
  ) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  return trimmed || undefined;
}

function parseOptionalBool(value: string | undefined): boolean | undefined {
  const cleaned = cleanEnv(value)?.toLowerCase();
  if (!cleaned) return undefined;
  if (cleaned === 'true' || cleaned === '1' || cleaned === 'yes' || cleaned === 'on') return true;
  if (cleaned === 'false' || cleaned === '0' || cleaned === 'no' || cleaned === 'off') return false;
  return undefined;
}

function parseIntEnv(
  value: string | undefined,
  fallback: number,
  min = 1,
  max = 60_000
): number {
  const cleaned = cleanEnv(value);
  if (!cleaned) return fallback;
  const parsed = Number(cleaned);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

/**
 * Pure `.env` parser using zero external dependencies. Supports:
 * - optional `export ` prefix
 * - single-quoted, double-quoted, and unquoted values
 * - multiline quoted values
 */
export function parseEnvFileContent(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  const src = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  let i = 0;
  const len = src.length;

  while (i < len) {
    while (i < len && (src[i] === ' ' || src[i] === '\t' || src[i] === '\n')) i++;
    if (i >= len) break;

    if (src[i] === '#') {
      while (i < len && src[i] !== '\n') i++;
      continue;
    }

    if (src.startsWith('export ', i) || src.startsWith('export\t', i)) {
      i += 6;
      while (i < len && (src[i] === ' ' || src[i] === '\t')) i++;
    }

    const keyStart = i;
    while (i < len && src[i] !== '=' && src[i] !== '\n') i++;
    if (i >= len || src[i] === '\n') {
      i++;
      continue;
    }
    const key = src.slice(keyStart, i).trim();
    i++;

    if (!key || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      while (i < len && src[i] !== '\n') i++;
      continue;
    }

    while (i < len && (src[i] === ' ' || src[i] === '\t')) i++;

    let value = '';
    if (i < len && (src[i] === "'" || src[i] === '"')) {
      const quote = src[i];
      i++;
      if (quote === "'") {
        const valStart = i;
        while (i < len && src[i] !== "'") i++;
        value = src.slice(valStart, i);
        if (i < len && src[i] === "'") i++;
      } else {
        let buf = '';
        while (i < len && src[i] !== '"') {
          if (src[i] === '\\' && i + 1 < len) {
            const next = src[i + 1];
            if (next === '"' || next === '\\') {
              buf += next;
              i += 2;
              continue;
            }
            buf += '\\' + next;
            i += 2;
            continue;
          }
          buf += src[i];
          i++;
        }
        value = buf;
        if (i < len && src[i] === '"') i++;
      }
      while (i < len && src[i] !== '\n') i++;
    } else {
      const valStart = i;
      while (i < len && src[i] !== '\n') i++;
      const rawLine = src.slice(valStart, i).trim();
      const commentIdx = rawLine.search(/\s+#/);
      value = commentIdx >= 0 ? rawLine.slice(0, commentIdx).trim() : rawLine;
    }

    result[key] = value;
  }

  return result;
}

/**
 * Loads `.env.local` and `.env` in local development without overriding variables
 * already defined in `process.env` (shell exports and Vercel runtime env always win).
 * Precedence: existing `process.env` > `.env.local` > `.env` (cwd first, then parent dir).
 */
export function loadLocalEnvFiles(options?: { force?: boolean; cwd?: string }): void {
  if (localEnvLoaded && !options?.force) return;
  if (process.env.VERCEL === '1' && !options?.force) {
    localEnvLoaded = true;
    return;
  }
  localEnvLoaded = true;

  const baseDir = options?.cwd ?? process.cwd();
  const modulePkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  const candidates = [
    path.resolve(baseDir, '.env.local'),
    path.resolve(baseDir, '.env'),
    ...(options?.cwd
      ? []
      : [
          path.resolve(baseDir, 'backend-vercel', '.env.local'),
          path.resolve(baseDir, 'backend-vercel', '.env'),
          path.resolve(modulePkgDir, '.env.local'),
          path.resolve(modulePkgDir, '.env'),
        ]),
    path.resolve(baseDir, '..', '.env.local'),
    path.resolve(baseDir, '..', '.env'),
  ];

  const seen = new Set<string>();
  for (const filePath of candidates) {
    if (seen.has(filePath) || !fs.existsSync(filePath)) continue;
    seen.add(filePath);
    try {
      const parsed = parseEnvFileContent(fs.readFileSync(filePath, 'utf8'));
      for (const [k, v] of Object.entries(parsed)) {
        if (process.env[k] === undefined || process.env[k] === '') {
          process.env[k] = v;
        }
      }
    } catch {
      // Ignore unreadable local env files
    }
  }
}

export function redactConnectionString(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) parsed.password = '***';
    if (parsed.username) parsed.username = '***';
    return parsed.toString();
  } catch {
    return '[invalid-postgres-url]';
  }
}

function stripSslModeParam(rawUrl: string): { cleanUrl: string; urlSslMode?: string } {
  const parsed = new URL(rawUrl);
  const urlSslMode = parsed.searchParams.get('sslmode')?.toLowerCase();
  if (urlSslMode) {
    parsed.searchParams.delete('sslmode');
  }
  return { cleanUrl: parsed.toString(), urlSslMode };
}

function isRemoteManagedPgHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower.endsWith('.supabase.co') ||
    lower.endsWith('.supabase.com') ||
    lower.endsWith('.neon.tech') ||
    lower.endsWith('.render.com') ||
    lower.endsWith('.rds.amazonaws.com') ||
    lower.endsWith('.vercel-storage.com')
  );
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]';
}

export function resolveSupabaseConfig(
  env: Record<string, string | undefined> = process.env
): SupabasePoolConfig {
  let sourceKey: string | undefined;
  let rawUrl: string | undefined;
  for (const key of SUPABASE_URL_ENV_KEYS) {
    const candidate = cleanEnv(env[key]);
    if (candidate) {
      sourceKey = key;
      rawUrl = candidate;
      break;
    }
  }

  if (!rawUrl || !sourceKey) {
    throw new Error(
      'Supabase PostgreSQL connection string is not configured. Set SUPABASE_DB_URL ' +
        '(or DATABASE_URL) using your Supabase Transaction Pooler URI (port 6543) in ' +
        'backend-vercel/.env.local or Vercel Project Settings -> Environment Variables.'
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new Error(
      `${sourceKey} is not a valid PostgreSQL connection URI. Expected postgresql://user:pass@host:6543/postgres`
    );
  }

  if (parsedUrl.protocol !== 'postgres:' && parsedUrl.protocol !== 'postgresql:') {
    if (parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'https:') {
      throw new Error(
        `${sourceKey} must use postgres:// or postgresql:// scheme (found ${parsedUrl.protocol}// — ` +
          `that is the Supabase Project HTTPS URL, not a PostgreSQL connection string). ` +
          `In Supabase Dashboard, go to Connect -> Connection String -> Transaction pooler (port 6543) ` +
          `and copy the postgresql://postgres.<project-ref>:[YOUR-PASSWORD]@aws-0-<region>.pooler.supabase.com:6543/postgres URI.`
      );
    }
    throw new Error(
      `${sourceKey} must use postgres:// or postgresql:// scheme (found ${parsedUrl.protocol}).`
    );
  }

  if (!parsedUrl.hostname) {
    throw new Error(`${sourceKey} is missing a database hostname (${redactConnectionString(rawUrl)}).`);
  }

  if (
    rawUrl.includes('[YOUR-PASSWORD]') ||
    parsedUrl.password === '[YOUR-PASSWORD]' ||
    parsedUrl.password === '%5BYOUR-PASSWORD%5D'
  ) {
    throw new Error(
      `${sourceKey} still contains the [YOUR-PASSWORD] placeholder. Replace it with your Supabase database password ` +
        `(URL-encoded if it contains special characters like @, #, ?, /, or %).`
    );
  }

  const { cleanUrl, urlSslMode } = stripSslModeParam(rawUrl);
  const explicitSsl =
    parseOptionalBool(env.SUPABASE_SSL) ?? parseOptionalBool(env.DATABASE_SSL);
  const explicitRejectUnauthorized =
    parseOptionalBool(env.SUPABASE_SSL_REJECT_UNAUTHORIZED) ??
    parseOptionalBool(env.DATABASE_SSL_REJECT_UNAUTHORIZED);

  const sslFromUrl =
    urlSslMode === 'disable'
      ? false
      : urlSslMode === 'require' || urlSslMode === 'verify-ca' || urlSslMode === 'verify-full'
      ? true
      : undefined;

  const defaultSsl = isLoopbackHost(parsedUrl.hostname)
    ? false
    : isRemoteManagedPgHost(parsedUrl.hostname);

  const ssl = explicitSsl ?? sslFromUrl ?? defaultSsl;
  const sslRejectUnauthorized =
    explicitRejectUnauthorized ?? (urlSslMode === 'verify-full');

  return {
    connectionString: cleanUrl,
    poolMax: parseIntEnv(env.SUPABASE_POOL_MAX ?? env.PG_POOL_MAX, 3, 1, 25),
    idleTimeoutMs: parseIntEnv(env.SUPABASE_IDLE_TIMEOUT_MS, 10_000, 500, 60_000),
    connectionTimeoutMs: parseIntEnv(env.SUPABASE_CONNECT_TIMEOUT_MS, 5_000, 500, 30_000),
    statementTimeoutMs: parseIntEnv(env.SUPABASE_STATEMENT_TIMEOUT_MS, 8_000, 500, 30_000),
    ssl,
    sslRejectUnauthorized,
  };
}

export function buildPgPoolConfig(config: SupabasePoolConfig): PoolConfig {
  return {
    connectionString: config.connectionString,
    max: config.poolMax,
    idleTimeoutMillis: config.idleTimeoutMs,
    connectionTimeoutMillis: config.connectionTimeoutMs,
    allowExitOnIdle: process.env.VERCEL === '1',
    // Keep timeout client-side only: Supavisor Transaction Mode (port 6543) rejects
    // `statement_timeout` when `pg` sends it in the PostgreSQL StartupMessage packet.
    query_timeout: config.statementTimeoutMs + 2000,
    keepAlive: true,
    keepAliveInitialDelayMillis: 10_000,
    application_name: 'stock-shocks-vercel-supabase',
    // Supavisor transaction mode & serverless lambdas work cleanly without forced SSL CA unless requested
    ssl: config.ssl ? { rejectUnauthorized: config.sslRejectUnauthorized } : undefined,
  };
}

export function createPgExecutor(pool: Pool): PgExecutor {
  return {
    async query<T = Record<string, unknown>>(
      text: string,
      params?: unknown[]
    ): Promise<PgQueryResult<T>> {
      const t0 = nowMs();
      try {
        const res = await pool.query(text, params);
        return {
          rows: (res.rows ?? []) as T[],
          rowCount: res.rowCount ?? null,
        };
      } finally {
        addDbTiming(nowMs() - t0);
      }
    },
    async withTransaction<T>(fn: (tx: PgQueryClient) => Promise<T>): Promise<T> {
      const t0 = nowMs();
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const txClient: PgQueryClient = {
          async query<R = Record<string, unknown>>(text: string, params?: unknown[]) {
            const res = await client.query(text, params);
            return {
              rows: (res.rows ?? []) as R[],
              rowCount: res.rowCount ?? null,
            };
          },
          async exec(sql: string): Promise<void> {
            await client.query(sql);
          },
        };
        const out = await fn(txClient);
        await client.query('COMMIT');
        return out;
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
        addDbTiming(nowMs() - t0);
      }
    },
    async exec(sql: string): Promise<void> {
      const t0 = nowMs();
      try {
        await pool.query(sql);
      } finally {
        addDbTiming(nowMs() - t0);
      }
    },
  };
}

export function createPgliteExecutor(db: {
  query: <T = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ) => Promise<{ rows: T[]; affectedRows?: number }>;
  exec: (sql: string) => Promise<unknown>;
  transaction: <T>(
    fn: (tx: {
      query: <R = Record<string, unknown>>(
        sql: string,
        params?: unknown[]
      ) => Promise<{ rows: R[]; affectedRows?: number }>;
      exec?: (sql: string) => Promise<unknown>;
    }) => Promise<T>
  ) => Promise<T>;
}): PgExecutor {
  return {
    async query<T = Record<string, unknown>>(
      text: string,
      params?: unknown[]
    ): Promise<PgQueryResult<T>> {
      const t0 = nowMs();
      try {
        const res = await db.query<T>(text, params);
        return {
          rows: res.rows ?? [],
          rowCount: typeof res.affectedRows === 'number' ? res.affectedRows : res.rows.length,
        };
      } finally {
        addDbTiming(nowMs() - t0);
      }
    },
    async withTransaction<T>(fn: (tx: PgQueryClient) => Promise<T>): Promise<T> {
      const t0 = nowMs();
      try {
        return await db.transaction(async (tx) => {
          const txClient: PgQueryClient = {
            async query<R = Record<string, unknown>>(text: string, params?: unknown[]) {
              const res = await tx.query<R>(text, params);
              return {
                rows: res.rows ?? [],
                rowCount: typeof res.affectedRows === 'number' ? res.affectedRows : res.rows.length,
              };
            },
            ...(typeof tx.exec === 'function'
              ? {
                  async exec(sql: string): Promise<void> {
                    await tx.exec!(sql);
                  },
                }
              : {}),
          };
          return fn(txClient);
        });
      } finally {
        addDbTiming(nowMs() - t0);
      }
    },
    async exec(sql: string): Promise<void> {
      const t0 = nowMs();
      try {
        await db.exec(sql);
      } finally {
        addDbTiming(nowMs() - t0);
      }
    },
  };
}

export function getSupabasePool(): Pool {
  if (cachedPool) return cachedPool;
  loadLocalEnvFiles();
  const config = resolveSupabaseConfig();
  const pool = new PgPool(buildPgPoolConfig(config));
  attachDatabasePool(pool);
  pool.on('error', (err) => {
    console.error('Supabase pool background error:', err.message);
  });
  cachedPool = pool;
  return pool;
}

export function getSupabaseExecutor(): PgExecutor {
  if (cachedExecutor) return cachedExecutor;
  cachedExecutor = createPgExecutor(getSupabasePool());
  return cachedExecutor;
}

export async function closeSupabasePool(): Promise<void> {
  if (cachedPool) {
    const p = cachedPool;
    cachedPool = null;
    cachedExecutor = null;
    await p.end().catch(() => {});
  }
}
