import { z } from 'zod';

const HEX_RE = /^[0-9a-f]+$/i;

function isValidHex(value: string, minBytes: number, maxBytes: number): boolean {
  return (
    value.length >= minBytes * 2 &&
    value.length <= maxBytes * 2 &&
    value.length % 2 === 0 &&
    HEX_RE.test(value)
  );
}

export function isValidPasswordHash(value: string): boolean {
  if (typeof value !== 'string' || value.length > 320) return false;
  const parts = value.split('$');
  if (parts.length === 4 && parts[0] === 'pbkdf2_sha256') {
    const iters = Number(parts[1]);
    return (
      Number.isInteger(iters) &&
      iters >= 10000 &&
      iters <= 500000 &&
      isValidHex(parts[2], 8, 64) &&
      isValidHex(parts[3], 32, 32)
    );
  }
  if (parts.length === 6 && parts[0] === 'scrypt') {
    const n = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    return (
      Number.isInteger(n) &&
      Number.isInteger(r) &&
      Number.isInteger(p) &&
      n >= 4096 &&
      n <= 65536 &&
      (n & (n - 1)) === 0 &&
      r >= 1 &&
      r <= 16 &&
      p >= 1 &&
      p <= 4 &&
      isValidHex(parts[4], 8, 64) &&
      isValidHex(parts[5], 32, 32)
    );
  }
  return false;
}

const positiveInt = z.number().int().min(1).max(2_000_000_000);
const nonNegInt = z.number().int().min(0).max(2_000_000_000);
const finiteNonNeg = z.number().finite().min(0).max(1_000_000_000_000);
const finitePos = z.number().finite().positive().max(1_000_000_000_000);
const finiteMoney = z.number().finite().min(-1_000_000_000_000).max(1_000_000_000_000);
const timestampStr = z.string().trim().min(1).max(64);
const passwordHashSchema = z
  .string()
  .min(32)
  .max(320)
  .refine(isValidPasswordHash, 'Unsupported or malformed password hash format.');

export const migrationSourcePlatformSchema = z.enum([
  'cloudflare-workers-d1',
  'vercel-hono-supabase',
  'vercel-hono-firebase',
  'local-postgres-hono',
  'sqlite-direct',
  'postgres-direct',
]);

export type MigrationSourcePlatform = z.infer<typeof migrationSourcePlatformSchema>;

export const migrationSnapshotHoldingEntrySchema = z
  .object({
    company_id: positiveInt,
    ticker: z.string().trim().min(1).max(16),
    name: z.string().trim().min(1).max(120).optional(),
    sector: z.string().trim().min(1).max(80).optional(),
    shares: nonNegInt,
    avg_buy_price: finiteNonNeg.optional(),
    current_price: finiteNonNeg.optional(),
    price: finiteNonNeg.optional(),
    market_value: finiteNonNeg,
    cost_basis: finiteNonNeg.optional(),
    unrealized_pnl: finiteMoney.optional(),
    unrealized_pnl_pct: finiteMoney.optional(),
  })
  .strict();

export type MigrationSnapshotHoldingEntry = z.infer<typeof migrationSnapshotHoldingEntrySchema>;

export const migrationSnapshotSchema = z
  .object({
    schema_version: z.literal(1),
    exported_at: timestampStr,
    source_platform: migrationSourcePlatformSchema,
    market_state: z
      .object({
        status: z.enum(['OPEN', 'CLOSED']),
        active_round_id: positiveInt,
        announcement: z.string().max(500),
        round_ends_at: timestampStr.nullable().optional(),
        updated_at: timestampStr,
      })
      .strict(),
    admins: z
      .array(
        z
          .object({
            id: positiveInt,
            username: z.string().trim().min(2).max(64),
            password_hash: passwordHashSchema,
            role: z.enum(['SUPER_ADMIN', 'MODERATOR']),
            created_at: timestampStr,
          })
          .strict()
      )
      .max(200),
    teams: z
      .array(
        z
          .object({
            id: positiveInt,
            team_code: z.string().trim().min(1).max(32),
            name: z.string().trim().min(1).max(120),
            password_hash: passwordHashSchema,
            cash_balance: finiteNonNeg,
            starting_fund: finiteNonNeg,
            created_at: timestampStr,
          })
          .strict()
      )
      .max(2000),
    companies: z
      .array(
        z
          .object({
            id: positiveInt,
            ticker: z.string().trim().min(1).max(16),
            name: z.string().trim().min(1).max(120),
            sector: z.string().trim().min(1).max(80),
            current_price: finitePos,
            previous_price: finitePos,
            is_active: z.union([z.literal(0), z.literal(1)]),
            created_at: timestampStr,
          })
          .strict()
      )
      .max(500),
    price_presets: z
      .array(
        z
          .object({
            id: positiveInt,
            name: z.string().trim().min(1).max(120),
            description: z.string().max(400),
            prices: z.record(z.string().trim().min(1).max(16), finitePos),
            created_at: timestampStr,
          })
          .strict()
      )
      .max(500),
    rounds: z
      .array(
        z
          .object({
            id: positiveInt,
            round_number: positiveInt,
            title: z.string().trim().min(1).max(120),
            preset_name: z.string().max(120),
            announcement: z.string().max(500),
            status: z.enum(['PENDING', 'OPEN', 'CLOSED']),
            opened_at: timestampStr.nullable(),
            closed_at: timestampStr.nullable(),
            created_at: timestampStr,
          })
          .strict()
      )
      .min(1)
      .max(500),
    holdings: z
      .array(
        z
          .object({
            team_id: positiveInt,
            company_id: positiveInt,
            shares: nonNegInt,
            avg_buy_price: finiteNonNeg,
          })
          .strict()
      )
      .max(50_000),
    trades: z
      .array(
        z
          .object({
            id: positiveInt,
            team_id: positiveInt,
            company_id: positiveInt,
            round_id: positiveInt,
            ticker: z.string().trim().min(1).max(16).optional(),
            company_name: z.string().trim().min(1).max(120).optional(),
            side: z.enum(['BUY', 'SELL']),
            shares: positiveInt,
            price_at_trade: finitePos,
            total_amount: finitePos,
            realized_pnl: finiteMoney,
            created_at: timestampStr,
          })
          .strict()
      )
      .max(100_000),
    round_snapshots: z
      .array(
        z
          .object({
            id: positiveInt,
            round_id: positiveInt,
            team_id: positiveInt,
            cash_balance: finiteMoney,
            holdings_value: finiteMoney,
            total_equity: finiteMoney,
            realized_pnl: finiteMoney,
            unrealized_pnl: finiteMoney,
            total_pnl: finiteMoney,
            holdings: z.array(migrationSnapshotHoldingEntrySchema).max(500),
            captured_at: timestampStr,
          })
          .strict()
      )
      .max(50_000),
  })
  .strict();

export type MigrationSnapshot = z.infer<typeof migrationSnapshotSchema>;

export const migrationImportRequestSchema = z
  .object({
    dry_run: z.boolean().optional().default(false),
    snapshot: migrationSnapshotSchema,
  })
  .strict();

export interface MigrationSummary {
  admins: number;
  teams: number;
  companies: number;
  price_presets: number;
  rounds: number;
  holdings: number;
  trades: number;
  round_snapshots: number;
  total_team_cash: number;
  total_holding_shares: number;
  total_trade_volume: number;
  total_realized_pnl: number;
  password_hash_formats: {
    pbkdf2_sha256: number;
    scrypt: number;
  };
}

function round2(n: number): number {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

export function summarizeSnapshot(snapshot: MigrationSnapshot): MigrationSummary {
  let totalCash = 0;
  let totalShares = 0;
  let totalTradeVolume = 0;
  let totalRealizedPnl = 0;
  let pbkdf2Count = 0;
  let scryptCount = 0;

  for (const a of snapshot.admins) {
    if (a.password_hash.startsWith('scrypt$')) scryptCount += 1;
    else pbkdf2Count += 1;
  }
  for (const t of snapshot.teams) {
    totalCash = round2(totalCash + t.cash_balance);
    if (t.password_hash.startsWith('scrypt$')) scryptCount += 1;
    else pbkdf2Count += 1;
  }
  for (const h of snapshot.holdings) {
    totalShares += h.shares;
  }
  for (const tr of snapshot.trades) {
    totalTradeVolume = round2(totalTradeVolume + tr.total_amount);
    totalRealizedPnl = round2(totalRealizedPnl + tr.realized_pnl);
  }

  return {
    admins: snapshot.admins.length,
    teams: snapshot.teams.length,
    companies: snapshot.companies.length,
    price_presets: snapshot.price_presets.length,
    rounds: snapshot.rounds.length,
    holdings: snapshot.holdings.length,
    trades: snapshot.trades.length,
    round_snapshots: snapshot.round_snapshots.length,
    total_team_cash: totalCash,
    total_holding_shares: totalShares,
    total_trade_volume: totalTradeVolume,
    total_realized_pnl: totalRealizedPnl,
    password_hash_formats: {
      pbkdf2_sha256: pbkdf2Count,
      scrypt: scryptCount,
    },
  };
}

export function validateSnapshotIntegrity(
  snapshot: MigrationSnapshot
): { ok: true; summary: MigrationSummary } | { ok: false; error: string } {
  const adminIds = new Set<number>();
  const adminUsers = new Set<string>();
  let superAdminCount = 0;
  for (const a of snapshot.admins) {
    if (adminIds.has(a.id)) return { ok: false, error: `Duplicate admin id: ${a.id}` };
    adminIds.add(a.id);
    const uname = a.username.trim().toLowerCase();
    if (adminUsers.has(uname)) return { ok: false, error: `Duplicate admin username: ${a.username}` };
    adminUsers.add(uname);
    if (a.role === 'SUPER_ADMIN') superAdminCount += 1;
  }
  if (superAdminCount !== 1) {
    return {
      ok: false,
      error: `Snapshot must contain exactly 1 SUPER_ADMIN account (found ${superAdminCount}).`,
    };
  }

  const teamIds = new Set<number>();
  const teamCodes = new Set<string>();
  for (const t of snapshot.teams) {
    if (teamIds.has(t.id)) return { ok: false, error: `Duplicate team id: ${t.id}` };
    teamIds.add(t.id);
    const code = t.team_code.trim().toUpperCase();
    if (teamCodes.has(code)) return { ok: false, error: `Duplicate team_code: ${t.team_code}` };
    teamCodes.add(code);
  }

  const companyIds = new Set<number>();
  const tickers = new Set<string>();
  for (const c of snapshot.companies) {
    if (companyIds.has(c.id)) return { ok: false, error: `Duplicate company id: ${c.id}` };
    companyIds.add(c.id);
    const ticker = c.ticker.trim().toUpperCase();
    if (tickers.has(ticker)) return { ok: false, error: `Duplicate company ticker: ${c.ticker}` };
    tickers.add(ticker);
  }

  const presetIds = new Set<number>();
  const presetNames = new Set<string>();
  for (const p of snapshot.price_presets) {
    if (presetIds.has(p.id)) return { ok: false, error: `Duplicate price_preset id: ${p.id}` };
    presetIds.add(p.id);
    const name = p.name.trim();
    if (presetNames.has(name)) return { ok: false, error: `Duplicate price_preset name: ${p.name}` };
    presetNames.add(name);
  }

  const roundIds = new Set<number>();
  const roundNumbers = new Set<number>();
  for (const r of snapshot.rounds) {
    if (roundIds.has(r.id)) return { ok: false, error: `Duplicate round id: ${r.id}` };
    roundIds.add(r.id);
    if (roundNumbers.has(r.round_number)) {
      return { ok: false, error: `Duplicate round_number: ${r.round_number}` };
    }
    roundNumbers.add(r.round_number);
  }

  if (!roundIds.has(snapshot.market_state.active_round_id)) {
    return {
      ok: false,
      error: `market_state.active_round_id (${snapshot.market_state.active_round_id}) does not reference a valid round.`,
    };
  }

  const holdingKeys = new Set<string>();
  for (const h of snapshot.holdings) {
    if (!teamIds.has(h.team_id)) {
      return { ok: false, error: `Holding references missing team_id: ${h.team_id}` };
    }
    if (!companyIds.has(h.company_id)) {
      return { ok: false, error: `Holding references missing company_id: ${h.company_id}` };
    }
    const key = `${h.team_id}:${h.company_id}`;
    if (holdingKeys.has(key)) {
      return { ok: false, error: `Duplicate holding for team ${h.team_id}, company ${h.company_id}` };
    }
    holdingKeys.add(key);
  }

  const tradeIds = new Set<number>();
  for (const tr of snapshot.trades) {
    if (tradeIds.has(tr.id)) return { ok: false, error: `Duplicate trade id: ${tr.id}` };
    tradeIds.add(tr.id);
    if (!teamIds.has(tr.team_id)) {
      return { ok: false, error: `Trade ${tr.id} references missing team_id: ${tr.team_id}` };
    }
    if (!companyIds.has(tr.company_id)) {
      return { ok: false, error: `Trade ${tr.id} references missing company_id: ${tr.company_id}` };
    }
    if (!roundIds.has(tr.round_id)) {
      return { ok: false, error: `Trade ${tr.id} references missing round_id: ${tr.round_id}` };
    }
  }

  const snapIds = new Set<number>();
  const snapKeys = new Set<string>();
  for (const s of snapshot.round_snapshots) {
    if (snapIds.has(s.id)) return { ok: false, error: `Duplicate round_snapshot id: ${s.id}` };
    snapIds.add(s.id);
    if (!roundIds.has(s.round_id)) {
      return { ok: false, error: `Round snapshot ${s.id} references missing round_id: ${s.round_id}` };
    }
    if (!teamIds.has(s.team_id)) {
      return { ok: false, error: `Round snapshot ${s.id} references missing team_id: ${s.team_id}` };
    }
    const key = `${s.round_id}:${s.team_id}`;
    if (snapKeys.has(key)) {
      return { ok: false, error: `Duplicate round_snapshot for round ${s.round_id}, team ${s.team_id}` };
    }
    snapKeys.add(key);
  }

  return { ok: true, summary: summarizeSnapshot(snapshot) };
}

export function normalizeSnapshotHoldings(raw: unknown): MigrationSnapshotHoldingEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: MigrationSnapshotHoldingEntry[] = [];
  for (const entry of raw) {
    const parsed = migrationSnapshotHoldingEntrySchema.safeParse(entry);
    if (parsed.success) {
      out.push(parsed.data);
    }
  }
  return out;
}

export const MAX_MIGRATION_IMPORT_BYTES = 10 * 1024 * 1024; // 10 MB strictly for snapshot imports
