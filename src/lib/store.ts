import crypto from 'node:crypto';
import type { PgExecutor, PgQueryClient } from './supabase.js';
import {
  normalizeSnapshotHoldings,
  summarizeSnapshot,
  type MigrationSnapshot,
  type MigrationSummary,
} from './migration.js';
import {
  calculatePortfolioSummary,
  roundCurrency,
  validateTradeOrder,
  type CompanyRecord,
  type EnrichedHolding,
  type HoldingRecord,
  type MarketStatus,
  type PortfolioTradeTotals,
  type TradeRecord,
  type TradeSide,
} from './trading.js';
import {
  buildClientBroadcast,
  generateBroadcastId,
  generateQuietOverrideCode,
  isBroadcastActive,
  isQuietModeActive,
  type ClientBroadcastPayload,
} from './crypto.js';

export const DEFAULT_QUIET_MESSAGE =
  'Trading server is temporarily paused by the organizer. All devices will reconnect automatically when the timer ends.';

export const MARKET_SNAPSHOT_CACHE_TTL_MS = 4_000;
export const MARKET_SNAPSHOT_STALE_GRACE_MS = 30_000;
export const ADMIN_OVERVIEW_RECENT_TRADES_LIMIT = 20;
export const ADMIN_OVERVIEW_TEAM_TRADES_LIMIT = 15;

export interface SyncVersionsDoc {
  market_ver: number;
  admin_ver: number;
  market_status?: MarketStatus;
  round_ends_at?: string | null;
  quiet_until?: string | null;
  quiet_message?: string;
  quiet_override_code?: string | null;
  broadcast_id?: string | null;
  broadcast_message?: string;
  broadcast_until?: string | null;
}

export interface TeamDoc {
  id: number;
  team_code: string;
  name: string;
  password_hash: string;
  cash_balance: number;
  starting_fund: number;
  active_session_id: string | null;
  state_ver?: number;
  created_at: string;
}

export interface AdminDoc {
  id: number;
  username: string;
  password_hash: string;
  role: 'SUPER_ADMIN' | 'MODERATOR';
  active_session_id: string | null;
  created_at: string;
}

export interface RoundDoc {
  id: number;
  round_number: number;
  title: string;
  preset_name: string;
  announcement: string;
  status: 'PENDING' | 'OPEN' | 'CLOSED';
  opened_at: string | null;
  closed_at: string | null;
  created_at: string;
}

export interface RoundSnapshotDoc {
  id: number;
  round_id: number;
  team_id: number;
  cash_balance: number;
  holdings_value: number;
  total_equity: number;
  realized_pnl: number;
  unrealized_pnl: number;
  total_pnl: number;
  holdings: EnrichedHolding[];
  captured_at: string;
}

export interface MarketStateDoc {
  id: 1;
  status: MarketStatus;
  active_round_id: number;
  announcement: string;
  round_ends_at?: string | null;
  quiet_until?: string | null;
  quiet_message?: string;
  quiet_override_code?: string | null;
  broadcast_id?: string | null;
  broadcast_message?: string;
  broadcast_until?: string | null;
  updated_at: string;
}

export interface ExportTradeRow {
  id: number;
  team_id: number;
  team_code: string;
  team_name: string;
  round_id: number;
  round_number: number;
  round_title: string;
  company_id: number;
  ticker: string;
  company_name: string;
  side: TradeSide;
  shares: number;
  price_at_trade: number;
  total_amount: number;
  realized_pnl: number;
  created_at: string;
}

export type AdminTradePageRow = ExportTradeRow;

export interface AdminTradesQuery {
  limit: number;
  offset: number;
  round_number?: number;
  round_id?: number;
  side?: TradeSide;
  company_id?: number;
  min_value?: number;
  search?: string;
}

export interface AdminTradesPageResult {
  trades: AdminTradePageRow[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  stats: {
    count: number;
    total_volume: number;
    buy_volume: number;
    sell_volume: number;
    buy_count: number;
    sell_count: number;
  };
}

export interface PresetDoc {
  id: number;
  name: string;
  description: string;
  prices: Record<string, number>;
  created_at: string;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export interface StockShocksStore {
  ensureInitialized(): Promise<void>;
  checkRateLimit(key: string, maxRequests: number, windowSeconds: number): Promise<RateLimitResult>;
  getMarketState(): Promise<MarketStateDoc>;
  finalizeExpiredRoundIfNeeded(): Promise<boolean>;
  updateTimer(input: {
    action: 'set' | 'extend' | 'clear';
    seconds?: number;
    open_market?: boolean;
  }): Promise<
    | { ok: true; status: MarketStatus; round_ends_at: string | null }
    | { ok: false; status: 400 | 409; error: string }
  >;
  updateQuietMode(input: {
    action: 'start' | 'extend' | 'update' | 'regenerate' | 'stop';
    duration_seconds?: number;
    message?: string;
  }): Promise<
    | {
        ok: true;
        active: boolean;
        quiet_until: string | null;
        quiet_message: string;
        quiet_override_code: string | null;
      }
    | { ok: false; status: 400 | 409; error: string }
  >;
  updateBroadcast(input: {
    action: 'start' | 'extend' | 'update' | 'stop';
    duration_seconds?: number | null;
    message?: string;
  }): Promise<
    | {
        ok: true;
        active: boolean;
        broadcast_id: string | null;
        broadcast_message: string;
        broadcast_until: string | null;
      }
    | { ok: false; status: 400 | 409; error: string }
  >;

  getTeamByCode(teamCode: string): Promise<TeamDoc | null>;
  getTeamById(teamId: number): Promise<TeamDoc | null>;
  getTeamsByIds(ids: number[]): Promise<Array<{ id: number; team_code: string; name: string }>>;
  getTeamWithSyncVersion(teamId: number): Promise<{
    team: TeamDoc;
    market_ver: number;
    market_status: MarketStatus;
    round_ends_at: string | null;
    quiet_until: string | null;
    quiet_message: string;
    quiet_override_code: string | null;
    broadcast_id: string | null;
    broadcast_message: string;
    broadcast_until: string | null;
  } | null>;
  setTeamSession(teamId: number, sessionId: string | null, expectedSid?: string): Promise<void>;
  createTeam(input: {
    team_code: string;
    name: string;
    password_hash: string;
    starting_fund: number;
  }): Promise<{ ok: true } | { ok: false; reason: 'DUPLICATE' }>;
  bulkCreateTeams(input: {
    teams: Array<{ team_code: string; name: string; starting_fund: number; password_hash: string }>;
    skip_duplicates: boolean;
  }): Promise<
    | {
        ok: true;
        created: Array<{ id: number; team_code: string; name: string; starting_fund: number }>;
        skipped: Array<{ team_code: string; reason: string }>;
      }
    | { ok: false; duplicateCode: string }
  >;
  bulkAdjustTeamFunds(input: {
    team_ids?: number[];
    all?: boolean;
    mode: 'add' | 'subtract' | 'set';
    amount: number;
    also_update_starting: boolean;
  }): Promise<{ updated: number; updatedIds: number[] }>;
  bulkLogoutTeams(input: {
    team_ids?: number[];
    all?: boolean;
  }): Promise<{ logged_out: number; updatedIds: number[] }>;
  bulkResetTeamPasswords(
    updates: Array<{ id: number; password_hash: string }>
  ): Promise<{ reset: Array<{ id: number; team_code: string; name: string }> }>;
  updateTeamFunds(
    teamId: number,
    cashBalance: number,
    startingFund?: number
  ): Promise<{ ok: true; changed?: boolean } | { ok: false; reason: 'NOT_FOUND' }>;
  updateGlobalStartingFund(startingFund: number, resetCash: boolean): Promise<void>;
  resetTeamPassword(
    teamId: number,
    passwordHash: string
  ): Promise<{ ok: true } | { ok: false; reason: 'NOT_FOUND' }>;
  deleteTeam(teamId: number): Promise<{ deleted: boolean }>;
  bulkDeleteTeams(input: {
    team_ids?: number[];
    all?: boolean;
  }): Promise<{ deleted: number; deletedIds: number[] }>;

  getSuperAdmin(): Promise<AdminDoc | null>;
  isBootstrapLocked(): Promise<boolean>;
  getAdminByUsername(username: string): Promise<AdminDoc | null>;
  getAdminById(adminId: number): Promise<AdminDoc | null>;
  getAdminWithSyncVersion(adminId: number): Promise<{
    admin: AdminDoc;
    admin_ver: number;
    market_status: MarketStatus;
    round_ends_at: string | null;
  } | null>;
  getSyncVersions(): Promise<SyncVersionsDoc>;
  setAdminSession(adminId: number, sessionId: string | null, expectedSid?: string): Promise<void>;
  createAdmin(input: {
    username: string;
    password_hash: string;
    role: 'SUPER_ADMIN' | 'MODERATOR';
    active_session_id: string | null;
  }): Promise<{ ok: true; admin: AdminDoc } | { ok: false; reason: 'DUPLICATE' | 'ALREADY_BOOTSTRAPPED' }>;
  listAdmins(): Promise<Array<{ id: number; username: string; role: string; created_at: string }>>;
  deleteModerator(adminId: number): Promise<void>;

  getParticipantState(
    team: TeamDoc,
    knownMarketVer?: number
  ): Promise<{
    market_state: {
      status: MarketStatus;
      announcement: string;
      market_closes_at: string | null;
      broadcast: ClientBroadcastPayload | null;
    };
    companies: Array<{
      id: number;
      ticker: string;
      name: string;
      sector: string;
      current_price: number;
      previous_price: number;
    }>;
    team: {
      team_code: string;
      name: string;
    };
    portfolio: {
      cash_balance: number;
      holdings_value: number;
      total_equity: number;
      holdings: Array<{
        company_id: number;
        ticker: string;
        name: string;
        sector: string;
        shares: number;
        current_price: number;
        market_value: number;
      }>;
    };
    trades: Array<{
      id: number;
      ticker: string;
      side: TradeSide;
      shares: number;
      price_at_trade: number;
      total_amount: number;
      created_at: string;
    }>;
  }>;

  executeTrade(input: {
    teamId: number;
    companyId: number;
    side: TradeSide;
    shares: number;
  }): Promise<
    | {
        ok: true;
        trade_executed: {
          side: TradeSide;
          ticker: string;
          shares: number;
          price: number;
          total_amount: number;
        };
        updatedTeam: TeamDoc;
      }
    | { ok: false; status: 400 | 404 | 409; error: string; expired?: boolean }
  >;

  getAdminOverview(admin: AdminDoc, allowTeamDelete: boolean): Promise<Record<string, unknown>>;
  listAdminTrades(query: AdminTradesQuery): Promise<AdminTradesPageResult>;
  exportAllTrades(limit?: number): Promise<{ trades: ExportTradeRow[]; truncated: boolean }>;

  createRound(input: {
    title?: string;
    preset_name?: string;
    announcement?: string;
    prices?: Record<string, number>;
    open_immediately: boolean;
    duration_seconds?: number | null;
  }): Promise<{ round: RoundDoc; market_status: MarketStatus; round_ends_at: string | null }>;

  activateRound(
    roundId: number,
    openImmediately: boolean,
    durationSeconds?: number | null
  ): Promise<
    | { ok: true; round: RoundDoc; market_status: MarketStatus; round_ends_at: string | null }
    | { ok: false; reason: 'NOT_FOUND' }
  >;

  resetToRoundOne(input: {
    reset_portfolios: boolean;
    open_immediately: boolean;
    prices?: Record<string, number>;
    duration_seconds?: number | null;
  }): Promise<{ round: RoundDoc; market_status: MarketStatus; round_ends_at: string | null }>;

  setMarketStatus(
    status: MarketStatus,
    announcement?: string,
    durationSeconds?: number | null
  ): Promise<{ round_ends_at: string | null; changed?: boolean }>;
  applyBulkPrices(input: {
    prices: Record<string, number>;
    preset_name?: string;
    open_market?: boolean;
    duration_seconds?: number | null;
  }): Promise<{ changed?: boolean } | void>;

  upsertPreset(input: {
    name: string;
    description: string;
    prices: Record<string, number>;
  }): Promise<{ changed?: boolean } | void>;
  updatePreset(
    presetId: number,
    patch: { name?: string; description?: string; prices?: Record<string, number> }
  ): Promise<{ ok: true; changed?: boolean } | { ok: false; reason: 'NOT_FOUND' | 'DUPLICATE' }>;
  deletePreset(presetId: number): Promise<void>;

  createCompany(input: {
    ticker: string;
    name: string;
    sector: string;
    current_price: number;
  }): Promise<{ ok: true } | { ok: false; reason: 'DUPLICATE' }>;
  bulkImportCompanies(input: {
    companies: Array<{
      ticker: string;
      name: string;
      sector: string;
      current_price: number;
      is_active?: boolean;
    }>;
    update_existing: boolean;
  }): Promise<{ created: number; updated: number; skipped: Array<{ ticker: string; reason: string }> }>;
  updateCompany(
    companyId: number,
    patch: {
      ticker?: string;
      name?: string;
      sector?: string;
      current_price?: number;
      is_active?: boolean;
    }
  ): Promise<{ ok: true; changed?: boolean } | { ok: false; reason: 'NOT_FOUND' | 'DUPLICATE' }>;
  deleteCompany(companyId: number): Promise<{ deleted: boolean }>;

  exportSnapshot(): Promise<MigrationSnapshot>;
  importSnapshot(
    snapshot: MigrationSnapshot,
    options?: { dryRun?: boolean }
  ): Promise<{ summary: MigrationSummary }>;
}

function nowIso(): string {
  return new Date().toISOString();
}

export function isRoundTimerExpired(
  status: MarketStatus,
  roundEndsAt: string | null | undefined,
  nowMs = Date.now()
): boolean {
  if (status !== 'OPEN' || !roundEndsAt) return false;
  const parsed = Date.parse(roundEndsAt);
  return Number.isFinite(parsed) && parsed <= nowMs;
}

function computeEndsAt(durationSeconds: number | null | undefined, nowMs = Date.now()): string | null {
  if (typeof durationSeconds !== 'number' || !Number.isFinite(durationSeconds) || durationSeconds <= 0) {
    return null;
  }
  return new Date(nowMs + Math.round(durationSeconds) * 1000).toISOString();
}

function computeNextTimerValue(
  current: MarketStateDoc,
  input: { action: 'set' | 'extend' | 'clear'; seconds?: number; open_market?: boolean }
):
  | { ok: true; nextEndsAt: string | null; shouldOpen: boolean }
  | { ok: false; status: 400 | 409; error: string } {
  const { action, seconds, open_market } = input;
  const nowMs = Date.now();
  if (action === 'clear') {
    return { ok: true, nextEndsAt: null, shouldOpen: false };
  }
  if (action === 'set') {
    if (typeof seconds !== 'number' || seconds < 10 || seconds > 86_400) {
      return { ok: false, status: 400, error: 'Duration must be between 10 seconds and 24 hours.' };
    }
    if (current.status !== 'OPEN' && !open_market) {
      return {
        ok: false,
        status: 409,
        error: 'Open the market first (or pass open_market: true) to start a timer.',
      };
    }
    return {
      ok: true,
      nextEndsAt: computeEndsAt(seconds, nowMs),
      shouldOpen: current.status !== 'OPEN' && Boolean(open_market),
    };
  }
  if (typeof seconds !== 'number' || seconds === 0 || seconds < -3600 || seconds > 3600) {
    return {
      ok: false,
      status: 400,
      error: 'Adjustment must be a non-zero integer between -3600 and 3600 seconds.',
    };
  }
  if (current.status !== 'OPEN') {
    if (open_market && seconds > 0) {
      return { ok: true, nextEndsAt: computeEndsAt(seconds, nowMs), shouldOpen: true };
    }
    return { ok: false, status: 409, error: 'Market must be open to adjust the round timer.' };
  }
  if (current.round_ends_at && Number.isFinite(Date.parse(current.round_ends_at))) {
    const baseMs = Math.max(nowMs, Date.parse(current.round_ends_at));
    const adjustedMs = Math.max(nowMs + 5000, baseMs + seconds * 1000);
    if (adjustedMs - nowMs > 86_400 * 1000) {
      return { ok: false, status: 400, error: 'Round timer cannot exceed 24 hours from now.' };
    }
    return { ok: true, nextEndsAt: new Date(adjustedMs).toISOString(), shouldOpen: false };
  }
  if (seconds > 0) {
    return { ok: true, nextEndsAt: computeEndsAt(Math.max(10, seconds), nowMs), shouldOpen: false };
  }
  return {
    ok: false,
    status: 400,
    error: 'No active timer to shorten. Set a round duration first.',
  };
}

function computeNextQuietState(
  current: MarketStateDoc,
  input: {
    action: 'start' | 'extend' | 'update' | 'regenerate' | 'stop';
    duration_seconds?: number;
    message?: string;
  }
):
  | {
      ok: true;
      nextUntil: string | null;
      nextMessage: string;
      nextCode: string | null;
      active: boolean;
    }
  | { ok: false; status: 400 | 409; error: string } {
  const nowMs = Date.now();
  const { action, duration_seconds, message } = input;
  const currentlyActive = isQuietModeActive(current.quiet_until, nowMs);

  let nextUntil: string | null = currentlyActive ? (current.quiet_until ?? null) : null;
  let nextMessage: string = currentlyActive ? (current.quiet_message ?? '') : '';
  let nextCode: string | null = currentlyActive ? (current.quiet_override_code ?? null) : null;

  if (action === 'start') {
    const secs = duration_seconds ?? 300;
    if (secs < 10 || secs > 86_400) {
      return { ok: false, status: 400, error: 'Duration must be between 10 seconds and 24 hours.' };
    }
    nextUntil = new Date(nowMs + secs * 1000).toISOString();
    nextMessage =
      (message !== undefined && message.trim() !== ''
        ? message.trim()
        : (current.quiet_message ?? '').trim()) || DEFAULT_QUIET_MESSAGE;
    nextCode = generateQuietOverrideCode();
  } else if (action === 'extend') {
    if (!currentlyActive || !current.quiet_until) {
      return { ok: false, status: 409, error: 'Quiet mode is not active. Start it first.' };
    }
    const delta = duration_seconds ?? 60;
    const baseMs = Math.max(nowMs, Date.parse(current.quiet_until));
    const candidateMs = baseMs + delta * 1000;
    if (candidateMs <= nowMs + 2000) {
      nextUntil = null;
      nextMessage = '';
      nextCode = null;
    } else {
      const maxMs = nowMs + 86_400 * 1000;
      nextUntil = new Date(Math.min(candidateMs, maxMs)).toISOString();
      if (message !== undefined && message.trim() !== '') {
        nextMessage = message.trim();
      }
      nextCode = current.quiet_override_code || generateQuietOverrideCode();
    }
  } else if (action === 'update') {
    if (!currentlyActive) {
      return { ok: false, status: 409, error: 'Quiet mode is not active.' };
    }
    nextMessage = (message?.trim() || '') || DEFAULT_QUIET_MESSAGE;
  } else if (action === 'regenerate') {
    if (!currentlyActive) {
      return { ok: false, status: 409, error: 'Quiet mode is not active.' };
    }
    nextCode = generateQuietOverrideCode();
  } else if (action === 'stop') {
    nextUntil = null;
    nextMessage = '';
    nextCode = null;
  }

  const active = isQuietModeActive(nextUntil, nowMs);
  return {
    ok: true,
    nextUntil: active ? nextUntil : null,
    nextMessage: active ? nextMessage : '',
    nextCode: active ? nextCode : null,
    active,
  };
}

function computeNextBroadcastState(
  current: MarketStateDoc,
  input: {
    action: 'start' | 'extend' | 'update' | 'stop';
    duration_seconds?: number | null;
    message?: string;
  }
):
  | {
      ok: true;
      nextId: string | null;
      nextMessage: string;
      nextUntil: string | null;
      nextAnnouncement: string;
      active: boolean;
    }
  | { ok: false; status: 400 | 409; error: string } {
  const nowMs = Date.now();
  const { action, duration_seconds, message } = input;
  const currentlyActive = isBroadcastActive(
    current.broadcast_message,
    current.broadcast_until,
    nowMs
  );

  let nextId: string | null = currentlyActive
    ? current.broadcast_id || generateBroadcastId()
    : null;
  let nextMessage: string = currentlyActive ? (current.broadcast_message ?? '') : '';
  let nextUntil: string | null = currentlyActive ? (current.broadcast_until ?? null) : null;
  let nextAnnouncement = current.announcement;

  if (action === 'start') {
    const trimmed =
      (message !== undefined ? message.trim() : '') ||
      (currentlyActive ? (current.broadcast_message ?? '').trim() : '');
    if (!trimmed) {
      return { ok: false, status: 400, error: 'Broadcast message cannot be empty.' };
    }
    if (duration_seconds === null || duration_seconds === undefined) {
      nextUntil = null;
    } else {
      if (duration_seconds < 10 || duration_seconds > 86_400) {
        return {
          ok: false,
          status: 400,
          error: 'Duration must be between 10 seconds and 24 hours.',
        };
      }
      nextUntil = new Date(nowMs + duration_seconds * 1000).toISOString();
    }
    nextId = generateBroadcastId();
    nextMessage = trimmed;
    nextAnnouncement = trimmed.slice(0, 240);
  } else if (action === 'extend') {
    if (!currentlyActive) {
      return {
        ok: false,
        status: 409,
        error: 'No active broadcast to adjust. Start a broadcast first.',
      };
    }
    const delta = typeof duration_seconds === 'number' ? duration_seconds : 60;
    if (!current.broadcast_until) {
      if (delta < 10 || delta > 86_400) {
        return {
          ok: false,
          status: 400,
          error: 'Duration must be between 10 seconds and 24 hours.',
        };
      }
      nextUntil = new Date(nowMs + delta * 1000).toISOString();
    } else {
      const baseMs = Math.max(nowMs, Date.parse(current.broadcast_until));
      const candidateMs = baseMs + delta * 1000;
      if (candidateMs <= nowMs + 2000) {
        nextId = null;
        nextMessage = '';
        nextUntil = null;
      } else {
        const maxMs = nowMs + 86_400 * 1000;
        nextUntil = new Date(Math.min(candidateMs, maxMs)).toISOString();
      }
    }
    if (nextId && message !== undefined && message.trim() !== '') {
      nextMessage = message.trim();
      nextAnnouncement = nextMessage.slice(0, 240);
    }
  } else if (action === 'update') {
    if (!currentlyActive) {
      return { ok: false, status: 409, error: 'No active broadcast to update.' };
    }
    const trimmed = (message ?? '').trim();
    if (!trimmed) {
      return { ok: false, status: 400, error: 'Broadcast message cannot be empty.' };
    }
    nextId = generateBroadcastId();
    nextMessage = trimmed;
    nextAnnouncement = trimmed.slice(0, 240);
  } else if (action === 'stop') {
    const prevMsg = (current.broadcast_message ?? '').trim();
    nextId = null;
    nextMessage = '';
    nextUntil = null;
    if (prevMsg && current.announcement === prevMsg.slice(0, 240)) {
      nextAnnouncement = '';
    }
  }

  const active = isBroadcastActive(nextMessage, nextUntil, nowMs);
  return {
    ok: true,
    nextId: active ? nextId : null,
    nextMessage: active ? nextMessage : '',
    nextUntil: active ? nextUntil : null,
    nextAnnouncement,
    active,
  };
}

function adjustBalance(current: number, mode: 'add' | 'subtract' | 'set', amount: number): number {
  if (mode === 'add') return roundCurrency(current + amount);
  if (mode === 'subtract') return Math.max(0, roundCurrency(current - amount));
  return roundCurrency(amount);
}

function hashRateKey(key: string): string {
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 40);
}

function toMoney(val: unknown): number {
  const n = Number(val ?? 0);
  return Number.isFinite(n) ? roundCurrency(n) : 0;
}

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string' && val.length > 0) {
    const parsed = Date.parse(val);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : val;
  }
  return nowIso();
}

function toNullableIso(val: unknown): string | null {
  if (val === null || val === undefined || val === '') return null;
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string') {
    const parsed = Date.parse(val);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : val;
  }
  return null;
}

function normalizeUtcTimestamp(val: string): string {
  const ms = Date.parse(val);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : nowIso();
}

function sameNullableIso(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  const ma = Date.parse(a);
  const mb = Date.parse(b);
  if (Number.isFinite(ma) && Number.isFinite(mb)) return ma === mb;
  return a === b;
}

function priceMapsEqual(a: Record<string, number>, b: Record<string, number>): boolean {
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!(k in b)) return false;
    if (roundCurrency(a[k]) !== roundCurrency(b[k])) return false;
  }
  return true;
}

function escapeLikePattern(term: string): string {
  return term.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_');
}

function isPgUniqueViolation(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && (err as { code?: unknown }).code === '23505');
}

function getPgConstraint(err: unknown): string {
  return err && typeof err === 'object'
    ? String((err as { constraint?: unknown }).constraint ?? '')
    : '';
}

function mapTeamRow(row: Record<string, unknown>): TeamDoc {
  return {
    id: Number(row.id),
    team_code: String(row.team_code),
    name: String(row.name),
    password_hash: String(row.password_hash ?? ''),
    cash_balance: toMoney(row.cash_balance),
    starting_fund: toMoney(row.starting_fund),
    active_session_id:
      typeof row.active_session_id === 'string' && row.active_session_id.length > 0
        ? row.active_session_id
        : null,
    state_ver: Number(row.state_ver ?? 0),
    created_at: toIso(row.created_at),
  };
}

function mapAdminRow(row: Record<string, unknown>): AdminDoc {
  return {
    id: Number(row.id),
    username: String(row.username),
    password_hash: String(row.password_hash ?? ''),
    role: row.role === 'SUPER_ADMIN' ? 'SUPER_ADMIN' : 'MODERATOR',
    active_session_id:
      typeof row.active_session_id === 'string' && row.active_session_id.length > 0
        ? row.active_session_id
        : null,
    created_at: toIso(row.created_at),
  };
}

function mapCompanyRow(row: Record<string, unknown>): CompanyRecord {
  return {
    id: Number(row.id),
    ticker: String(row.ticker),
    name: String(row.name),
    sector: String(row.sector),
    current_price: toMoney(row.current_price),
    previous_price: toMoney(row.previous_price),
    is_active: Number(row.is_active) === 1 ? 1 : 0,
  };
}

function mapRoundRow(row: Record<string, unknown>): RoundDoc {
  const rawStatus = String(row.status);
  const status: RoundDoc['status'] =
    rawStatus === 'OPEN' ? 'OPEN' : rawStatus === 'CLOSED' ? 'CLOSED' : 'PENDING';
  return {
    id: Number(row.id),
    round_number: Number(row.round_number),
    title: String(row.title),
    preset_name: String(row.preset_name ?? 'Custom'),
    announcement: String(row.announcement ?? ''),
    status,
    opened_at: toNullableIso(row.opened_at),
    closed_at: toNullableIso(row.closed_at),
    created_at: toIso(row.created_at),
  };
}

function mapMarketStateRow(row: Record<string, unknown> | undefined): MarketStateDoc {
  if (!row) {
    return {
      id: 1,
      status: 'CLOSED',
      active_round_id: 1,
      announcement: '',
      round_ends_at: null,
      quiet_until: null,
      quiet_message: '',
      quiet_override_code: null,
      broadcast_id: null,
      broadcast_message: '',
      broadcast_until: null,
      updated_at: nowIso(),
    };
  }
  return {
    id: 1,
    status: row.status === 'OPEN' ? 'OPEN' : 'CLOSED',
    active_round_id: Number(row.active_round_id ?? 1),
    announcement: String(row.announcement ?? ''),
    round_ends_at: toNullableIso(row.round_ends_at),
    quiet_until: toNullableIso(row.quiet_until),
    quiet_message: String(row.quiet_message ?? ''),
    quiet_override_code:
      typeof row.quiet_override_code === 'string' && row.quiet_override_code.length > 0
        ? row.quiet_override_code
        : null,
    broadcast_id:
      typeof row.broadcast_id === 'string' && row.broadcast_id.length > 0
        ? row.broadcast_id
        : null,
    broadcast_message: String(row.broadcast_message ?? ''),
    broadcast_until: toNullableIso(row.broadcast_until),
    updated_at: toIso(row.updated_at),
  };
}

function parsePresetPrices(raw: unknown): Record<string, number> {
  const obj =
    typeof raw === 'string'
      ? (JSON.parse(raw) as Record<string, unknown>)
      : ((raw as Record<string, unknown> | null) ?? {});
  const prices: Record<string, number> = {};
  for (const [k, v] of Object.entries(obj)) {
    const num = Number(v);
    if (Number.isFinite(num) && num > 0) {
      prices[k] = roundCurrency(num);
    }
  }
  return prices;
}

function filterAndStatTrades(
  allTrades: AdminTradePageRow[],
  query: AdminTradesQuery
): AdminTradesPageResult {
  const searchUpper = query.search?.trim().toUpperCase() || '';
  const searchLower = query.search?.trim().toLowerCase() || '';
  const filtered = allTrades.filter((t) => {
    if (query.round_number !== undefined && t.round_number !== query.round_number) return false;
    if (query.round_id !== undefined && t.round_id !== query.round_id) return false;
    if (query.side !== undefined && t.side !== query.side) return false;
    if (query.company_id !== undefined && t.company_id !== query.company_id) return false;
    if (query.min_value !== undefined && t.total_amount < query.min_value) return false;
    if (searchLower) {
      const hit =
        t.team_code.toUpperCase().includes(searchUpper) ||
        t.team_name.toLowerCase().includes(searchLower) ||
        t.ticker.toUpperCase().includes(searchUpper) ||
        t.company_name.toLowerCase().includes(searchLower);
      if (!hit) return false;
    }
    return true;
  });

  let totalVolume = 0;
  let buyVolume = 0;
  let sellVolume = 0;
  let buyCount = 0;
  let sellCount = 0;
  for (const t of filtered) {
    totalVolume = roundCurrency(totalVolume + t.total_amount);
    if (t.side === 'BUY') {
      buyCount += 1;
      buyVolume = roundCurrency(buyVolume + t.total_amount);
    } else {
      sellCount += 1;
      sellVolume = roundCurrency(sellVolume + t.total_amount);
    }
  }

  const total = filtered.length;
  const page = filtered.slice(query.offset, query.offset + query.limit);
  return {
    trades: page,
    total,
    limit: query.limit,
    offset: query.offset,
    has_more: query.offset + page.length < total,
    stats: {
      count: total,
      total_volume: totalVolume,
      buy_volume: buyVolume,
      sell_volume: sellVolume,
      buy_count: buyCount,
      sell_count: sellCount,
    },
  };
}

const SCHEMA_STATEMENTS: string[] = [
  `CREATE TABLE IF NOT EXISTS teams (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    team_code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    cash_balance NUMERIC(18, 2) NOT NULL DEFAULT 10000.00 CHECK (cash_balance >= 0),
    starting_fund NUMERIC(18, 2) NOT NULL DEFAULT 10000.00 CHECK (starting_fund >= 0),
    active_session_id TEXT DEFAULT NULL,
    state_ver BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS rounds (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    round_number INTEGER NOT NULL UNIQUE CHECK (round_number >= 1),
    title TEXT NOT NULL,
    preset_name TEXT NOT NULL DEFAULT 'Custom',
    announcement TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'OPEN', 'CLOSED')),
    opened_at TIMESTAMPTZ DEFAULT NULL,
    closed_at TIMESTAMPTZ DEFAULT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS round_snapshots (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    round_id INTEGER NOT NULL REFERENCES rounds(id) ON DELETE CASCADE,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    cash_balance NUMERIC(18, 2) NOT NULL,
    holdings_value NUMERIC(18, 2) NOT NULL,
    total_equity NUMERIC(18, 2) NOT NULL,
    realized_pnl NUMERIC(18, 2) NOT NULL,
    unrealized_pnl NUMERIC(18, 2) NOT NULL,
    total_pnl NUMERIC(18, 2) NOT NULL,
    holdings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (round_id, team_id)
  )`,
  `CREATE TABLE IF NOT EXISTS companies (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    ticker TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    sector TEXT NOT NULL,
    current_price NUMERIC(18, 2) NOT NULL CHECK (current_price > 0),
    previous_price NUMERIC(18, 2) NOT NULL CHECK (previous_price > 0),
    is_active SMALLINT NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS holdings (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    shares INTEGER NOT NULL DEFAULT 0 CHECK (shares >= 0),
    avg_buy_price NUMERIC(18, 2) NOT NULL DEFAULT 0.00 CHECK (avg_buy_price >= 0),
    UNIQUE (team_id, company_id)
  )`,
  `CREATE TABLE IF NOT EXISTS trades (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    round_id INTEGER NOT NULL REFERENCES rounds(id) ON DELETE CASCADE,
    side TEXT NOT NULL CHECK (side IN ('BUY', 'SELL')),
    shares INTEGER NOT NULL CHECK (shares > 0),
    price_at_trade NUMERIC(18, 2) NOT NULL CHECK (price_at_trade > 0),
    total_amount NUMERIC(18, 2) NOT NULL CHECK (total_amount > 0),
    realized_pnl NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS market_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    status TEXT NOT NULL DEFAULT 'CLOSED' CHECK (status IN ('OPEN', 'CLOSED')),
    active_round_id INTEGER NOT NULL REFERENCES rounds(id),
    announcement TEXT NOT NULL DEFAULT '',
    round_ends_at TIMESTAMPTZ DEFAULT NULL,
    quiet_until TIMESTAMPTZ DEFAULT NULL,
    quiet_message TEXT NOT NULL DEFAULT '',
    quiet_override_code TEXT DEFAULT NULL,
    broadcast_id TEXT DEFAULT NULL,
    broadcast_message TEXT NOT NULL DEFAULT '',
    broadcast_until TIMESTAMPTZ DEFAULT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS round_ends_at TIMESTAMPTZ DEFAULT NULL`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS quiet_until TIMESTAMPTZ DEFAULT NULL`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS quiet_message TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS quiet_override_code TEXT DEFAULT NULL`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS broadcast_id TEXT DEFAULT NULL`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS broadcast_message TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE market_state ADD COLUMN IF NOT EXISTS broadcast_until TIMESTAMPTZ DEFAULT NULL`,
  `CREATE TABLE IF NOT EXISTS price_presets (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    prices_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS admins (
    id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('SUPER_ADMIN', 'MODERATOR')),
    active_session_id TEXT DEFAULT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_single_super ON admins (role) WHERE role = 'SUPER_ADMIN'`,
  `CREATE TABLE IF NOT EXISTS cache_versions (
    scope TEXT PRIMARY KEY,
    ver BIGINT NOT NULL DEFAULT 1
  )`,
  `CREATE UNLOGGED TABLE IF NOT EXISTS rate_limits (
    rate_key TEXT PRIMARY KEY,
    hits INTEGER NOT NULL DEFAULT 0,
    reset_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_trades_team_id_desc ON trades (team_id, id DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_trades_round_id ON trades (round_id)`,
  `CREATE INDEX IF NOT EXISTS idx_trades_created_at_desc ON trades (created_at DESC, id DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_trades_company_id ON trades (company_id)`,
  `CREATE INDEX IF NOT EXISTS idx_snapshots_team_round ON round_snapshots (team_id, round_id)`,
  `CREATE INDEX IF NOT EXISTS idx_holdings_team_nonzero ON holdings (team_id) WHERE shares > 0`,
  `CREATE INDEX IF NOT EXISTS idx_companies_active_sector ON companies (sector, ticker) WHERE is_active = 1`,
  `CREATE INDEX IF NOT EXISTS idx_rate_limits_reset ON rate_limits (reset_at)`,
  `INSERT INTO cache_versions (scope, ver) VALUES ('market', 1), ('admin', 1) ON CONFLICT (scope) DO NOTHING`,
  `INSERT INTO rounds (id, round_number, title, preset_name, announcement, status)
   OVERRIDING SYSTEM VALUE
   VALUES (1, 1, 'Opening Round', 'Custom', 'Trading opens shortly.', 'PENDING')
   ON CONFLICT DO NOTHING`,
  `SELECT setval(pg_get_serial_sequence('rounds', 'id'), GREATEST(COALESCE((SELECT MAX(id) FROM rounds), 1), 1), true)`,
  `INSERT INTO market_state (id, status, active_round_id, announcement)
   SELECT 1, 'CLOSED', r.id, 'Trading opens shortly.'
   FROM rounds r
   ORDER BY r.round_number ASC, r.id ASC
   LIMIT 1
   ON CONFLICT (id) DO UPDATE SET
     active_round_id = CASE
       WHEN EXISTS (SELECT 1 FROM rounds WHERE id = market_state.active_round_id)
       THEN market_state.active_round_id
       ELSE EXCLUDED.active_round_id
     END`,
  `ALTER TABLE teams ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE rounds ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE round_snapshots ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE companies ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE holdings ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE trades ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE market_state ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE price_presets ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE admins ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE cache_versions ENABLE ROW LEVEL SECURITY`,
  `ALTER TABLE rate_limits ENABLE ROW LEVEL SECURITY`,
];

/**
 * Pure PostgreSQL missing-table / missing-column error classifier.
 * Returns only a boolean; never extracts or interpolates identifiers into SQL.
 */
export function isMissingTableError(err: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = err;
  for (let depth = 0; depth < 5 && current && typeof current === 'object'; depth++) {
    if (seen.has(current)) break;
    seen.add(current);
    const rec = current as { code?: unknown; message?: unknown; cause?: unknown };
    const code = typeof rec.code === 'string' ? rec.code : '';
    if (code === '42P01' || code === '42703') {
      return true;
    }
    const msg = current instanceof Error ? current.message : typeof rec.message === 'string' ? rec.message : '';
    if (
      /\brelation\s+["']?[^"']+["']?\s+does not exist\b/i.test(msg) ||
      /\bcolumn\s+["']?[^"']+["']?\s+of relation\s+.*\s+does not exist\b/i.test(msg)
    ) {
      return true;
    }
    current = rec.cause;
  }
  if (typeof err === 'string') {
    return /\brelation\s+["']?[^"']+["']?\s+does not exist\b/i.test(err);
  }
  return false;
}

export function createSupabaseStore(rawExecutor: PgExecutor): StockShocksStore {
  let initPromise: Promise<void> | null = null;
  let recoveryPromise: Promise<void> | null = null;
  let lastRatePruneAt = 0;

  let sharedMarketCache: {
    marketVer: number;
    cachedAt: number;
    marketState: MarketStateDoc;
    allCompanies: CompanyRecord[];
  } | null = null;
  let sharedMarketFlight: Promise<{
    marketVer: number;
    marketState: MarketStateDoc;
    allCompanies: CompanyRecord[];
  }> | null = null;
  let finalizePromise: Promise<boolean> | null = null;

  async function runStaticSchemaInit(): Promise<void> {
    if (!initPromise) {
      initPromise = rawExecutor
        .withTransaction(async (tx) => {
          await tx.query('SELECT pg_advisory_xact_lock(783412901)');
          for (const stmt of SCHEMA_STATEMENTS) {
            await tx.query(stmt);
          }
        })
        .catch((err) => {
          initPromise = null;
          throw err;
        });
    }
    return initPromise;
  }

  async function recoverMissingSchema(): Promise<void> {
    if (!recoveryPromise) {
      sharedMarketCache = null;
      initPromise = null;
      const p = runStaticSchemaInit().finally(() => {
        if (recoveryPromise === p) {
          recoveryPromise = null;
        }
      });
      recoveryPromise = p;
    }
    return recoveryPromise;
  }

  const executor: PgExecutor = {
    async query<T = Record<string, unknown>>(text: string, params?: unknown[]) {
      try {
        return await rawExecutor.query<T>(text, params);
      } catch (err) {
        if (!isMissingTableError(err)) throw err;
        await recoverMissingSchema();
        return await rawExecutor.query<T>(text, params);
      }
    },
    async withTransaction<T>(fn: (tx: PgQueryClient) => Promise<T>): Promise<T> {
      try {
        return await rawExecutor.withTransaction(fn);
      } catch (err) {
        if (!isMissingTableError(err)) throw err;
        await recoverMissingSchema();
        return await rawExecutor.withTransaction(fn);
      }
    },
    async exec(sql: string): Promise<void> {
      try {
        await rawExecutor.exec(sql);
      } catch (err) {
        if (!isMissingTableError(err)) throw err;
        await recoverMissingSchema();
        await rawExecutor.exec(sql);
      }
    },
  };

  async function bumpVersionsTx(
    tx: PgQueryClient,
    scopes: Array<'market' | 'admin'>
  ): Promise<void> {
    if (scopes.length === 0) return;
    if (scopes.includes('market')) {
      sharedMarketCache = null;
    }
    await tx.query(
      `INSERT INTO cache_versions (scope, ver)
       SELECT scope, 2
       FROM unnest($1::text[]) AS scope
       ON CONFLICT (scope) DO UPDATE SET ver = cache_versions.ver + 1`,
      [scopes]
    );
  }

  async function captureRoundSnapshotsTx(tx: PgQueryClient, roundId: number): Promise<void> {
    const [teamsRes, companiesRes, holdingsRes, tradeTotalsRes] = await Promise.all([
      tx.query<{ id: number; cash_balance: string | number; starting_fund: string | number }>(
        'SELECT id, cash_balance, starting_fund FROM teams ORDER BY id ASC'
      ),
      tx.query<Record<string, unknown>>(
        'SELECT id, ticker, name, sector, current_price, previous_price, is_active FROM companies'
      ),
      tx.query<{ team_id: number; company_id: number; shares: number; avg_buy_price: string | number }>(
        'SELECT team_id, company_id, shares, avg_buy_price FROM holdings WHERE shares > 0'
      ),
      tx.query<{
        team_id: number;
        realized_pnl: string | number;
        total_buy_volume: string | number;
        total_sell_volume: string | number;
      }>(
        `SELECT team_id,
                COALESCE(SUM(realized_pnl), 0) AS realized_pnl,
                COALESCE(SUM(CASE WHEN side = 'BUY' THEN total_amount ELSE 0 END), 0) AS total_buy_volume,
                COALESCE(SUM(CASE WHEN side = 'SELL' THEN total_amount ELSE 0 END), 0) AS total_sell_volume
         FROM trades
         GROUP BY team_id`
      ),
    ]);

    if (teamsRes.rows.length === 0) return;

    const companies = companiesRes.rows.map(mapCompanyRow);
    const holdingsByTeam = new Map<number, HoldingRecord[]>();
    for (const h of holdingsRes.rows) {
      const teamId = Number(h.team_id);
      const list = holdingsByTeam.get(teamId) ?? [];
      list.push({
        company_id: Number(h.company_id),
        shares: Number(h.shares),
        avg_buy_price: toMoney(h.avg_buy_price),
      });
      holdingsByTeam.set(teamId, list);
    }

    const totalsByTeam = new Map<number, PortfolioTradeTotals>();
    for (const r of tradeTotalsRes.rows) {
      totalsByTeam.set(Number(r.team_id), {
        realized_pnl: toMoney(r.realized_pnl),
        total_buy_volume: toMoney(r.total_buy_volume),
        total_sell_volume: toMoney(r.total_sell_volume),
      });
    }

    const teamIds: number[] = [];
    const cashBalances: number[] = [];
    const holdingsValues: number[] = [];
    const totalEquities: number[] = [];
    const realizedPnls: number[] = [];
    const unrealizedPnls: number[] = [];
    const totalPnls: number[] = [];
    const holdingsJsons: string[] = [];

    for (const team of teamsRes.rows) {
      const teamId = Number(team.id);
      const summary = calculatePortfolioSummary({
        cashBalance: toMoney(team.cash_balance),
        startingFund: toMoney(team.starting_fund),
        holdings: holdingsByTeam.get(teamId) ?? [],
        companies,
        trades: [],
        tradeTotals: totalsByTeam.get(teamId) ?? {
          realized_pnl: 0,
          total_buy_volume: 0,
          total_sell_volume: 0,
        },
      });
      teamIds.push(teamId);
      cashBalances.push(summary.cash_balance);
      holdingsValues.push(summary.holdings_value);
      totalEquities.push(summary.total_equity);
      realizedPnls.push(summary.realized_pnl);
      unrealizedPnls.push(summary.unrealized_pnl);
      totalPnls.push(summary.total_pnl);
      holdingsJsons.push(JSON.stringify(summary.holdings));
    }

    await tx.query(
      `INSERT INTO round_snapshots (
         round_id, team_id, cash_balance, holdings_value, total_equity,
         realized_pnl, unrealized_pnl, total_pnl, holdings_json, captured_at
       )
       SELECT $1::int,
              u.team_id,
              u.cash_balance,
              u.holdings_value,
              u.total_equity,
              u.realized_pnl,
              u.unrealized_pnl,
              u.total_pnl,
              u.holdings_json::jsonb,
              NOW()
       FROM unnest(
         $2::int[],
         $3::numeric[],
         $4::numeric[],
         $5::numeric[],
         $6::numeric[],
         $7::numeric[],
         $8::numeric[],
         $9::text[]
       ) AS u(
         team_id, cash_balance, holdings_value, total_equity,
         realized_pnl, unrealized_pnl, total_pnl, holdings_json
       )
       ON CONFLICT (round_id, team_id) DO UPDATE SET
         cash_balance = EXCLUDED.cash_balance,
         holdings_value = EXCLUDED.holdings_value,
         total_equity = EXCLUDED.total_equity,
         realized_pnl = EXCLUDED.realized_pnl,
         unrealized_pnl = EXCLUDED.unrealized_pnl,
         total_pnl = EXCLUDED.total_pnl,
         holdings_json = EXCLUDED.holdings_json,
         captured_at = NOW()`,
      [
        roundId,
        teamIds,
        cashBalances,
        holdingsValues,
        totalEquities,
        realizedPnls,
        unrealizedPnls,
        totalPnls,
        holdingsJsons,
      ]
    );
  }

  async function loadSharedMarketSnapshot(
    knownMarketVer?: number
  ): Promise<{
    marketVer: number;
    marketState: MarketStateDoc;
    allCompanies: CompanyRecord[];
  }> {
    const nowMs = Date.now();
    if (
      sharedMarketCache &&
      nowMs - sharedMarketCache.cachedAt < MARKET_SNAPSHOT_CACHE_TTL_MS &&
      (knownMarketVer === undefined || sharedMarketCache.marketVer === knownMarketVer)
    ) {
      const timerExpired = isRoundTimerExpired(
        sharedMarketCache.marketState.status,
        sharedMarketCache.marketState.round_ends_at,
        nowMs
      );
      if (!timerExpired) {
        return sharedMarketCache;
      }
    }

    if (sharedMarketFlight) {
      return sharedMarketFlight;
    }

    const flight = (async () => {
      try {
        const res = await executor.query<{
          market_ver: string | number;
          status: string;
          active_round_id: number;
          announcement: string;
          round_ends_at: string | Date | null;
          quiet_until: string | Date | null;
          quiet_message: string;
          quiet_override_code: string | null;
          broadcast_id: string | null;
          broadcast_message: string;
          broadcast_until: string | Date | null;
          updated_at: string | Date;
          companies_json: Array<Record<string, unknown>> | string;
        }>(
          `SELECT
             COALESCE((SELECT ver FROM cache_versions WHERE scope = 'market'), 1) AS market_ver,
             ms.status,
             ms.active_round_id,
             ms.announcement,
             ms.round_ends_at,
             ms.quiet_until,
             ms.quiet_message,
             ms.quiet_override_code,
             ms.broadcast_id,
             ms.broadcast_message,
             ms.broadcast_until,
             ms.updated_at,
             COALESCE((
               SELECT json_agg(c_row ORDER BY c_row.sector ASC, c_row.ticker ASC)
               FROM (
                 SELECT id, ticker, name, sector, current_price, previous_price, is_active
                 FROM companies
               ) c_row
             ), '[]'::json) AS companies_json
           FROM market_state ms
           WHERE ms.id = 1`
        );
        const row = res.rows[0];
        const marketState = mapMarketStateRow(row as Record<string, unknown> | undefined);
        const rawCompanies =
          typeof row?.companies_json === 'string'
            ? (JSON.parse(row.companies_json) as Array<Record<string, unknown>>)
            : Array.isArray(row?.companies_json)
            ? row.companies_json
            : [];
        const allCompanies = rawCompanies.map(mapCompanyRow);
        const marketVer = Number(row?.market_ver ?? 1);
        const entry = {
          marketVer,
          cachedAt: Date.now(),
          marketState,
          allCompanies,
        };
        sharedMarketCache = entry;
        return entry;
      } catch (err) {
        if (
          sharedMarketCache &&
          Date.now() - sharedMarketCache.cachedAt <= MARKET_SNAPSHOT_STALE_GRACE_MS
        ) {
          return sharedMarketCache;
        }
        throw err;
      }
    })().finally(() => {
      sharedMarketFlight = null;
    });

    sharedMarketFlight = flight;
    return flight;
  }

  return {
    async ensureInitialized() {
      return runStaticSchemaInit();
    },

    async checkRateLimit(key, maxRequests, windowSeconds) {
      const nowSec = Math.floor(Date.now() / 1000);
      const resetAt = nowSec + windowSeconds;
      const hashedKey = hashRateKey(key);
      const res = await executor.query<{ hits: number | string; reset_at: number | string }>(
        `INSERT INTO rate_limits (rate_key, hits, reset_at)
         VALUES ($1, 1, $2::bigint)
         ON CONFLICT (rate_key) DO UPDATE SET
           hits = CASE WHEN rate_limits.reset_at <= $3::bigint THEN 1 ELSE rate_limits.hits + 1 END,
           reset_at = CASE WHEN rate_limits.reset_at <= $3::bigint THEN $2::bigint ELSE rate_limits.reset_at END
         RETURNING hits, reset_at`,
        [hashedKey, resetAt, nowSec]
      );

      if (nowSec - lastRatePruneAt >= 60) {
        lastRatePruneAt = nowSec;
        void executor
          .query('DELETE FROM rate_limits WHERE reset_at <= $1::bigint', [nowSec])
          .catch(() => {});
      }

      const row = res.rows[0];
      const hits = Number(row?.hits ?? 1);
      const effectiveReset = Number(row?.reset_at ?? resetAt);
      const allowed = hits <= maxRequests;
      return {
        allowed,
        remaining: Math.max(0, maxRequests - hits),
        retryAfterSeconds: Math.max(1, effectiveReset - nowSec),
      };
    },

    async getMarketState() {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT id, status, active_round_id, announcement, round_ends_at,
                quiet_until, quiet_message, quiet_override_code,
                broadcast_id, broadcast_message, broadcast_until, updated_at
         FROM market_state
         WHERE id = 1`
      );
      return mapMarketStateRow(res.rows[0]);
    },

    async finalizeExpiredRoundIfNeeded() {
      if (finalizePromise) return finalizePromise;
      finalizePromise = (async () => {
        const closed = await executor.withTransaction(async (tx) => {
          const msRes = await tx.query<Record<string, unknown>>(
            `SELECT id, status, active_round_id, announcement, round_ends_at,
                    quiet_until, quiet_message, quiet_override_code, updated_at
             FROM market_state
             WHERE id = 1
             FOR UPDATE`
          );
          if (!msRes.rows[0]) return false;
          const current = mapMarketStateRow(msRes.rows[0]);
          if (!isRoundTimerExpired(current.status, current.round_ends_at)) {
            return false;
          }
          await tx.query(
            `UPDATE market_state
             SET status = 'CLOSED', round_ends_at = NULL, updated_at = NOW()
             WHERE id = 1`
          );
          await tx.query(
            `UPDATE rounds
             SET status = 'CLOSED', closed_at = COALESCE(closed_at, NOW())
             WHERE id = $1::int`,
            [current.active_round_id]
          );
          await captureRoundSnapshotsTx(tx, current.active_round_id);
          await bumpVersionsTx(tx, ['market', 'admin']);
          return true;
        });
        if (closed) {
          sharedMarketCache = null;
        }
        return closed;
      })().finally(() => {
        finalizePromise = null;
      });
      return finalizePromise;
    },

    async updateTimer(input) {
      const out = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at,
                  quiet_until, quiet_message, quiet_override_code, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        let current = mapMarketStateRow(msRes.rows[0]);
        if (isRoundTimerExpired(current.status, current.round_ends_at)) {
          await tx.query(
            `UPDATE market_state
             SET status = 'CLOSED', round_ends_at = NULL, updated_at = NOW()
             WHERE id = 1`
          );
          await tx.query(
            `UPDATE rounds
             SET status = 'CLOSED', closed_at = COALESCE(closed_at, NOW())
             WHERE id = $1::int`,
            [current.active_round_id]
          );
          await captureRoundSnapshotsTx(tx, current.active_round_id);
          await bumpVersionsTx(tx, ['market', 'admin']);
          current = { ...current, status: 'CLOSED', round_ends_at: null };
        }

        const calc = computeNextTimerValue(current, input);
        if (!calc.ok) return calc;

        const nextStatus: MarketStatus = calc.shouldOpen ? 'OPEN' : current.status;
        const nextEndsAt = nextStatus === 'OPEN' ? calc.nextEndsAt : null;

        await tx.query(
          `UPDATE market_state
           SET status = $1, round_ends_at = $2::timestamptz, updated_at = NOW()
           WHERE id = 1`,
          [nextStatus, nextEndsAt]
        );
        if (calc.shouldOpen) {
          await tx.query(
            `UPDATE rounds
             SET status = 'OPEN',
                 opened_at = COALESCE(opened_at, NOW()),
                 closed_at = NULL
             WHERE id = $1::int`,
            [current.active_round_id]
          );
        }
        await bumpVersionsTx(tx, ['market', 'admin']);
        return { ok: true as const, status: nextStatus, round_ends_at: nextEndsAt };
      });
      if (out.ok) {
        sharedMarketCache = null;
      }
      return out;
    },

    async updateQuietMode(input) {
      const out = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at,
                  quiet_until, quiet_message, quiet_override_code, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        const current = mapMarketStateRow(msRes.rows[0]);
        const calc = computeNextQuietState(current, input);
        if (!calc.ok) return calc;

        await tx.query(
          `UPDATE market_state
           SET quiet_until = $1::timestamptz,
               quiet_message = $2,
               quiet_override_code = $3,
               updated_at = NOW()
           WHERE id = 1`,
          [calc.nextUntil, calc.nextMessage, calc.nextCode]
        );
        await bumpVersionsTx(tx, ['market', 'admin']);
        return {
          ok: true as const,
          active: calc.active,
          quiet_until: calc.nextUntil,
          quiet_message: calc.nextMessage,
          quiet_override_code: calc.nextCode,
        };
      });
      if (out.ok) {
        sharedMarketCache = null;
      }
      return out;
    },

    async updateBroadcast(input) {
      const out = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at,
                  quiet_until, quiet_message, quiet_override_code,
                  broadcast_id, broadcast_message, broadcast_until, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        const current = mapMarketStateRow(msRes.rows[0]);
        const calc = computeNextBroadcastState(current, input);
        if (!calc.ok) return calc;

        await tx.query(
          `UPDATE market_state
           SET broadcast_id = $1,
               broadcast_message = $2,
               broadcast_until = $3::timestamptz,
               announcement = $4,
               updated_at = NOW()
           WHERE id = 1`,
          [calc.nextId, calc.nextMessage, calc.nextUntil, calc.nextAnnouncement]
        );
        await tx.query(`UPDATE rounds SET announcement = $1 WHERE id = $2::int`, [
          calc.nextAnnouncement,
          current.active_round_id,
        ]);
        await bumpVersionsTx(tx, ['market', 'admin']);
        return {
          ok: true as const,
          active: calc.active,
          broadcast_id: calc.nextId,
          broadcast_message: calc.nextMessage,
          broadcast_until: calc.nextUntil,
        };
      });
      if (out.ok) {
        sharedMarketCache = null;
      }
      return out;
    },

    async getTeamByCode(teamCode) {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT id, team_code, name, password_hash, cash_balance, starting_fund,
                active_session_id, state_ver, created_at
         FROM teams
         WHERE team_code = $1`,
        [teamCode]
      );
      return res.rows[0] ? mapTeamRow(res.rows[0]) : null;
    },

    async getTeamById(teamId) {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT id, team_code, name, password_hash, cash_balance, starting_fund,
                active_session_id, state_ver, created_at
         FROM teams
         WHERE id = $1::int`,
        [teamId]
      );
      return res.rows[0] ? mapTeamRow(res.rows[0]) : null;
    },

    async getTeamsByIds(ids) {
      const unique = Array.from(new Set(ids.filter((n) => Number.isInteger(n) && n > 0)));
      if (unique.length === 0) return [];
      const res = await executor.query<{ id: number; team_code: string; name: string }>(
        `SELECT id, team_code, name
         FROM teams
         WHERE id = ANY($1::int[])
         ORDER BY team_code ASC`,
        [unique]
      );
      return res.rows.map((r) => ({
        id: Number(r.id),
        team_code: String(r.team_code),
        name: String(r.name),
      }));
    },

    async getTeamWithSyncVersion(teamId) {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT t.id, t.team_code, t.name, t.password_hash, t.cash_balance, t.starting_fund,
                t.active_session_id, t.state_ver, t.created_at,
                COALESCE((SELECT ver FROM cache_versions WHERE scope = 'market'), 1) AS market_ver,
                ms.status AS market_status,
                ms.round_ends_at AS round_ends_at,
                ms.quiet_until AS quiet_until,
                COALESCE(ms.quiet_message, '') AS quiet_message,
                ms.quiet_override_code AS quiet_override_code,
                ms.broadcast_id AS broadcast_id,
                COALESCE(ms.broadcast_message, '') AS broadcast_message,
                ms.broadcast_until AS broadcast_until
         FROM teams t
         LEFT JOIN market_state ms ON ms.id = 1
         WHERE t.id = $1::int`,
        [teamId]
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        team: mapTeamRow(row),
        market_ver: Number(row.market_ver ?? 1),
        market_status: row.market_status === 'OPEN' ? 'OPEN' : 'CLOSED',
        round_ends_at: toNullableIso(row.round_ends_at),
        quiet_until: toNullableIso(row.quiet_until),
        quiet_message: String(row.quiet_message ?? ''),
        quiet_override_code:
          typeof row.quiet_override_code === 'string' && row.quiet_override_code.length > 0
            ? row.quiet_override_code
            : null,
        broadcast_id:
          typeof row.broadcast_id === 'string' && row.broadcast_id.length > 0
            ? row.broadcast_id
            : null,
        broadcast_message: String(row.broadcast_message ?? ''),
        broadcast_until: toNullableIso(row.broadcast_until),
      };
    },

    async setTeamSession(teamId, sessionId, expectedSid) {
      await executor.withTransaction(async (tx) => {
        const res =
          expectedSid !== undefined
            ? await tx.query(
                `UPDATE teams
                 SET active_session_id = $1
                 WHERE id = $2::int AND active_session_id = $3`,
                [sessionId, teamId, expectedSid]
              )
            : await tx.query(`UPDATE teams SET active_session_id = $1 WHERE id = $2::int`, [
                sessionId,
                teamId,
              ]);
        if ((res.rowCount ?? 0) > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
      });
    },

    async createTeam(input) {
      try {
        await executor.withTransaction(async (tx) => {
          await tx.query(
            `INSERT INTO teams (team_code, name, password_hash, cash_balance, starting_fund, state_ver)
             VALUES ($1, $2, $3, $4, $5, 0)`,
            [input.team_code, input.name, input.password_hash, input.starting_fund, input.starting_fund]
          );
          await bumpVersionsTx(tx, ['admin']);
        });
        return { ok: true };
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          return { ok: false, reason: 'DUPLICATE' };
        }
        throw err;
      }
    },

    async bulkCreateTeams(input) {
      return executor.withTransaction(async (tx) => {
        const codes = input.teams.map((t) => t.team_code.trim().toUpperCase());
        const existingRes = await tx.query<{ team_code: string }>(
          'SELECT team_code FROM teams WHERE team_code = ANY($1::text[])',
          [codes]
        );
        const existingSet = new Set(existingRes.rows.map((r) => String(r.team_code).toUpperCase()));
        const seen = new Set<string>();
        const skipped: Array<{ team_code: string; reason: string }> = [];
        const toInsert: Array<{
          team_code: string;
          name: string;
          starting_fund: number;
          password_hash: string;
        }> = [];

        for (const item of input.teams) {
          const code = item.team_code.trim().toUpperCase();
          if (seen.has(code)) {
            if (!input.skip_duplicates) return { ok: false as const, duplicateCode: code };
            skipped.push({ team_code: code, reason: 'Duplicate in upload batch.' });
            continue;
          }
          seen.add(code);
          if (existingSet.has(code)) {
            if (!input.skip_duplicates) return { ok: false as const, duplicateCode: code };
            skipped.push({ team_code: code, reason: 'Team ID already exists.' });
            continue;
          }
          toInsert.push({
            team_code: code,
            name: item.name.trim(),
            starting_fund: roundCurrency(item.starting_fund),
            password_hash: item.password_hash,
          });
        }

        if (toInsert.length === 0) {
          return { ok: true as const, created: [], skipped };
        }

        const insRes = await tx.query<{
          id: number;
          team_code: string;
          name: string;
          starting_fund: string | number;
        }>(
          `INSERT INTO teams (team_code, name, password_hash, cash_balance, starting_fund, state_ver)
           SELECT u.team_code, u.name, u.password_hash, u.starting_fund, u.starting_fund, 0
           FROM unnest($1::text[], $2::text[], $3::text[], $4::numeric[])
             AS u(team_code, name, password_hash, starting_fund)
           ON CONFLICT (team_code) DO NOTHING
           RETURNING id, team_code, name, starting_fund`,
          [
            toInsert.map((t) => t.team_code),
            toInsert.map((t) => t.name),
            toInsert.map((t) => t.password_hash),
            toInsert.map((t) => t.starting_fund),
          ]
        );

        const createdCodes = new Set(insRes.rows.map((r) => String(r.team_code).toUpperCase()));
        for (const t of toInsert) {
          if (!createdCodes.has(t.team_code)) {
            skipped.push({ team_code: t.team_code, reason: 'Team ID already exists.' });
          }
        }

        const created = insRes.rows.map((r) => ({
          id: Number(r.id),
          team_code: String(r.team_code),
          name: String(r.name),
          starting_fund: toMoney(r.starting_fund),
        }));

        if (created.length > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
        return { ok: true as const, created, skipped };
      });
    },

    async bulkAdjustTeamFunds(input) {
      const safeAmount = roundCurrency(input.amount);
      return executor.withTransaction(async (tx) => {
        const selectRes = input.all
          ? await tx.query<{ id: number; cash_balance: string | number; starting_fund: string | number }>(
              'SELECT id, cash_balance, starting_fund FROM teams FOR UPDATE'
            )
          : await tx.query<{ id: number; cash_balance: string | number; starting_fund: string | number }>(
              'SELECT id, cash_balance, starting_fund FROM teams WHERE id = ANY($1::int[]) FOR UPDATE',
              [Array.from(new Set(input.team_ids ?? []))]
            );

        if (selectRes.rows.length === 0) {
          return { updated: 0, updatedIds: [] };
        }

        const ids: number[] = [];
        const nextCash: number[] = [];
        const nextStarting: number[] = [];
        for (const r of selectRes.rows) {
          const id = Number(r.id);
          const cash = adjustBalance(toMoney(r.cash_balance), input.mode, safeAmount);
          const start = input.also_update_starting
            ? adjustBalance(toMoney(r.starting_fund), input.mode, safeAmount)
            : toMoney(r.starting_fund);
          ids.push(id);
          nextCash.push(cash);
          nextStarting.push(start);
        }

        await tx.query(
          `UPDATE teams AS t
           SET cash_balance = u.cash_balance,
               starting_fund = u.starting_fund,
               state_ver = t.state_ver + 1
           FROM unnest($1::int[], $2::numeric[], $3::numeric[])
             AS u(id, cash_balance, starting_fund)
           WHERE t.id = u.id`,
          [ids, nextCash, nextStarting]
        );
        await bumpVersionsTx(tx, ['admin']);
        return { updated: ids.length, updatedIds: ids };
      });
    },

    async bulkLogoutTeams(input) {
      return executor.withTransaction(async (tx) => {
        const res = input.all
          ? await tx.query<{ id: number }>(
              'UPDATE teams SET active_session_id = NULL WHERE active_session_id IS NOT NULL RETURNING id'
            )
          : await tx.query<{ id: number }>(
              `UPDATE teams
               SET active_session_id = NULL
               WHERE id = ANY($1::int[]) AND active_session_id IS NOT NULL
               RETURNING id`,
              [Array.from(new Set(input.team_ids ?? []))]
            );
        const ids = res.rows.map((r) => Number(r.id));
        if (ids.length > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
        return { logged_out: ids.length, updatedIds: ids };
      });
    },

    async bulkResetTeamPasswords(updates) {
      if (updates.length === 0) return { reset: [] };
      return executor.withTransaction(async (tx) => {
        const ids = updates.map((u) => u.id);
        const hashes = updates.map((u) => u.password_hash);
        const res = await tx.query<{ id: number; team_code: string; name: string }>(
          `UPDATE teams AS t
           SET password_hash = u.password_hash,
               active_session_id = NULL,
               state_ver = t.state_ver + 1
           FROM unnest($1::int[], $2::text[]) AS u(id, password_hash)
           WHERE t.id = u.id
           RETURNING t.id, t.team_code, t.name`,
          [ids, hashes]
        );
        const reset = res.rows.map((r) => ({
          id: Number(r.id),
          team_code: String(r.team_code),
          name: String(r.name),
        }));
        if (reset.length > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
        return { reset };
      });
    },

    async updateTeamFunds(teamId, cashBalance, startingFund) {
      return executor.withTransaction(async (tx) => {
        const curRes = await tx.query<{ cash_balance: string | number; starting_fund: string | number }>(
          'SELECT cash_balance, starting_fund FROM teams WHERE id = $1::int FOR UPDATE',
          [teamId]
        );
        if (!curRes.rows[0]) return { ok: false as const, reason: 'NOT_FOUND' as const };
        const curCash = toMoney(curRes.rows[0].cash_balance);
        const curStart = toMoney(curRes.rows[0].starting_fund);
        const nextCash = roundCurrency(cashBalance);
        const nextStart = startingFund !== undefined ? roundCurrency(startingFund) : curStart;
        if (curCash === nextCash && curStart === nextStart) {
          return { ok: true as const, changed: false };
        }
        await tx.query(
          `UPDATE teams
           SET cash_balance = $1, starting_fund = $2, state_ver = state_ver + 1
           WHERE id = $3::int`,
          [nextCash, nextStart, teamId]
        );
        await bumpVersionsTx(tx, ['admin']);
        return { ok: true as const, changed: true };
      });
    },

    async updateGlobalStartingFund(startingFund, resetCash) {
      await executor.withTransaction(async (tx) => {
        if (resetCash) {
          await tx.query(
            'UPDATE teams SET starting_fund = $1, cash_balance = $1, state_ver = state_ver + 1',
            [startingFund]
          );
        } else {
          await tx.query('UPDATE teams SET starting_fund = $1, state_ver = state_ver + 1', [
            startingFund,
          ]);
        }
        await bumpVersionsTx(tx, ['market', 'admin']);
      });
      sharedMarketCache = null;
    },

    async resetTeamPassword(teamId, passwordHash) {
      const updated = await executor.withTransaction(async (tx) => {
        const res = await tx.query(
          `UPDATE teams
           SET password_hash = $1, active_session_id = NULL, state_ver = state_ver + 1
           WHERE id = $2::int`,
          [passwordHash, teamId]
        );
        if ((res.rowCount ?? 0) === 0) return false;
        await bumpVersionsTx(tx, ['admin']);
        return true;
      });
      return updated ? { ok: true } : { ok: false, reason: 'NOT_FOUND' };
    },

    async deleteTeam(teamId) {
      return executor.withTransaction(async (tx) => {
        await tx.query('DELETE FROM round_snapshots WHERE team_id = $1::int', [teamId]);
        await tx.query('DELETE FROM trades WHERE team_id = $1::int', [teamId]);
        await tx.query('DELETE FROM holdings WHERE team_id = $1::int', [teamId]);
        const res = await tx.query('DELETE FROM teams WHERE id = $1::int', [teamId]);
        const deleted = (res.rowCount ?? 0) > 0;
        if (deleted) {
          await bumpVersionsTx(tx, ['admin']);
        }
        return { deleted };
      });
    },

    async bulkDeleteTeams(input) {
      return executor.withTransaction(async (tx) => {
        let deletedIds: number[] = [];
        if (input.all) {
          await tx.query('DELETE FROM round_snapshots');
          await tx.query('DELETE FROM trades');
          await tx.query('DELETE FROM holdings');
          const res = await tx.query<{ id: number }>('DELETE FROM teams RETURNING id');
          deletedIds = res.rows.map((r) => Number(r.id));
        } else {
          const uniqueIds = Array.from(
            new Set((input.team_ids ?? []).filter((id) => Number.isInteger(id) && id > 0))
          );
          if (uniqueIds.length === 0) {
            return { deleted: 0, deletedIds: [] };
          }
          await tx.query('DELETE FROM round_snapshots WHERE team_id = ANY($1::int[])', [uniqueIds]);
          await tx.query('DELETE FROM trades WHERE team_id = ANY($1::int[])', [uniqueIds]);
          await tx.query('DELETE FROM holdings WHERE team_id = ANY($1::int[])', [uniqueIds]);
          const res = await tx.query<{ id: number }>(
            'DELETE FROM teams WHERE id = ANY($1::int[]) RETURNING id',
            [uniqueIds]
          );
          deletedIds = res.rows.map((r) => Number(r.id));
        }
        if (deletedIds.length > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
        return { deleted: deletedIds.length, deletedIds };
      });
    },

    async getSuperAdmin() {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT id, username, password_hash, role, active_session_id, created_at
         FROM admins
         WHERE role = 'SUPER_ADMIN'
         LIMIT 1`
      );
      return res.rows[0] ? mapAdminRow(res.rows[0]) : null;
    },

    async isBootstrapLocked() {
      const res = await executor.query<{ found: number }>(
        `SELECT 1 AS found FROM admins WHERE role = 'SUPER_ADMIN' LIMIT 1`
      );
      return res.rows.length > 0;
    },

    async getAdminByUsername(username) {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT id, username, password_hash, role, active_session_id, created_at
         FROM admins
         WHERE username = $1`,
        [username]
      );
      return res.rows[0] ? mapAdminRow(res.rows[0]) : null;
    },

    async getAdminById(adminId) {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT id, username, password_hash, role, active_session_id, created_at
         FROM admins
         WHERE id = $1::int`,
        [adminId]
      );
      return res.rows[0] ? mapAdminRow(res.rows[0]) : null;
    },

    async getAdminWithSyncVersion(adminId) {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT a.id, a.username, a.password_hash, a.role, a.active_session_id, a.created_at,
                COALESCE((SELECT ver FROM cache_versions WHERE scope = 'admin'), 1) AS admin_ver,
                ms.status AS market_status,
                ms.round_ends_at AS round_ends_at
         FROM admins a
         LEFT JOIN market_state ms ON ms.id = 1
         WHERE a.id = $1::int`,
        [adminId]
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        admin: mapAdminRow(row),
        admin_ver: Number(row.admin_ver ?? 1),
        market_status: row.market_status === 'OPEN' ? 'OPEN' : 'CLOSED',
        round_ends_at: toNullableIso(row.round_ends_at),
      };
    },

    async getSyncVersions() {
      const res = await executor.query<Record<string, unknown>>(
        `SELECT
           COALESCE((SELECT ver FROM cache_versions WHERE scope = 'market'), 1) AS market_ver,
           COALESCE((SELECT ver FROM cache_versions WHERE scope = 'admin'), 1) AS admin_ver,
           ms.status AS market_status,
           ms.round_ends_at,
           ms.quiet_until,
           ms.quiet_message,
           ms.quiet_override_code,
           ms.broadcast_id,
           ms.broadcast_message,
           ms.broadcast_until
         FROM market_state ms
         WHERE ms.id = 1`
      );
      const row = res.rows[0];
      return {
        market_ver: Number(row?.market_ver ?? 1),
        admin_ver: Number(row?.admin_ver ?? 1),
        market_status: row?.market_status === 'OPEN' ? 'OPEN' : 'CLOSED',
        round_ends_at: toNullableIso(row?.round_ends_at),
        quiet_until: toNullableIso(row?.quiet_until),
        quiet_message: String(row?.quiet_message ?? ''),
        quiet_override_code:
          typeof row?.quiet_override_code === 'string' && row.quiet_override_code.length > 0
            ? row.quiet_override_code
            : null,
        broadcast_id:
          typeof row?.broadcast_id === 'string' && row.broadcast_id.length > 0
            ? row.broadcast_id
            : null,
        broadcast_message: String(row?.broadcast_message ?? ''),
        broadcast_until: toNullableIso(row?.broadcast_until),
      };
    },

    async setAdminSession(adminId, sessionId, expectedSid) {
      await executor.withTransaction(async (tx) => {
        const res =
          expectedSid !== undefined
            ? await tx.query(
                `UPDATE admins
                 SET active_session_id = $1
                 WHERE id = $2::int AND active_session_id = $3`,
                [sessionId, adminId, expectedSid]
              )
            : await tx.query(`UPDATE admins SET active_session_id = $1 WHERE id = $2::int`, [
                sessionId,
                adminId,
              ]);
        if ((res.rowCount ?? 0) > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
      });
    },

    async createAdmin(input) {
      const normalizedUsername = input.username.trim().toLowerCase();
      try {
        const created = await executor.withTransaction(async (tx) => {
          const ins = await tx.query<Record<string, unknown>>(
            `INSERT INTO admins (username, password_hash, role, active_session_id)
             VALUES ($1, $2, $3, $4)
             RETURNING id, username, password_hash, role, active_session_id, created_at`,
            [normalizedUsername, input.password_hash, input.role, input.active_session_id]
          );
          await bumpVersionsTx(tx, ['admin']);
          return mapAdminRow(ins.rows[0]);
        });
        return { ok: true, admin: created };
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          const constraint = getPgConstraint(err);
          if (constraint === 'idx_admins_single_super') {
            return { ok: false, reason: 'ALREADY_BOOTSTRAPPED' };
          }
          if (input.role === 'SUPER_ADMIN') {
            const existing = await this.getSuperAdmin();
            if (existing) return { ok: false, reason: 'ALREADY_BOOTSTRAPPED' };
          }
          return { ok: false, reason: 'DUPLICATE' };
        }
        throw err;
      }
    },

    async listAdmins() {
      const res = await executor.query<{
        id: number;
        username: string;
        role: string;
        created_at: string | Date;
      }>('SELECT id, username, role, created_at FROM admins ORDER BY role ASC, username ASC');
      return res.rows.map((r) => ({
        id: Number(r.id),
        username: String(r.username),
        role: String(r.role),
        created_at: toIso(r.created_at),
      }));
    },

    async deleteModerator(adminId) {
      await executor.withTransaction(async (tx) => {
        const res = await tx.query(
          "DELETE FROM admins WHERE id = $1::int AND role = 'MODERATOR'",
          [adminId]
        );
        if ((res.rowCount ?? 0) > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
      });
    },

    async getParticipantState(team, knownMarketVer) {
      const [shared, teamDataRes] = await Promise.all([
        loadSharedMarketSnapshot(knownMarketVer),
        executor.query<{
          holdings_json: Array<{ company_id: number; shares: number }> | string;
          trades_json:
            | Array<{
                id: number;
                ticker: string;
                side: TradeSide;
                shares: number;
                price_at_trade: string | number;
                total_amount: string | number;
                created_at: string | Date;
              }>
            | string;
        }>(
          `SELECT
             COALESCE((
               SELECT json_agg(json_build_object(
                 'company_id', h.company_id,
                 'shares', h.shares
               ))
               FROM holdings h
               WHERE h.team_id = $1::int AND h.shares > 0
             ), '[]'::json) AS holdings_json,
             COALESCE((
               SELECT json_agg(t_row ORDER BY t_row.id DESC)
               FROM (
                 SELECT tr.id, c.ticker, tr.side, tr.shares, tr.price_at_trade, tr.total_amount, tr.created_at
                 FROM trades tr
                 JOIN companies c ON c.id = tr.company_id
                 WHERE tr.team_id = $1::int
                 ORDER BY tr.id DESC
                 LIMIT 120
               ) t_row
             ), '[]'::json) AS trades_json`,
          [team.id]
        ),
      ]);

      const row = teamDataRes.rows[0];
      const rawHoldings =
        typeof row?.holdings_json === 'string'
          ? (JSON.parse(row.holdings_json) as Array<{ company_id: number; shares: number }>)
          : Array.isArray(row?.holdings_json)
          ? row.holdings_json
          : [];
      const rawTrades =
        typeof row?.trades_json === 'string'
          ? (JSON.parse(row.trades_json) as Array<{
              id: number;
              ticker: string;
              side: TradeSide;
              shares: number;
              price_at_trade: string | number;
              total_amount: string | number;
              created_at: string | Date;
            }>)
          : Array.isArray(row?.trades_json)
          ? row.trades_json
          : [];

      const companyMap = new Map(shared.allCompanies.map((c) => [c.id, c]));
      const activeCompanies = shared.allCompanies
        .filter((c) => c.is_active === 1)
        .map((c) => ({
          id: c.id,
          ticker: c.ticker,
          name: c.name,
          sector: c.sector,
          current_price: roundCurrency(c.current_price),
          previous_price: roundCurrency(c.previous_price),
        }));

      const cashBalance = roundCurrency(team.cash_balance);
      let holdingsValue = 0;
      const minimalHoldings = rawHoldings
        .map((h) => {
          const comp = companyMap.get(Number(h.company_id));
          const sharesCount = Number(h.shares);
          if (!comp || sharesCount <= 0) return null;
          const currentPrice = roundCurrency(comp.current_price);
          const marketValue = roundCurrency(sharesCount * currentPrice);
          holdingsValue = roundCurrency(holdingsValue + marketValue);
          return {
            company_id: comp.id,
            ticker: comp.ticker,
            name: comp.name,
            sector: comp.sector,
            shares: sharesCount,
            current_price: currentPrice,
            market_value: marketValue,
          };
        })
        .filter((item): item is NonNullable<typeof item> => item !== null)
        .sort((a, b) => a.ticker.localeCompare(b.ticker));

      const trades = rawTrades.map((tr) => ({
        id: Number(tr.id),
        ticker: String(tr.ticker),
        side: tr.side === 'SELL' ? ('SELL' as const) : ('BUY' as const),
        shares: Number(tr.shares),
        price_at_trade: toMoney(tr.price_at_trade),
        total_amount: toMoney(tr.total_amount),
        created_at: toIso(tr.created_at),
      }));

      return {
        market_state: {
          status: shared.marketState.status,
          announcement: shared.marketState.announcement,
          market_closes_at:
            shared.marketState.status === 'OPEN' ? shared.marketState.round_ends_at ?? null : null,
          broadcast: buildClientBroadcast(shared.marketState),
        },
        companies: activeCompanies,
        team: {
          team_code: team.team_code,
          name: team.name,
        },
        portfolio: {
          cash_balance: cashBalance,
          holdings_value: holdingsValue,
          total_equity: roundCurrency(cashBalance + holdingsValue),
          holdings: minimalHoldings,
        },
        trades,
      };
    },

    async executeTrade({ teamId, companyId, side, shares }) {
      const out = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at, updated_at
           FROM market_state
           WHERE id = 1
           FOR SHARE`
        );
        const msRow = msRes.rows[0];
        const marketStatus: MarketStatus = msRow?.status === 'OPEN' ? 'OPEN' : 'CLOSED';
        const activeRoundId = Number(msRow?.active_round_id ?? 1);
        const roundEndsAt = toNullableIso(msRow?.round_ends_at);

        if (isRoundTimerExpired(marketStatus, roundEndsAt)) {
          return {
            ok: false as const,
            status: 409 as const,
            error: 'Trading round timer has expired. Market is now closed.',
            expired: true,
          };
        }
        if (marketStatus !== 'OPEN') {
          return {
            ok: false as const,
            status: 409 as const,
            error: 'Market is currently paused. Trading is disabled.',
          };
        }

        const teamRes = await tx.query<Record<string, unknown>>(
          `SELECT id, team_code, name, password_hash, cash_balance, starting_fund,
                  active_session_id, state_ver, created_at
           FROM teams
           WHERE id = $1::int
           FOR UPDATE`,
          [teamId]
        );
        if (!teamRes.rows[0]) {
          return { ok: false as const, status: 404 as const, error: 'Team not found.' };
        }
        const team = mapTeamRow(teamRes.rows[0]);

        const compRes = await tx.query<Record<string, unknown>>(
          `SELECT id, ticker, name, sector, current_price, previous_price, is_active
           FROM companies
           WHERE id = $1::int
           FOR SHARE`,
          [companyId]
        );
        if (!compRes.rows[0] || Number(compRes.rows[0].is_active) !== 1) {
          return {
            ok: false as const,
            status: 404 as const,
            error: 'Company not found or inactive.',
          };
        }
        const company = mapCompanyRow(compRes.rows[0]);

        const holdingRes = await tx.query<{ shares: number; avg_buy_price: string | number }>(
          `SELECT shares, avg_buy_price
           FROM holdings
           WHERE team_id = $1::int AND company_id = $2::int
           FOR UPDATE`,
          [team.id, company.id]
        );
        const ownedShares = holdingRes.rows[0] ? Number(holdingRes.rows[0].shares) : 0;
        const avgBuyPrice = holdingRes.rows[0] ? toMoney(holdingRes.rows[0].avg_buy_price) : 0;

        const check = validateTradeOrder({
          side,
          shares,
          cashBalance: team.cash_balance,
          ownedShares,
          avgBuyPrice,
          price: company.current_price,
          marketStatus,
        });
        if (!check.ok) {
          return { ok: false as const, status: 400 as const, error: check.error };
        }

        const nextTeamRes =
          side === 'BUY'
            ? await tx.query<Record<string, unknown>>(
                `UPDATE teams
                 SET cash_balance = $1::numeric, state_ver = state_ver + 1
                 WHERE id = $2::int AND cash_balance + 0.000001 >= $3::numeric
                 RETURNING id, team_code, name, password_hash, cash_balance, starting_fund,
                           active_session_id, state_ver, created_at`,
                [check.nextCash, team.id, check.totalAmount]
              )
            : await tx.query<Record<string, unknown>>(
                `UPDATE teams
                 SET cash_balance = $1::numeric, state_ver = state_ver + 1
                 WHERE id = $2::int
                 RETURNING id, team_code, name, password_hash, cash_balance, starting_fund,
                           active_session_id, state_ver, created_at`,
                [check.nextCash, team.id]
              );

        if (!nextTeamRes.rows[0]) {
          return {
            ok: false as const,
            status: 400 as const,
            error: 'Insufficient cash for this order.',
          };
        }
        const updatedTeam = mapTeamRow(nextTeamRes.rows[0]);

        if (side === 'SELL') {
          const hGuardRes = await tx.query(
            `UPDATE holdings
             SET shares = $1::int, avg_buy_price = $2::numeric
             WHERE team_id = $3::int AND company_id = $4::int AND shares >= $5::int`,
            [check.nextShares, check.nextAvgBuyPrice, team.id, company.id, shares]
          );
          if ((hGuardRes.rowCount ?? 0) === 0) {
            return {
              ok: false as const,
              status: 400 as const,
              error: 'Insufficient shares for this sale.',
            };
          }
        } else {
          await tx.query(
            `INSERT INTO holdings (team_id, company_id, shares, avg_buy_price)
             VALUES ($1::int, $2::int, $3::int, $4::numeric)
             ON CONFLICT (team_id, company_id) DO UPDATE SET
               shares = EXCLUDED.shares,
               avg_buy_price = EXCLUDED.avg_buy_price`,
            [team.id, company.id, check.nextShares, check.nextAvgBuyPrice]
          );
        }

        await tx.query(
          `INSERT INTO trades (team_id, company_id, round_id, side, shares, price_at_trade, total_amount, realized_pnl)
           VALUES ($1::int, $2::int, $3::int, $4, $5::int, $6::numeric, $7::numeric, $8::numeric)`,
          [
            team.id,
            company.id,
            activeRoundId,
            side,
            shares,
            roundCurrency(company.current_price),
            check.totalAmount,
            check.realizedPnl,
          ]
        );

        await bumpVersionsTx(tx, ['admin']);

        return {
          ok: true as const,
          trade_executed: {
            side,
            ticker: company.ticker,
            shares,
            price: roundCurrency(company.current_price),
            total_amount: check.totalAmount,
          },
          updatedTeam,
        };
      });

      if (!out.ok && out.expired) {
        await this.finalizeExpiredRoundIfNeeded();
      }
      return out;
    },

    async getAdminOverview(admin, allowTeamDelete) {
      const [
        marketState,
        roundsRes,
        snapshotsRes,
        companiesRes,
        presetsRes,
        teamsRes,
        holdingsRes,
        recentTradesRes,
        teamRecentTradesRes,
        totalTradesRes,
        teamTotalsRes,
        roundCountsRes,
        moderators,
      ] = await Promise.all([
        this.getMarketState(),
        executor.query<Record<string, unknown>>(
          `SELECT id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at
           FROM rounds
           ORDER BY round_number ASC`
        ),
        executor.query<Record<string, unknown>>(
          `SELECT id, round_id, team_id, cash_balance, holdings_value, total_equity,
                  realized_pnl, unrealized_pnl, total_pnl, holdings_json, captured_at
           FROM round_snapshots`
        ),
        executor.query<Record<string, unknown>>(
          `SELECT id, ticker, name, sector, current_price, previous_price, is_active, created_at
           FROM companies
           ORDER BY sector ASC, ticker ASC`
        ),
        executor.query<Record<string, unknown>>(
          'SELECT id, name, description, prices_json, created_at FROM price_presets ORDER BY id ASC'
        ),
        executor.query<Record<string, unknown>>(
          `SELECT id, team_code, name, cash_balance, starting_fund, active_session_id, state_ver, created_at
           FROM teams
           ORDER BY team_code ASC`
        ),
        executor.query<{
          team_id: number;
          company_id: number;
          shares: number;
          avg_buy_price: string | number;
        }>('SELECT team_id, company_id, shares, avg_buy_price FROM holdings WHERE shares > 0'),
        executor.query<Record<string, unknown>>(
          `SELECT tr.id, tr.team_id, tm.team_code, tm.name AS team_name,
                  tr.round_id, r.round_number, r.title AS round_title,
                  tr.company_id, c.ticker, c.name AS company_name,
                  tr.side, tr.shares, tr.price_at_trade, tr.total_amount, tr.realized_pnl, tr.created_at
           FROM trades tr
           JOIN teams tm ON tm.id = tr.team_id
           JOIN companies c ON c.id = tr.company_id
           JOIN rounds r ON r.id = tr.round_id
           ORDER BY tr.id DESC
           LIMIT $1::int`,
          [ADMIN_OVERVIEW_RECENT_TRADES_LIMIT]
        ),
        executor.query<Record<string, unknown>>(
          `SELECT id, team_id, company_id, round_id, round_number, round_title,
                  ticker, company_name, side, shares, price_at_trade, total_amount, realized_pnl, created_at
           FROM (
             SELECT tr.id, tr.team_id, tr.company_id, tr.round_id,
                    r.round_number, r.title AS round_title,
                    c.ticker, c.name AS company_name,
                    tr.side, tr.shares, tr.price_at_trade, tr.total_amount, tr.realized_pnl, tr.created_at,
                    ROW_NUMBER() OVER (PARTITION BY tr.team_id ORDER BY tr.id DESC) AS rn
             FROM trades tr
             JOIN companies c ON c.id = tr.company_id
             JOIN rounds r ON r.id = tr.round_id
           ) ranked
           WHERE rn <= $1::int
           ORDER BY id DESC`,
          [ADMIN_OVERVIEW_TEAM_TRADES_LIMIT]
        ),
        executor.query<{ cnt: string | number }>('SELECT COUNT(*)::int AS cnt FROM trades'),
        executor.query<{
          team_id: number;
          realized_pnl: string | number;
          total_buy_volume: string | number;
          total_sell_volume: string | number;
        }>(
          `SELECT team_id,
                  COALESCE(SUM(realized_pnl), 0) AS realized_pnl,
                  COALESCE(SUM(CASE WHEN side = 'BUY' THEN total_amount ELSE 0 END), 0) AS total_buy_volume,
                  COALESCE(SUM(CASE WHEN side = 'SELL' THEN total_amount ELSE 0 END), 0) AS total_sell_volume
           FROM trades
           GROUP BY team_id`
        ),
        executor.query<{ round_id: number; cnt: string | number }>(
          'SELECT round_id, COUNT(*)::int AS cnt FROM trades GROUP BY round_id'
        ),
        admin.role === 'SUPER_ADMIN' ? this.listAdmins() : Promise.resolve([]),
      ]);

      const rounds = roundsRes.rows.map(mapRoundRow);
      const companies = companiesRes.rows.map(mapCompanyRow);
      const presets: PresetDoc[] = presetsRes.rows.map((p) => ({
        id: Number(p.id),
        name: String(p.name),
        description: String(p.description ?? ''),
        prices: parsePresetPrices(p.prices_json),
        created_at: toIso(p.created_at),
      }));

      const holdingsByTeam = new Map<number, HoldingRecord[]>();
      for (const h of holdingsRes.rows) {
        const teamId = Number(h.team_id);
        const list = holdingsByTeam.get(teamId) ?? [];
        list.push({
          company_id: Number(h.company_id),
          shares: Number(h.shares),
          avg_buy_price: toMoney(h.avg_buy_price),
        });
        holdingsByTeam.set(teamId, list);
      }

      const recentTrades: AdminTradePageRow[] = recentTradesRes.rows.map((row) => ({
        id: Number(row.id),
        team_id: Number(row.team_id),
        team_code: String(row.team_code),
        team_name: String(row.team_name),
        round_id: Number(row.round_id),
        round_number: Number(row.round_number),
        round_title: String(row.round_title),
        company_id: Number(row.company_id),
        ticker: String(row.ticker),
        company_name: String(row.company_name),
        side: row.side === 'SELL' ? 'SELL' : 'BUY',
        shares: Number(row.shares),
        price_at_trade: toMoney(row.price_at_trade),
        total_amount: toMoney(row.total_amount),
        realized_pnl: toMoney(row.realized_pnl),
        created_at: toIso(row.created_at),
      }));

      const tradesByTeam = new Map<number, TradeRecord[]>();
      for (const row of teamRecentTradesRes.rows) {
        const trade: TradeRecord = {
          id: Number(row.id),
          team_id: Number(row.team_id),
          company_id: Number(row.company_id),
          round_id: Number(row.round_id),
          round_number: Number(row.round_number),
          round_title: String(row.round_title),
          ticker: String(row.ticker),
          company_name: String(row.company_name),
          side: row.side === 'SELL' ? 'SELL' : 'BUY',
          shares: Number(row.shares),
          price_at_trade: toMoney(row.price_at_trade),
          total_amount: toMoney(row.total_amount),
          realized_pnl: toMoney(row.realized_pnl),
          created_at: toIso(row.created_at),
        };
        const list = tradesByTeam.get(trade.team_id) ?? [];
        if (list.length < ADMIN_OVERVIEW_TEAM_TRADES_LIMIT) {
          list.push(trade);
          tradesByTeam.set(trade.team_id, list);
        }
      }

      const totalsByTeam = new Map<number, PortfolioTradeTotals>();
      for (const r of teamTotalsRes.rows) {
        totalsByTeam.set(Number(r.team_id), {
          realized_pnl: toMoney(r.realized_pnl),
          total_buy_volume: toMoney(r.total_buy_volume),
          total_sell_volume: toMoney(r.total_sell_volume),
        });
      }

      const tradeCountByRound = new Map<number, number>();
      for (const r of roundCountsRes.rows) {
        tradeCountByRound.set(Number(r.round_id), Number(r.cnt));
      }

      const snapshotMap = new Map<
        string,
        {
          cash_balance: number;
          holdings_value: number;
          total_equity: number;
          realized_pnl: number;
          unrealized_pnl: number;
          total_pnl: number;
          holdings: EnrichedHolding[];
          captured_at: string;
        }
      >();
      const snapshotCountByRound = new Map<number, number>();
      for (const s of snapshotsRes.rows) {
        const roundId = Number(s.round_id);
        const teamId = Number(s.team_id);
        const rawHoldings =
          typeof s.holdings_json === 'string' ? JSON.parse(s.holdings_json) : s.holdings_json;
        snapshotMap.set(`${teamId}:${roundId}`, {
          cash_balance: toMoney(s.cash_balance),
          holdings_value: toMoney(s.holdings_value),
          total_equity: toMoney(s.total_equity),
          realized_pnl: toMoney(s.realized_pnl),
          unrealized_pnl: toMoney(s.unrealized_pnl),
          total_pnl: toMoney(s.total_pnl),
          holdings: Array.isArray(rawHoldings) ? (rawHoldings as EnrichedHolding[]) : [],
          captured_at: toIso(s.captured_at),
        });
        snapshotCountByRound.set(roundId, (snapshotCountByRound.get(roundId) ?? 0) + 1);
      }

      const activeRound =
        rounds.find((r) => r.id === marketState.active_round_id) ?? rounds[rounds.length - 1];

      const enrichedTeams = teamsRes.rows.map((row) => {
        const teamId = Number(row.id);
        const cashBalance = toMoney(row.cash_balance);
        const startingFund = toMoney(row.starting_fund);
        const teamTrades = tradesByTeam.get(teamId) ?? [];
        const portfolio = calculatePortfolioSummary({
          cashBalance,
          startingFund,
          holdings: holdingsByTeam.get(teamId) ?? [],
          companies,
          trades: teamTrades,
          tradeTotals: totalsByTeam.get(teamId) ?? {
            realized_pnl: 0,
            total_buy_volume: 0,
            total_sell_volume: 0,
          },
        });

        const roundProgress = rounds
          .map((r) => {
            const snap = snapshotMap.get(`${teamId}:${r.id}`);
            const isCurrent = activeRound?.id === r.id;
            if (snap && (!isCurrent || marketState.status === 'CLOSED')) {
              return {
                round_id: r.id,
                round_number: r.round_number,
                round_title: r.title,
                preset_name: r.preset_name,
                round_status: r.status,
                is_live: false,
                cash_balance: snap.cash_balance,
                holdings_value: snap.holdings_value,
                total_equity: snap.total_equity,
                realized_pnl: snap.realized_pnl,
                unrealized_pnl: snap.unrealized_pnl,
                total_pnl: snap.total_pnl,
                holdings: snap.holdings,
                captured_at: snap.captured_at,
              };
            }
            if (isCurrent) {
              return {
                round_id: r.id,
                round_number: r.round_number,
                round_title: r.title,
                preset_name: r.preset_name,
                round_status: r.status,
                is_live: true,
                cash_balance: portfolio.cash_balance,
                holdings_value: portfolio.holdings_value,
                total_equity: portfolio.total_equity,
                realized_pnl: portfolio.realized_pnl,
                unrealized_pnl: portfolio.unrealized_pnl,
                total_pnl: portfolio.total_pnl,
                holdings: portfolio.holdings,
                captured_at: null,
              };
            }
            return null;
          })
          .filter((x): x is NonNullable<typeof x> => x !== null);

        return {
          id: teamId,
          team_code: String(row.team_code),
          name: String(row.name),
          cash_balance: cashBalance,
          starting_fund: startingFund,
          is_online: Boolean(row.active_session_id),
          created_at: toIso(row.created_at),
          portfolio,
          round_progress: roundProgress,
          trades: teamTrades,
        };
      });

      const totalTrades = Number(totalTradesRes.rows[0]?.cnt ?? 0);
      const quietActive = isQuietModeActive(marketState.quiet_until);
      const broadcastActive = isBroadcastActive(
        marketState.broadcast_message,
        marketState.broadcast_until
      );
      return {
        admin: { id: admin.id, username: admin.username, role: admin.role },
        allow_team_delete: allowTeamDelete,
        market_state: {
          ...marketState,
          round_ends_at: marketState.status === 'OPEN' ? marketState.round_ends_at ?? null : null,
          quiet_until: quietActive ? marketState.quiet_until ?? null : null,
          quiet_message: quietActive ? marketState.quiet_message ?? '' : '',
          quiet_override_code: quietActive ? marketState.quiet_override_code ?? null : null,
          broadcast_id: broadcastActive ? marketState.broadcast_id ?? null : null,
          broadcast_message: broadcastActive ? marketState.broadcast_message ?? '' : '',
          broadcast_until: broadcastActive ? marketState.broadcast_until ?? null : null,
          server_time: nowIso(),
          round_number: activeRound?.round_number ?? 1,
          round_title: activeRound?.title ?? 'Round 1',
          active_preset_name: activeRound?.preset_name ?? 'Custom',
        },
        rounds: rounds.map((r) => ({
          ...r,
          trade_count: tradeCountByRound.get(r.id) ?? 0,
          snapshot_count: snapshotCountByRound.get(r.id) ?? 0,
        })),
        companies,
        presets,
        teams: enrichedTeams,
        recent_trades: recentTrades,
        total_trades: totalTrades,
        trades_truncated: totalTrades > recentTrades.length,
        moderators,
      };
    },

    async listAdminTrades(query) {
      const limit = Math.max(1, Math.min(200, Math.floor(query.limit)));
      const offset = Math.max(0, Math.floor(query.offset));
      const conditions: string[] = [];
      const params: unknown[] = [];

      const pushParam = (val: unknown) => {
        params.push(val);
        return `$${params.length}`;
      };

      if (query.round_number !== undefined) {
        conditions.push(`r.round_number = ${pushParam(query.round_number)}::int`);
      }
      if (query.round_id !== undefined) {
        conditions.push(`tr.round_id = ${pushParam(query.round_id)}::int`);
      }
      if (query.side !== undefined) {
        conditions.push(`tr.side = ${pushParam(query.side)}`);
      }
      if (query.company_id !== undefined) {
        conditions.push(`tr.company_id = ${pushParam(query.company_id)}::int`);
      }
      if (query.min_value !== undefined) {
        conditions.push(`tr.total_amount >= ${pushParam(query.min_value)}::numeric`);
      }
      const trimmedSearch = query.search?.trim();
      if (trimmedSearch) {
        const pattern = `%${escapeLikePattern(trimmedSearch)}%`;
        const p = pushParam(pattern);
        conditions.push(
          `(tm.team_code ILIKE ${p} ESCAPE '\\' OR tm.name ILIKE ${p} ESCAPE '\\' OR c.ticker ILIKE ${p} ESCAPE '\\' OR c.name ILIKE ${p} ESCAPE '\\')`
        );
      }

      const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
      const filterParams = [...params];
      const limitPlaceholder = `$${filterParams.length + 1}::int`;
      const offsetPlaceholder = `$${filterParams.length + 2}::int`;

      const [statsRes, rowsRes] = await Promise.all([
        executor.query<{
          cnt: number | string;
          total_volume: number | string;
          buy_volume: number | string;
          sell_volume: number | string;
          buy_count: number | string;
          sell_count: number | string;
        }>(
          `SELECT COUNT(*)::int AS cnt,
                  COALESCE(SUM(tr.total_amount), 0) AS total_volume,
                  COALESCE(SUM(CASE WHEN tr.side = 'BUY' THEN tr.total_amount ELSE 0 END), 0) AS buy_volume,
                  COALESCE(SUM(CASE WHEN tr.side = 'SELL' THEN tr.total_amount ELSE 0 END), 0) AS sell_volume,
                  COALESCE(SUM(CASE WHEN tr.side = 'BUY' THEN 1 ELSE 0 END), 0)::int AS buy_count,
                  COALESCE(SUM(CASE WHEN tr.side = 'SELL' THEN 1 ELSE 0 END), 0)::int AS sell_count
           FROM trades tr
           JOIN teams tm ON tm.id = tr.team_id
           JOIN companies c ON c.id = tr.company_id
           JOIN rounds r ON r.id = tr.round_id
           ${whereSql}`,
          filterParams
        ),
        executor.query<Record<string, unknown>>(
          `SELECT tr.id, tr.team_id, tm.team_code, tm.name AS team_name,
                  tr.round_id, r.round_number, r.title AS round_title,
                  tr.company_id, c.ticker, c.name AS company_name,
                  tr.side, tr.shares, tr.price_at_trade, tr.total_amount, tr.realized_pnl, tr.created_at
           FROM trades tr
           JOIN teams tm ON tm.id = tr.team_id
           JOIN companies c ON c.id = tr.company_id
           JOIN rounds r ON r.id = tr.round_id
           ${whereSql}
           ORDER BY tr.id DESC
           LIMIT ${limitPlaceholder} OFFSET ${offsetPlaceholder}`,
          [...filterParams, limit, offset]
        ),
      ]);

      const statsRow = statsRes.rows[0];
      const total = Number(statsRow?.cnt ?? 0);
      const trades: AdminTradePageRow[] = rowsRes.rows.map((row) => ({
        id: Number(row.id),
        team_id: Number(row.team_id),
        team_code: String(row.team_code),
        team_name: String(row.team_name),
        round_id: Number(row.round_id),
        round_number: Number(row.round_number),
        round_title: String(row.round_title),
        company_id: Number(row.company_id),
        ticker: String(row.ticker),
        company_name: String(row.company_name),
        side: row.side === 'SELL' ? 'SELL' : 'BUY',
        shares: Number(row.shares),
        price_at_trade: toMoney(row.price_at_trade),
        total_amount: toMoney(row.total_amount),
        realized_pnl: toMoney(row.realized_pnl),
        created_at: toIso(row.created_at),
      }));

      return {
        trades,
        total,
        limit,
        offset,
        has_more: offset + trades.length < total,
        stats: {
          count: total,
          total_volume: toMoney(statsRow?.total_volume),
          buy_volume: toMoney(statsRow?.buy_volume),
          sell_volume: toMoney(statsRow?.sell_volume),
          buy_count: Number(statsRow?.buy_count ?? 0),
          sell_count: Number(statsRow?.sell_count ?? 0),
        },
      };
    },

    async exportAllTrades(limit = 50_000) {
      const safeLimit = Math.max(1, Math.min(50_000, Math.floor(limit)));
      const [countRes, rowsRes] = await Promise.all([
        executor.query<{ cnt: number | string }>('SELECT COUNT(*)::int AS cnt FROM trades'),
        executor.query<Record<string, unknown>>(
          `SELECT tr.id, tr.team_id, tm.team_code, tm.name AS team_name,
                  tr.round_id, r.round_number, r.title AS round_title,
                  tr.company_id, c.ticker, c.name AS company_name,
                  tr.side, tr.shares, tr.price_at_trade, tr.total_amount, tr.realized_pnl, tr.created_at
           FROM trades tr
           JOIN teams tm ON tm.id = tr.team_id
           JOIN companies c ON c.id = tr.company_id
           JOIN rounds r ON r.id = tr.round_id
           ORDER BY tr.id ASC
           LIMIT $1::int`,
          [safeLimit]
        ),
      ]);
      const total = Number(countRes.rows[0]?.cnt ?? 0);
      const trades: ExportTradeRow[] = rowsRes.rows.map((row) => ({
        id: Number(row.id),
        team_id: Number(row.team_id),
        team_code: String(row.team_code),
        team_name: String(row.team_name),
        round_id: Number(row.round_id),
        round_number: Number(row.round_number),
        round_title: String(row.round_title),
        company_id: Number(row.company_id),
        ticker: String(row.ticker),
        company_name: String(row.company_name),
        side: row.side === 'SELL' ? 'SELL' : 'BUY',
        shares: Number(row.shares),
        price_at_trade: toMoney(row.price_at_trade),
        total_amount: toMoney(row.total_amount),
        realized_pnl: toMoney(row.realized_pnl),
        created_at: toIso(row.created_at),
      }));
      return { trades, truncated: total > trades.length };
    },

    async createRound({ title, preset_name, announcement, prices, open_immediately, duration_seconds }) {
      const out = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        const current = mapMarketStateRow(msRes.rows[0]);

        await captureRoundSnapshotsTx(tx, current.active_round_id);
        await tx.query(
          `UPDATE rounds
           SET status = 'CLOSED', closed_at = COALESCE(closed_at, NOW())
           WHERE id = $1::int`,
          [current.active_round_id]
        );

        const maxRes = await tx.query<{ max_num: number }>(
          'SELECT COALESCE(MAX(round_number), 0)::int AS max_num FROM rounds'
        );
        const nextRoundNum = Number(maxRes.rows[0]?.max_num ?? 0) + 1;
        const roundTitle = title?.trim() || `Round ${nextRoundNum}`;
        const presetLabel = preset_name?.trim() || 'Custom Shock';
        const nextAnnouncement = announcement !== undefined ? announcement : current.announcement;
        const marketStatus: MarketStatus = open_immediately ? 'OPEN' : 'CLOSED';
        const roundStatus: RoundDoc['status'] = open_immediately ? 'OPEN' : 'PENDING';
        const roundEndsAt = open_immediately ? computeEndsAt(duration_seconds) : null;

        if (prices) {
          const ids: number[] = [];
          const vals: number[] = [];
          for (const [idStr, newPrice] of Object.entries(prices)) {
            const cid = Number(idStr);
            if (Number.isInteger(cid) && cid > 0) {
              ids.push(cid);
              vals.push(roundCurrency(newPrice));
            }
          }
          if (ids.length > 0) {
            await tx.query(
              `UPDATE companies AS c
               SET previous_price = c.current_price,
                   current_price = u.new_price
               FROM unnest($1::int[], $2::numeric[]) AS u(id, new_price)
               WHERE c.id = u.id`,
              [ids, vals]
            );
          }
        }

        const insRes = await tx.query<Record<string, unknown>>(
          `INSERT INTO rounds (round_number, title, preset_name, announcement, status, opened_at)
           VALUES ($1::int, $2, $3, $4, $5, CASE WHEN $5 = 'OPEN' THEN NOW() ELSE NULL END)
           RETURNING id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at`,
          [nextRoundNum, roundTitle, presetLabel, nextAnnouncement, roundStatus]
        );
        const created = mapRoundRow(insRes.rows[0]);

        await tx.query(
          `UPDATE market_state
           SET status = $1, active_round_id = $2::int, announcement = $3,
               round_ends_at = $4::timestamptz, updated_at = NOW()
           WHERE id = 1`,
          [marketStatus, created.id, nextAnnouncement, roundEndsAt]
        );

        await bumpVersionsTx(tx, ['market', 'admin']);
        return { round: created, market_status: marketStatus, round_ends_at: roundEndsAt };
      });
      sharedMarketCache = null;
      return out;
    },

    async activateRound(roundId, openImmediately, durationSeconds) {
      const out = await executor.withTransaction(async (tx) => {
        const targetRes = await tx.query<Record<string, unknown>>(
          `SELECT id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at
           FROM rounds
           WHERE id = $1::int
           FOR UPDATE`,
          [roundId]
        );
        if (!targetRes.rows[0]) {
          return { ok: false as const, reason: 'NOT_FOUND' as const };
        }
        const target = mapRoundRow(targetRes.rows[0]);

        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        const current = mapMarketStateRow(msRes.rows[0]);

        if (current.active_round_id !== target.id) {
          await captureRoundSnapshotsTx(tx, current.active_round_id);
          await tx.query(
            `UPDATE rounds
             SET status = 'CLOSED', closed_at = COALESCE(closed_at, NOW())
             WHERE id = $1::int`,
            [current.active_round_id]
          );
        }

        const marketStatus: MarketStatus = openImmediately ? 'OPEN' : 'CLOSED';
        const nextRoundStatus: RoundDoc['status'] = openImmediately
          ? 'OPEN'
          : target.status === 'PENDING'
          ? 'PENDING'
          : 'CLOSED';
        const roundEndsAt = openImmediately ? computeEndsAt(durationSeconds) : null;

        const updatedRes = await tx.query<Record<string, unknown>>(
          `UPDATE rounds
           SET status = $1,
               opened_at = CASE WHEN $2::boolean THEN COALESCE(opened_at, NOW()) ELSE opened_at END,
               closed_at = CASE WHEN $2::boolean THEN NULL ELSE closed_at END
           WHERE id = $3::int
           RETURNING id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at`,
          [nextRoundStatus, openImmediately, target.id]
        );
        const updatedRound = mapRoundRow(updatedRes.rows[0]);

        await tx.query(
          `UPDATE market_state
           SET status = $1, active_round_id = $2::int, announcement = $3,
               round_ends_at = $4::timestamptz, updated_at = NOW()
           WHERE id = 1`,
          [marketStatus, updatedRound.id, updatedRound.announcement, roundEndsAt]
        );

        await bumpVersionsTx(tx, ['market', 'admin']);
        return {
          ok: true as const,
          round: updatedRound,
          market_status: marketStatus,
          round_ends_at: roundEndsAt,
        };
      });
      if (out.ok) {
        sharedMarketCache = null;
      }
      return out;
    },

    async resetToRoundOne({ reset_portfolios, open_immediately, prices, duration_seconds }) {
      const out = await executor.withTransaction(async (tx) => {
        const defaultAnnouncement = 'Trading opens shortly.';
        const marketStatus: MarketStatus = open_immediately ? 'OPEN' : 'CLOSED';
        const roundStatus: RoundDoc['status'] = open_immediately ? 'OPEN' : 'PENDING';
        const roundEndsAt = open_immediately ? computeEndsAt(duration_seconds) : null;

        await tx.query('SELECT id FROM market_state WHERE id = 1 FOR UPDATE');

        const firstRoundRes = await tx.query<{ id: number }>(
          'SELECT id FROM rounds ORDER BY round_number ASC LIMIT 1'
        );
        let round1Id: number;
        if (firstRoundRes.rows[0]) {
          round1Id = Number(firstRoundRes.rows[0].id);
        } else {
          const ins = await tx.query<{ id: number }>(
            `INSERT INTO rounds (id, round_number, title, preset_name, announcement, status)
             OVERRIDING SYSTEM VALUE
             VALUES (1, 1, 'Opening Round', 'Custom', $1, $2)
             RETURNING id`,
            [defaultAnnouncement, roundStatus]
          );
          round1Id = Number(ins.rows[0].id);
        }

        await tx.query(
          `UPDATE market_state
           SET status = $1, active_round_id = $2::int, announcement = $3,
               round_ends_at = $4::timestamptz,
               broadcast_id = NULL, broadcast_message = '', broadcast_until = NULL,
               updated_at = NOW()
           WHERE id = 1`,
          [marketStatus, round1Id, defaultAnnouncement, roundEndsAt]
        );

        await tx.query('DELETE FROM round_snapshots');

        if (reset_portfolios) {
          await tx.query('DELETE FROM trades');
          await tx.query('DELETE FROM holdings');
          await tx.query('UPDATE teams SET cash_balance = starting_fund, state_ver = state_ver + 1');
          await tx.query(`SELECT setval(pg_get_serial_sequence('trades', 'id'), 1, false)`);
        } else {
          await tx.query('UPDATE trades SET round_id = $1::int WHERE round_id <> $1::int', [
            round1Id,
          ]);
        }

        await tx.query('DELETE FROM rounds WHERE id <> $1::int', [round1Id]);

        const updatedRoundRes = await tx.query<Record<string, unknown>>(
          `UPDATE rounds
           SET round_number = 1,
               title = 'Opening Round',
               preset_name = 'Custom',
               announcement = $1,
               status = $2,
               opened_at = CASE WHEN $3::boolean THEN NOW() ELSE NULL END,
               closed_at = NULL
           WHERE id = $4::int
           RETURNING id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at`,
          [defaultAnnouncement, roundStatus, open_immediately, round1Id]
        );
        const round1 = mapRoundRow(updatedRoundRes.rows[0]);

        await tx.query(
          `SELECT setval(pg_get_serial_sequence('rounds', 'id'), GREATEST($1::bigint, 1), true)`,
          [round1Id]
        );

        if (prices && Object.keys(prices).length > 0) {
          const ids: number[] = [];
          const vals: number[] = [];
          for (const [idStr, newPrice] of Object.entries(prices)) {
            const cid = Number(idStr);
            if (Number.isInteger(cid) && cid > 0) {
              ids.push(cid);
              vals.push(roundCurrency(newPrice));
            }
          }
          if (ids.length > 0) {
            await tx.query(
              `UPDATE companies AS c
               SET current_price = u.new_price, previous_price = u.new_price
               FROM unnest($1::int[], $2::numeric[]) AS u(id, new_price)
               WHERE c.id = u.id`,
              [ids, vals]
            );
          }
        }
        await tx.query('UPDATE companies SET previous_price = current_price');

        await bumpVersionsTx(tx, ['market', 'admin']);
        return { round: round1, market_status: marketStatus, round_ends_at: roundEndsAt };
      });
      sharedMarketCache = null;
      return out;
    },

    async setMarketStatus(status, announcement, durationSeconds) {
      const out = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        const current = mapMarketStateRow(msRes.rows[0]);
        const nextAnnouncement = announcement !== undefined ? announcement : current.announcement;

        let computedEndsAt: string | null = null;
        if (status === 'OPEN') {
          if (durationSeconds === null) {
            computedEndsAt = null;
          } else if (typeof durationSeconds === 'number') {
            computedEndsAt = computeEndsAt(durationSeconds);
          } else if (
            current.status === 'OPEN' &&
            current.round_ends_at &&
            !isRoundTimerExpired('OPEN', current.round_ends_at)
          ) {
            computedEndsAt = current.round_ends_at;
          }
        }

        if (
          current.status === status &&
          current.announcement === nextAnnouncement &&
          sameNullableIso(current.round_ends_at, computedEndsAt)
        ) {
          return { round_ends_at: current.round_ends_at ?? null, changed: false };
        }

        await tx.query(
          `UPDATE market_state
           SET status = $1, announcement = $2, round_ends_at = $3::timestamptz, updated_at = NOW()
           WHERE id = 1`,
          [status, nextAnnouncement, computedEndsAt]
        );

        if (status === 'OPEN') {
          await tx.query(
            `UPDATE rounds
             SET status = 'OPEN',
                 announcement = $1,
                 opened_at = COALESCE(opened_at, NOW()),
                 closed_at = NULL
             WHERE id = $2::int`,
            [nextAnnouncement, current.active_round_id]
          );
        } else {
          await tx.query(
            `UPDATE rounds
             SET status = 'CLOSED',
                 announcement = $1,
                 closed_at = NOW()
             WHERE id = $2::int`,
            [nextAnnouncement, current.active_round_id]
          );
          await captureRoundSnapshotsTx(tx, current.active_round_id);
        }

        await bumpVersionsTx(tx, ['market', 'admin']);
        return { round_ends_at: computedEndsAt, changed: true };
      });
      if (out.changed) {
        sharedMarketCache = null;
      }
      return out;
    },

    async applyBulkPrices({ prices, preset_name, open_market, duration_seconds }) {
      const result = await executor.withTransaction(async (tx) => {
        const msRes = await tx.query<Record<string, unknown>>(
          `SELECT id, status, active_round_id, announcement, round_ends_at, updated_at
           FROM market_state
           WHERE id = 1
           FOR UPDATE`
        );
        const current = mapMarketStateRow(msRes.rows[0]);

        const entries = Object.entries(prices)
          .map(([idStr, newPrice]) => ({ id: Number(idStr), price: roundCurrency(newPrice) }))
          .filter((e) => Number.isInteger(e.id) && e.id > 0);

        const changedIds: number[] = [];
        const changedVals: number[] = [];
        if (entries.length > 0) {
          const existingCompRes = await tx.query<{ id: number; current_price: string | number }>(
            'SELECT id, current_price FROM companies WHERE id = ANY($1::int[]) FOR UPDATE',
            [entries.map((e) => e.id)]
          );
          const curPriceById = new Map<number, number>();
          for (const r of existingCompRes.rows) {
            curPriceById.set(Number(r.id), toMoney(r.current_price));
          }
          for (const e of entries) {
            const cur = curPriceById.get(e.id);
            if (cur !== undefined && cur !== e.price) {
              changedIds.push(e.id);
              changedVals.push(e.price);
            }
          }
        }

        let presetChanged = false;
        if (preset_name) {
          const rRes = await tx.query<{ preset_name: string }>(
            'SELECT preset_name FROM rounds WHERE id = $1::int',
            [current.active_round_id]
          );
          presetChanged = String(rRes.rows[0]?.preset_name ?? '') !== preset_name;
        }

        let nextEndsAt = current.round_ends_at ?? null;
        let marketChanged = false;
        if (open_market) {
          nextEndsAt =
            duration_seconds === null
              ? null
              : typeof duration_seconds === 'number'
              ? computeEndsAt(duration_seconds)
              : current.status === 'OPEN' && !isRoundTimerExpired('OPEN', current.round_ends_at)
              ? current.round_ends_at ?? null
              : null;
          marketChanged =
            current.status !== 'OPEN' || !sameNullableIso(current.round_ends_at, nextEndsAt);
        } else if (duration_seconds !== undefined && current.status === 'OPEN') {
          nextEndsAt = duration_seconds === null ? null : computeEndsAt(duration_seconds);
          marketChanged = !sameNullableIso(current.round_ends_at, nextEndsAt);
        }

        if (changedIds.length === 0 && !presetChanged && !marketChanged) {
          return { changed: false };
        }

        if (changedIds.length > 0) {
          await tx.query(
            `UPDATE companies AS c
             SET previous_price = c.current_price,
                 current_price = u.new_price
             FROM unnest($1::int[], $2::numeric[]) AS u(id, new_price)
             WHERE c.id = u.id`,
            [changedIds, changedVals]
          );
        }

        if (presetChanged && preset_name) {
          await tx.query('UPDATE rounds SET preset_name = $1 WHERE id = $2::int', [
            preset_name,
            current.active_round_id,
          ]);
        }

        if (open_market) {
          await tx.query(
            `UPDATE market_state
             SET status = 'OPEN', round_ends_at = $1::timestamptz, updated_at = NOW()
             WHERE id = 1`,
            [nextEndsAt]
          );
          await tx.query(
            `UPDATE rounds
             SET status = 'OPEN',
                 opened_at = COALESCE(opened_at, NOW()),
                 closed_at = NULL
             WHERE id = $1::int`,
            [current.active_round_id]
          );
        } else if (duration_seconds !== undefined && current.status === 'OPEN') {
          await tx.query(
            `UPDATE market_state
             SET round_ends_at = $1::timestamptz, updated_at = NOW()
             WHERE id = 1`,
            [nextEndsAt]
          );
        } else {
          await tx.query('UPDATE market_state SET updated_at = NOW() WHERE id = 1');
        }

        await bumpVersionsTx(tx, ['market', 'admin']);
        return { changed: true };
      });
      if (result.changed) {
        sharedMarketCache = null;
      }
      return result;
    },

    async upsertPreset(input) {
      return executor.withTransaction(async (tx) => {
        const existingRes = await tx.query<{
          id: number;
          description: string;
          prices_json: unknown;
        }>('SELECT id, description, prices_json FROM price_presets WHERE name = $1 FOR UPDATE', [
          input.name,
        ]);
        if (existingRes.rows[0]) {
          const row = existingRes.rows[0];
          const existingPrices = parsePresetPrices(row.prices_json);
          if (
            String(row.description ?? '') === input.description &&
            priceMapsEqual(existingPrices, input.prices)
          ) {
            return { changed: false };
          }
          await tx.query(
            'UPDATE price_presets SET description = $1, prices_json = $2::jsonb WHERE id = $3::int',
            [input.description, JSON.stringify(input.prices), Number(row.id)]
          );
          await bumpVersionsTx(tx, ['admin']);
          return { changed: true };
        }
        await tx.query(
          `INSERT INTO price_presets (name, description, prices_json)
           VALUES ($1, $2, $3::jsonb)`,
          [input.name, input.description, JSON.stringify(input.prices)]
        );
        await bumpVersionsTx(tx, ['admin']);
        return { changed: true };
      });
    },

    async updatePreset(presetId, patch) {
      try {
        return await executor.withTransaction(async (tx) => {
          const existingRes = await tx.query<Record<string, unknown>>(
            'SELECT id, name, description, prices_json FROM price_presets WHERE id = $1::int FOR UPDATE',
            [presetId]
          );
          if (!existingRes.rows[0]) return { ok: false as const, reason: 'NOT_FOUND' as const };
          const row = existingRes.rows[0];
          const curName = String(row.name);
          const curDesc = String(row.description ?? '');
          const curPrices = parsePresetPrices(row.prices_json);

          const nextName = patch.name !== undefined ? patch.name.trim() : curName;
          const nextDesc = patch.description !== undefined ? patch.description : curDesc;
          const nextPrices = patch.prices !== undefined ? patch.prices : curPrices;

          if (
            nextName === curName &&
            nextDesc === curDesc &&
            priceMapsEqual(curPrices, nextPrices)
          ) {
            return { ok: true as const, changed: false };
          }

          await tx.query(
            'UPDATE price_presets SET name = $1, description = $2, prices_json = $3::jsonb WHERE id = $4::int',
            [nextName, nextDesc, JSON.stringify(nextPrices), presetId]
          );
          await bumpVersionsTx(tx, ['admin']);
          return { ok: true as const, changed: true };
        });
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          return { ok: false, reason: 'DUPLICATE' };
        }
        throw err;
      }
    },

    async deletePreset(presetId) {
      await executor.withTransaction(async (tx) => {
        const res = await tx.query('DELETE FROM price_presets WHERE id = $1::int', [presetId]);
        if ((res.rowCount ?? 0) > 0) {
          await bumpVersionsTx(tx, ['admin']);
        }
      });
    },

    async createCompany(input) {
      try {
        await executor.withTransaction(async (tx) => {
          await tx.query(
            `INSERT INTO companies (ticker, name, sector, current_price, previous_price, is_active)
             VALUES ($1, $2, $3, $4, $4, 1)`,
            [input.ticker, input.name, input.sector, input.current_price]
          );
          await bumpVersionsTx(tx, ['market', 'admin']);
        });
        sharedMarketCache = null;
        return { ok: true };
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          return { ok: false, reason: 'DUPLICATE' };
        }
        throw err;
      }
    },

    async bulkImportCompanies(input) {
      const result = await executor.withTransaction(async (tx) => {
        const tickers = input.companies.map((c) => c.ticker.trim().toUpperCase());
        const existingRes = await tx.query<{
          id: number;
          ticker: string;
          current_price: string | number;
          is_active: number;
        }>(
          'SELECT id, ticker, current_price, is_active FROM companies WHERE ticker = ANY($1::text[]) FOR UPDATE',
          [tickers]
        );
        const existingByTicker = new Map<
          string,
          { id: number; current_price: number; is_active: number }
        >();
        for (const r of existingRes.rows) {
          existingByTicker.set(String(r.ticker).toUpperCase(), {
            id: Number(r.id),
            current_price: toMoney(r.current_price),
            is_active: Number(r.is_active),
          });
        }

        const seen = new Set<string>();
        const skipped: Array<{ ticker: string; reason: string }> = [];
        const toInsert: Array<{
          ticker: string;
          name: string;
          sector: string;
          price: number;
          is_active: number;
        }> = [];
        const toUpdate: Array<{
          id: number;
          name: string;
          sector: string;
          price: number;
          prev_price: number;
          is_active: number;
        }> = [];

        for (const item of input.companies) {
          const ticker = item.ticker.trim().toUpperCase();
          if (seen.has(ticker)) {
            skipped.push({ ticker, reason: 'Duplicate ticker in upload batch.' });
            continue;
          }
          seen.add(ticker);
          const price = roundCurrency(item.current_price);
          const existing = existingByTicker.get(ticker);
          if (existing) {
            if (!input.update_existing) {
              skipped.push({ ticker, reason: 'Ticker already exists.' });
              continue;
            }
            toUpdate.push({
              id: existing.id,
              name: item.name.trim(),
              sector: item.sector.trim(),
              price,
              prev_price: existing.current_price,
              is_active:
                item.is_active !== undefined ? (item.is_active ? 1 : 0) : existing.is_active,
            });
          } else {
            toInsert.push({
              ticker,
              name: item.name.trim(),
              sector: item.sector.trim(),
              price,
              is_active: item.is_active === false ? 0 : 1,
            });
          }
        }

        if (toInsert.length > 0) {
          await tx.query(
            `INSERT INTO companies (ticker, name, sector, current_price, previous_price, is_active)
             SELECT u.ticker, u.name, u.sector, u.price, u.price, u.is_active
             FROM unnest($1::text[], $2::text[], $3::text[], $4::numeric[], $5::smallint[])
               AS u(ticker, name, sector, price, is_active)
             ON CONFLICT (ticker) DO NOTHING`,
            [
              toInsert.map((c) => c.ticker),
              toInsert.map((c) => c.name),
              toInsert.map((c) => c.sector),
              toInsert.map((c) => c.price),
              toInsert.map((c) => c.is_active),
            ]
          );
        }

        if (toUpdate.length > 0) {
          await tx.query(
            `UPDATE companies AS c
             SET name = u.name,
                 sector = u.sector,
                 previous_price = u.prev_price,
                 current_price = u.price,
                 is_active = u.is_active
             FROM unnest($1::int[], $2::text[], $3::text[], $4::numeric[], $5::numeric[], $6::smallint[])
               AS u(id, name, sector, prev_price, price, is_active)
             WHERE c.id = u.id`,
            [
              toUpdate.map((c) => c.id),
              toUpdate.map((c) => c.name),
              toUpdate.map((c) => c.sector),
              toUpdate.map((c) => c.prev_price),
              toUpdate.map((c) => c.price),
              toUpdate.map((c) => c.is_active),
            ]
          );
        }

        if (toInsert.length > 0 || toUpdate.length > 0) {
          await bumpVersionsTx(tx, ['market', 'admin']);
        }
        return {
          created: toInsert.length,
          updated: toUpdate.length,
          skipped,
        };
      });
      if (result.created > 0 || result.updated > 0) {
        sharedMarketCache = null;
      }
      return result;
    },

    async updateCompany(companyId, patch) {
      try {
        const res = await executor.withTransaction(async (tx) => {
          const existingRes = await tx.query<Record<string, unknown>>(
            `SELECT id, ticker, name, sector, current_price, previous_price, is_active
             FROM companies
             WHERE id = $1::int
             FOR UPDATE`,
            [companyId]
          );
          if (!existingRes.rows[0]) return { ok: false as const, reason: 'NOT_FOUND' as const };
          const existing = mapCompanyRow(existingRes.rows[0]);
          const nextTicker = patch.ticker ? patch.ticker.toUpperCase() : existing.ticker;
          const nextName = patch.name ?? existing.name;
          const nextSector = patch.sector ?? existing.sector;
          const nextPrice =
            patch.current_price !== undefined
              ? roundCurrency(patch.current_price)
              : existing.current_price;
          const nextActive =
            patch.is_active !== undefined ? (patch.is_active ? 1 : 0) : existing.is_active;

          if (
            nextTicker === existing.ticker &&
            nextName === existing.name &&
            nextSector === existing.sector &&
            nextPrice === existing.current_price &&
            nextActive === existing.is_active
          ) {
            return { ok: true as const, changed: false };
          }

          const prevPrice =
            nextPrice !== existing.current_price ? existing.current_price : existing.previous_price;

          await tx.query(
            `UPDATE companies
             SET ticker = $1,
                 name = $2,
                 sector = $3,
                 current_price = $4::numeric,
                 previous_price = $5::numeric,
                 is_active = $6::smallint
             WHERE id = $7::int`,
            [nextTicker, nextName, nextSector, nextPrice, prevPrice, nextActive, companyId]
          );
          await bumpVersionsTx(tx, ['market', 'admin']);
          return { ok: true as const, changed: true };
        });
        if (res.ok && res.changed) {
          sharedMarketCache = null;
        }
        return res;
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          return { ok: false, reason: 'DUPLICATE' };
        }
        throw err;
      }
    },

    async deleteCompany(companyId) {
      const deleted = await executor.withTransaction(async (tx) => {
        await tx.query('DELETE FROM trades WHERE company_id = $1::int', [companyId]);
        await tx.query('DELETE FROM holdings WHERE company_id = $1::int', [companyId]);
        const res = await tx.query('DELETE FROM companies WHERE id = $1::int', [companyId]);
        const didDelete = (res.rowCount ?? 0) > 0;
        if (didDelete) {
          await bumpVersionsTx(tx, ['market', 'admin']);
        }
        return didDelete;
      });
      if (deleted) {
        sharedMarketCache = null;
      }
      return { deleted };
    },

    async exportSnapshot() {
      const exportedAt = nowIso();
      return executor.withTransaction(async (tx) => {
        const [
          msRes,
          adminsRes,
          teamsRes,
          companiesRes,
          presetsRes,
          roundsRes,
          holdingsRes,
          tradesRes,
          snapshotsRes,
        ] = await Promise.all([
          tx.query<Record<string, unknown>>(
            'SELECT id, status, active_round_id, announcement, round_ends_at, updated_at FROM market_state WHERE id = 1'
          ),
          tx.query<Record<string, unknown>>(
            'SELECT id, username, password_hash, role, created_at FROM admins ORDER BY id ASC'
          ),
          tx.query<Record<string, unknown>>(
            'SELECT id, team_code, name, password_hash, cash_balance, starting_fund, created_at FROM teams ORDER BY id ASC'
          ),
          tx.query<Record<string, unknown>>(
            'SELECT id, ticker, name, sector, current_price, previous_price, is_active, created_at FROM companies ORDER BY id ASC'
          ),
          tx.query<Record<string, unknown>>(
            'SELECT id, name, description, prices_json, created_at FROM price_presets ORDER BY id ASC'
          ),
          tx.query<Record<string, unknown>>(
            'SELECT id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at FROM rounds ORDER BY id ASC'
          ),
          tx.query<Record<string, unknown>>(
            'SELECT team_id, company_id, shares, avg_buy_price FROM holdings WHERE shares > 0 ORDER BY team_id ASC, company_id ASC'
          ),
          tx.query<Record<string, unknown>>(
            `SELECT t.id, t.team_id, t.company_id, t.round_id, c.ticker, c.name AS company_name,
                    t.side, t.shares, t.price_at_trade, t.total_amount, t.realized_pnl, t.created_at
             FROM trades t
             JOIN companies c ON c.id = t.company_id
             ORDER BY t.id ASC`
          ),
          tx.query<Record<string, unknown>>(
            `SELECT id, round_id, team_id, cash_balance, holdings_value, total_equity,
                    realized_pnl, unrealized_pnl, total_pnl, holdings_json, captured_at
             FROM round_snapshots
             ORDER BY id ASC`
          ),
        ]);

        const ms = msRes.rows[0];
        const rounds = roundsRes.rows.map((r) => ({
          id: Number(r.id),
          round_number: Number(r.round_number),
          title: String(r.title),
          preset_name: String(r.preset_name ?? 'Custom'),
          announcement: String(r.announcement ?? ''),
          status: String(r.status) as 'PENDING' | 'OPEN' | 'CLOSED',
          opened_at: toNullableIso(r.opened_at),
          closed_at: toNullableIso(r.closed_at),
          created_at: toIso(r.created_at),
        }));

        return {
          schema_version: 1,
          exported_at: exportedAt,
          source_platform: 'vercel-hono-supabase',
          market_state: {
            status: (ms ? String(ms.status) : 'CLOSED') as MarketStatus,
            active_round_id: ms ? Number(ms.active_round_id) : rounds[0]?.id ?? 1,
            announcement: ms ? String(ms.announcement ?? '') : '',
            round_ends_at: ms ? toNullableIso(ms.round_ends_at) : null,
            updated_at: ms ? toIso(ms.updated_at) : exportedAt,
          },
          admins: adminsRes.rows.map((a) => ({
            id: Number(a.id),
            username: String(a.username),
            password_hash: String(a.password_hash),
            role: String(a.role) as 'SUPER_ADMIN' | 'MODERATOR',
            created_at: toIso(a.created_at),
          })),
          teams: teamsRes.rows.map((t) => ({
            id: Number(t.id),
            team_code: String(t.team_code),
            name: String(t.name),
            password_hash: String(t.password_hash),
            cash_balance: toMoney(t.cash_balance),
            starting_fund: toMoney(t.starting_fund),
            created_at: toIso(t.created_at),
          })),
          companies: companiesRes.rows.map((c) => ({
            id: Number(c.id),
            ticker: String(c.ticker),
            name: String(c.name),
            sector: String(c.sector),
            current_price: toMoney(c.current_price),
            previous_price: toMoney(c.previous_price),
            is_active: Number(c.is_active) === 1 ? 1 : 0,
            created_at: toIso(c.created_at),
          })),
          price_presets: presetsRes.rows.map((p) => ({
            id: Number(p.id),
            name: String(p.name),
            description: String(p.description ?? ''),
            prices: parsePresetPrices(p.prices_json),
            created_at: toIso(p.created_at),
          })),
          rounds,
          holdings: holdingsRes.rows.map((h) => ({
            team_id: Number(h.team_id),
            company_id: Number(h.company_id),
            shares: Number(h.shares),
            avg_buy_price: toMoney(h.avg_buy_price),
          })),
          trades: tradesRes.rows.map((tr) => ({
            id: Number(tr.id),
            team_id: Number(tr.team_id),
            company_id: Number(tr.company_id),
            round_id: Number(tr.round_id),
            ticker: String(tr.ticker),
            company_name: String(tr.company_name),
            side: String(tr.side) as TradeSide,
            shares: Number(tr.shares),
            price_at_trade: toMoney(tr.price_at_trade),
            total_amount: toMoney(tr.total_amount),
            realized_pnl: toMoney(tr.realized_pnl),
            created_at: toIso(tr.created_at),
          })),
          round_snapshots: snapshotsRes.rows.map((s) => {
            const rawHoldings =
              typeof s.holdings_json === 'string' ? JSON.parse(s.holdings_json) : s.holdings_json;
            return {
              id: Number(s.id),
              round_id: Number(s.round_id),
              team_id: Number(s.team_id),
              cash_balance: toMoney(s.cash_balance),
              holdings_value: toMoney(s.holdings_value),
              total_equity: toMoney(s.total_equity),
              realized_pnl: toMoney(s.realized_pnl),
              unrealized_pnl: toMoney(s.unrealized_pnl),
              total_pnl: toMoney(s.total_pnl),
              holdings: normalizeSnapshotHoldings(rawHoldings),
              captured_at: toIso(s.captured_at),
            };
          }),
        };
      });
    },

    async importSnapshot(snapshot, options) {
      const summary = summarizeSnapshot(snapshot);
      if (options?.dryRun) {
        return { summary };
      }

      await executor.withTransaction(async (tx) => {
        await tx.query('DELETE FROM round_snapshots');
        await tx.query('DELETE FROM trades');
        await tx.query('DELETE FROM holdings');
        await tx.query('DELETE FROM market_state');
        await tx.query('DELETE FROM price_presets');
        await tx.query('DELETE FROM rounds');
        await tx.query('DELETE FROM companies');
        await tx.query('DELETE FROM teams');
        await tx.query('DELETE FROM admins');

        if (snapshot.admins.length > 0) {
          await tx.query(
            `INSERT INTO admins (id, username, password_hash, role, active_session_id, created_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.username, u.password_hash, u.role, NULL, u.created_at::timestamptz
             FROM unnest($1::int[], $2::text[], $3::text[], $4::text[], $5::text[])
               AS u(id, username, password_hash, role, created_at)`,
            [
              snapshot.admins.map((a) => a.id),
              snapshot.admins.map((a) => a.username.trim().toLowerCase()),
              snapshot.admins.map((a) => a.password_hash),
              snapshot.admins.map((a) => a.role),
              snapshot.admins.map((a) => normalizeUtcTimestamp(a.created_at)),
            ]
          );
        }

        if (snapshot.teams.length > 0) {
          await tx.query(
            `INSERT INTO teams (id, team_code, name, password_hash, cash_balance, starting_fund, active_session_id, state_ver, created_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.team_code, u.name, u.password_hash, u.cash_balance, u.starting_fund, NULL, 0, u.created_at::timestamptz
             FROM unnest($1::int[], $2::text[], $3::text[], $4::text[], $5::numeric[], $6::numeric[], $7::text[])
               AS u(id, team_code, name, password_hash, cash_balance, starting_fund, created_at)`,
            [
              snapshot.teams.map((t) => t.id),
              snapshot.teams.map((t) => t.team_code.trim().toUpperCase()),
              snapshot.teams.map((t) => t.name.trim()),
              snapshot.teams.map((t) => t.password_hash),
              snapshot.teams.map((t) => roundCurrency(t.cash_balance)),
              snapshot.teams.map((t) => roundCurrency(t.starting_fund)),
              snapshot.teams.map((t) => normalizeUtcTimestamp(t.created_at)),
            ]
          );
        }

        if (snapshot.companies.length > 0) {
          await tx.query(
            `INSERT INTO companies (id, ticker, name, sector, current_price, previous_price, is_active, created_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.ticker, u.name, u.sector, u.current_price, u.previous_price, u.is_active, u.created_at::timestamptz
             FROM unnest($1::int[], $2::text[], $3::text[], $4::text[], $5::numeric[], $6::numeric[], $7::smallint[], $8::text[])
               AS u(id, ticker, name, sector, current_price, previous_price, is_active, created_at)`,
            [
              snapshot.companies.map((c) => c.id),
              snapshot.companies.map((c) => c.ticker.trim().toUpperCase()),
              snapshot.companies.map((c) => c.name.trim()),
              snapshot.companies.map((c) => c.sector.trim()),
              snapshot.companies.map((c) => roundCurrency(c.current_price)),
              snapshot.companies.map((c) => roundCurrency(c.previous_price)),
              snapshot.companies.map((c) => c.is_active),
              snapshot.companies.map((c) => normalizeUtcTimestamp(c.created_at)),
            ]
          );
        }

        if (snapshot.price_presets.length > 0) {
          await tx.query(
            `INSERT INTO price_presets (id, name, description, prices_json, created_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.name, u.description, u.prices_json::jsonb, u.created_at::timestamptz
             FROM unnest($1::int[], $2::text[], $3::text[], $4::text[], $5::text[])
               AS u(id, name, description, prices_json, created_at)`,
            [
              snapshot.price_presets.map((p) => p.id),
              snapshot.price_presets.map((p) => p.name.trim()),
              snapshot.price_presets.map((p) => p.description),
              snapshot.price_presets.map((p) => JSON.stringify(p.prices)),
              snapshot.price_presets.map((p) => normalizeUtcTimestamp(p.created_at)),
            ]
          );
        }

        if (snapshot.rounds.length > 0) {
          await tx.query(
            `INSERT INTO rounds (id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.round_number, u.title, u.preset_name, u.announcement, u.status,
                    NULLIF(u.opened_at, '')::timestamptz,
                    NULLIF(u.closed_at, '')::timestamptz,
                    u.created_at::timestamptz
             FROM unnest($1::int[], $2::int[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[])
               AS u(id, round_number, title, preset_name, announcement, status, opened_at, closed_at, created_at)`,
            [
              snapshot.rounds.map((r) => r.id),
              snapshot.rounds.map((r) => r.round_number),
              snapshot.rounds.map((r) => r.title.trim()),
              snapshot.rounds.map((r) => r.preset_name),
              snapshot.rounds.map((r) => r.announcement),
              snapshot.rounds.map((r) => r.status),
              snapshot.rounds.map((r) => (r.opened_at ? normalizeUtcTimestamp(r.opened_at) : '')),
              snapshot.rounds.map((r) => (r.closed_at ? normalizeUtcTimestamp(r.closed_at) : '')),
              snapshot.rounds.map((r) => normalizeUtcTimestamp(r.created_at)),
            ]
          );
        }

        await tx.query(
          `INSERT INTO market_state (id, status, active_round_id, announcement, round_ends_at, quiet_until, quiet_message, quiet_override_code, updated_at)
           VALUES (1, $1, $2::int, $3, $4::timestamptz, NULL, '', NULL, $5::timestamptz)`,
          [
            snapshot.market_state.status,
            snapshot.market_state.active_round_id,
            snapshot.market_state.announcement,
            snapshot.market_state.round_ends_at
              ? normalizeUtcTimestamp(snapshot.market_state.round_ends_at)
              : null,
            normalizeUtcTimestamp(snapshot.market_state.updated_at),
          ]
        );

        const positiveHoldings = snapshot.holdings.filter((h) => h.shares > 0);
        if (positiveHoldings.length > 0) {
          await tx.query(
            `INSERT INTO holdings (team_id, company_id, shares, avg_buy_price)
             SELECT u.team_id, u.company_id, u.shares, u.avg_buy_price
             FROM unnest($1::int[], $2::int[], $3::int[], $4::numeric[])
               AS u(team_id, company_id, shares, avg_buy_price)`,
            [
              positiveHoldings.map((h) => h.team_id),
              positiveHoldings.map((h) => h.company_id),
              positiveHoldings.map((h) => h.shares),
              positiveHoldings.map((h) => roundCurrency(h.avg_buy_price)),
            ]
          );
        }

        if (snapshot.trades.length > 0) {
          await tx.query(
            `INSERT INTO trades (id, team_id, company_id, round_id, side, shares, price_at_trade, total_amount, realized_pnl, created_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.team_id, u.company_id, u.round_id, u.side, u.shares,
                    u.price_at_trade, u.total_amount, u.realized_pnl, u.created_at::timestamptz
             FROM unnest($1::int[], $2::int[], $3::int[], $4::int[], $5::text[], $6::int[], $7::numeric[], $8::numeric[], $9::numeric[], $10::text[])
               AS u(id, team_id, company_id, round_id, side, shares, price_at_trade, total_amount, realized_pnl, created_at)`,
            [
              snapshot.trades.map((tr) => tr.id),
              snapshot.trades.map((tr) => tr.team_id),
              snapshot.trades.map((tr) => tr.company_id),
              snapshot.trades.map((tr) => tr.round_id),
              snapshot.trades.map((tr) => tr.side),
              snapshot.trades.map((tr) => tr.shares),
              snapshot.trades.map((tr) => roundCurrency(tr.price_at_trade)),
              snapshot.trades.map((tr) => roundCurrency(tr.total_amount)),
              snapshot.trades.map((tr) => roundCurrency(tr.realized_pnl)),
              snapshot.trades.map((tr) => normalizeUtcTimestamp(tr.created_at)),
            ]
          );
        }

        if (snapshot.round_snapshots.length > 0) {
          await tx.query(
            `INSERT INTO round_snapshots (id, round_id, team_id, cash_balance, holdings_value, total_equity, realized_pnl, unrealized_pnl, total_pnl, holdings_json, captured_at)
             OVERRIDING SYSTEM VALUE
             SELECT u.id, u.round_id, u.team_id, u.cash_balance, u.holdings_value, u.total_equity,
                    u.realized_pnl, u.unrealized_pnl, u.total_pnl, u.holdings_json::jsonb, u.captured_at::timestamptz
             FROM unnest($1::int[], $2::int[], $3::int[], $4::numeric[], $5::numeric[], $6::numeric[], $7::numeric[], $8::numeric[], $9::numeric[], $10::text[], $11::text[])
               AS u(id, round_id, team_id, cash_balance, holdings_value, total_equity, realized_pnl, unrealized_pnl, total_pnl, holdings_json, captured_at)`,
            [
              snapshot.round_snapshots.map((s) => s.id),
              snapshot.round_snapshots.map((s) => s.round_id),
              snapshot.round_snapshots.map((s) => s.team_id),
              snapshot.round_snapshots.map((s) => roundCurrency(s.cash_balance)),
              snapshot.round_snapshots.map((s) => roundCurrency(s.holdings_value)),
              snapshot.round_snapshots.map((s) => roundCurrency(s.total_equity)),
              snapshot.round_snapshots.map((s) => roundCurrency(s.realized_pnl)),
              snapshot.round_snapshots.map((s) => roundCurrency(s.unrealized_pnl)),
              snapshot.round_snapshots.map((s) => roundCurrency(s.total_pnl)),
              snapshot.round_snapshots.map((s) => JSON.stringify(s.holdings)),
              snapshot.round_snapshots.map((s) => normalizeUtcTimestamp(s.captured_at)),
            ]
          );
        }

        const seqTables: Array<[string, number]> = [
          ['admins', snapshot.admins.reduce((m, r) => (r.id > m ? r.id : m), 0)],
          ['teams', snapshot.teams.reduce((m, r) => (r.id > m ? r.id : m), 0)],
          ['companies', snapshot.companies.reduce((m, r) => (r.id > m ? r.id : m), 0)],
          ['price_presets', snapshot.price_presets.reduce((m, r) => (r.id > m ? r.id : m), 0)],
          ['rounds', snapshot.rounds.reduce((m, r) => (r.id > m ? r.id : m), 0)],
          ['trades', snapshot.trades.reduce((m, r) => (r.id > m ? r.id : m), 0)],
          ['round_snapshots', snapshot.round_snapshots.reduce((m, r) => (r.id > m ? r.id : m), 0)],
        ];
        for (const [tableName, maxId] of seqTables) {
          if (maxId > 0) {
            await tx.query(`SELECT setval(pg_get_serial_sequence($1, 'id'), $2::bigint, true)`, [
              tableName,
              maxId,
            ]);
          } else {
            await tx.query(`SELECT setval(pg_get_serial_sequence($1, 'id'), 1, false)`, [
              tableName,
            ]);
          }
        }

        await bumpVersionsTx(tx, ['market', 'admin']);
      });

      sharedMarketCache = null;
      initPromise = Promise.resolve();
      return { summary };
    },
  };
}

export function createMemoryStore(): StockShocksStore {
  const teams = new Map<number, TeamDoc>();
  const admins = new Map<number, AdminDoc>();
  const rounds = new Map<number, RoundDoc>();
  const companies = new Map<number, CompanyRecord>();
  const companyCreatedAt = new Map<number, string>();
  const presets = new Map<number, PresetDoc>();
  const holdings = new Map<string, HoldingRecord>();
  const snapshots = new Map<string, RoundSnapshotDoc>();
  const trades: TradeRecord[] = [];
  const rateLimits = new Map<string, { hits: number; reset_at: number }>();

  const counters = { teams: 0, admins: 0, rounds: 1, companies: 0, presets: 0, trades: 0 };
  const syncVersions: SyncVersionsDoc = {
    market_ver: 1,
    admin_ver: 1,
    market_status: 'CLOSED',
    round_ends_at: null,
    quiet_until: null,
    quiet_message: '',
    quiet_override_code: null,
    broadcast_id: null,
    broadcast_message: '',
    broadcast_until: null,
  };
  let marketState: MarketStateDoc = {
    id: 1,
    status: 'CLOSED',
    active_round_id: 1,
    announcement: 'Trading opens shortly.',
    round_ends_at: null,
    quiet_until: null,
    quiet_message: '',
    quiet_override_code: null,
    broadcast_id: null,
    broadcast_message: '',
    broadcast_until: null,
    updated_at: nowIso(),
  };
  let initialized = false;
  let superAdminLocked = false;

  const bumpSync = (scopes: Array<'market' | 'admin'>) => {
    if (scopes.includes('market')) syncVersions.market_ver += 1;
    if (scopes.includes('admin')) syncVersions.admin_ver += 1;
    syncVersions.market_status = marketState.status;
    syncVersions.round_ends_at =
      marketState.status === 'OPEN' ? marketState.round_ends_at ?? null : null;
    syncVersions.quiet_until = marketState.quiet_until ?? null;
    syncVersions.quiet_message = marketState.quiet_message ?? '';
    syncVersions.quiet_override_code = marketState.quiet_override_code ?? null;
    syncVersions.broadcast_id = marketState.broadcast_id ?? null;
    syncVersions.broadcast_message = marketState.broadcast_message ?? '';
    syncVersions.broadcast_until = marketState.broadcast_until ?? null;
  };

  const captureSnapshots = (roundId: number) => {
    const companyList = Array.from(companies.values());
    const capturedAt = nowIso();
    for (const team of teams.values()) {
      const teamHoldings: HoldingRecord[] = [];
      for (const [k, h] of holdings.entries()) {
        if (k.startsWith(`${team.id}:`) && h.shares > 0) teamHoldings.push(h);
      }
      const teamTrades = trades.filter((t) => t.team_id === team.id);
      const summary = calculatePortfolioSummary({
        cashBalance: team.cash_balance,
        startingFund: team.starting_fund,
        holdings: teamHoldings,
        companies: companyList,
        trades: teamTrades,
      });
      snapshots.set(`${roundId}_${team.id}`, {
        id: roundId * 100000 + team.id,
        round_id: roundId,
        team_id: team.id,
        cash_balance: summary.cash_balance,
        holdings_value: summary.holdings_value,
        total_equity: summary.total_equity,
        realized_pnl: summary.realized_pnl,
        unrealized_pnl: summary.unrealized_pnl,
        total_pnl: summary.total_pnl,
        holdings: summary.holdings,
        captured_at: capturedAt,
      });
    }
  };

  return {
    async ensureInitialized() {
      if (initialized) return;
      if (!rounds.has(1)) {
        rounds.set(1, {
          id: 1,
          round_number: 1,
          title: 'Opening Round',
          preset_name: 'Custom',
          announcement: 'Trading opens shortly.',
          status: 'PENDING',
          opened_at: null,
          closed_at: null,
          created_at: nowIso(),
        });
      }
      initialized = true;
    },

    async checkRateLimit(key, maxRequests, windowSeconds) {
      const now = Math.floor(Date.now() / 1000);
      const cur = rateLimits.get(key);
      if (!cur || cur.reset_at <= now) {
        rateLimits.set(key, { hits: 1, reset_at: now + windowSeconds });
        return { allowed: true, remaining: Math.max(0, maxRequests - 1), retryAfterSeconds: 0 };
      }
      if (cur.hits >= maxRequests) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterSeconds: Math.max(1, cur.reset_at - now),
        };
      }
      cur.hits += 1;
      return {
        allowed: true,
        remaining: Math.max(0, maxRequests - cur.hits),
        retryAfterSeconds: 0,
      };
    },

    async getMarketState() {
      return {
        ...marketState,
        round_ends_at: marketState.round_ends_at ?? null,
        quiet_until: marketState.quiet_until ?? null,
        quiet_message: marketState.quiet_message ?? '',
        quiet_override_code: marketState.quiet_override_code ?? null,
        broadcast_id: marketState.broadcast_id ?? null,
        broadcast_message: marketState.broadcast_message ?? '',
        broadcast_until: marketState.broadcast_until ?? null,
      };
    },

    async finalizeExpiredRoundIfNeeded() {
      if (!isRoundTimerExpired(marketState.status, marketState.round_ends_at)) {
        return false;
      }
      const ts = nowIso();
      marketState = { ...marketState, status: 'CLOSED', round_ends_at: null, updated_at: ts };
      const r = rounds.get(marketState.active_round_id);
      if (r) {
        r.status = 'CLOSED';
        r.closed_at = ts;
      }
      captureSnapshots(marketState.active_round_id);
      bumpSync(['market', 'admin']);
      return true;
    },

    async updateTimer(input) {
      if (isRoundTimerExpired(marketState.status, marketState.round_ends_at)) {
        await this.finalizeExpiredRoundIfNeeded();
      }
      const calc = computeNextTimerValue(marketState, input);
      if (!calc.ok) return calc;
      const nextStatus: MarketStatus = calc.shouldOpen ? 'OPEN' : marketState.status;
      const ts = nowIso();
      marketState = {
        ...marketState,
        status: nextStatus,
        round_ends_at: nextStatus === 'OPEN' ? calc.nextEndsAt : null,
        updated_at: ts,
      };
      if (calc.shouldOpen) {
        const r = rounds.get(marketState.active_round_id);
        if (r) {
          r.status = 'OPEN';
          r.opened_at = r.opened_at ?? ts;
          r.closed_at = null;
        }
      }
      bumpSync(['market', 'admin']);
      return { ok: true, status: nextStatus, round_ends_at: marketState.round_ends_at ?? null };
    },

    async updateQuietMode(input) {
      const calc = computeNextQuietState(marketState, input);
      if (!calc.ok) return calc;
      marketState = {
        ...marketState,
        quiet_until: calc.nextUntil,
        quiet_message: calc.nextMessage,
        quiet_override_code: calc.nextCode,
        updated_at: nowIso(),
      };
      bumpSync(['market', 'admin']);
      return {
        ok: true,
        active: calc.active,
        quiet_until: calc.nextUntil,
        quiet_message: calc.nextMessage,
        quiet_override_code: calc.nextCode,
      };
    },

    async updateBroadcast(input) {
      const calc = computeNextBroadcastState(marketState, input);
      if (!calc.ok) return calc;
      marketState = {
        ...marketState,
        broadcast_id: calc.nextId,
        broadcast_message: calc.nextMessage,
        broadcast_until: calc.nextUntil,
        announcement: calc.nextAnnouncement,
        updated_at: nowIso(),
      };
      const round = rounds.get(marketState.active_round_id);
      if (round) {
        round.announcement = calc.nextAnnouncement;
      }
      bumpSync(['market', 'admin']);
      return {
        ok: true,
        active: calc.active,
        broadcast_id: calc.nextId,
        broadcast_message: calc.nextMessage,
        broadcast_until: calc.nextUntil,
      };
    },

    async getTeamByCode(teamCode) {
      for (const t of teams.values()) {
        if (t.team_code === teamCode) return { ...t };
      }
      return null;
    },

    async getTeamById(teamId) {
      const t = teams.get(teamId);
      return t ? { ...t } : null;
    },

    async getTeamsByIds(ids) {
      const unique = Array.from(new Set(ids));
      return unique
        .map((id) => teams.get(id))
        .filter((t): t is TeamDoc => Boolean(t))
        .sort((a, b) => a.team_code.localeCompare(b.team_code))
        .map((t) => ({ id: t.id, team_code: t.team_code, name: t.name }));
    },

    async getTeamWithSyncVersion(teamId) {
      const t = teams.get(teamId);
      return t
        ? {
            team: { ...t },
            market_ver: syncVersions.market_ver,
            market_status: marketState.status,
            round_ends_at:
              marketState.status === 'OPEN' ? marketState.round_ends_at ?? null : null,
            quiet_until: marketState.quiet_until ?? null,
            quiet_message: marketState.quiet_message ?? '',
            quiet_override_code: marketState.quiet_override_code ?? null,
            broadcast_id: marketState.broadcast_id ?? null,
            broadcast_message: marketState.broadcast_message ?? '',
            broadcast_until: marketState.broadcast_until ?? null,
          }
        : null;
    },

    async setTeamSession(teamId, sessionId, expectedSid) {
      const t = teams.get(teamId);
      if (!t) return;
      if (expectedSid === undefined || t.active_session_id === expectedSid) {
        t.active_session_id = sessionId;
        bumpSync(['admin']);
      }
    },

    async createTeam(input) {
      for (const t of teams.values()) {
        if (t.team_code === input.team_code) return { ok: false, reason: 'DUPLICATE' };
      }
      const id = ++counters.teams;
      teams.set(id, {
        id,
        team_code: input.team_code,
        name: input.name,
        password_hash: input.password_hash,
        cash_balance: input.starting_fund,
        starting_fund: input.starting_fund,
        active_session_id: null,
        state_ver: 0,
        created_at: nowIso(),
      });
      bumpSync(['admin']);
      return { ok: true };
    },

    async bulkCreateTeams(input) {
      const existingCodes = new Set(
        Array.from(teams.values()).map((t) => t.team_code.toUpperCase())
      );
      const seen = new Set<string>();
      const created: Array<{ id: number; team_code: string; name: string; starting_fund: number }> =
        [];
      const skipped: Array<{ team_code: string; reason: string }> = [];
      const ts = nowIso();

      const pending: Array<{
        team_code: string;
        name: string;
        starting_fund: number;
        password_hash: string;
      }> = [];
      for (const item of input.teams) {
        const code = item.team_code.trim().toUpperCase();
        if (seen.has(code)) {
          if (!input.skip_duplicates) return { ok: false, duplicateCode: code };
          skipped.push({ team_code: code, reason: 'Duplicate in upload batch.' });
          continue;
        }
        seen.add(code);
        if (existingCodes.has(code)) {
          if (!input.skip_duplicates) return { ok: false, duplicateCode: code };
          skipped.push({ team_code: code, reason: 'Team ID already exists.' });
          continue;
        }
        pending.push({ ...item, team_code: code });
      }

      for (const item of pending) {
        const id = ++counters.teams;
        teams.set(id, {
          id,
          team_code: item.team_code,
          name: item.name,
          password_hash: item.password_hash,
          cash_balance: item.starting_fund,
          starting_fund: item.starting_fund,
          active_session_id: null,
          state_ver: 0,
          created_at: ts,
        });
        created.push({
          id,
          team_code: item.team_code,
          name: item.name,
          starting_fund: item.starting_fund,
        });
      }
      if (created.length > 0) bumpSync(['admin']);
      return { ok: true, created, skipped };
    },

    async bulkAdjustTeamFunds(input) {
      const targets = input.all
        ? Array.from(teams.values())
        : Array.from(new Set(input.team_ids ?? []))
            .map((id) => teams.get(id))
            .filter((t): t is TeamDoc => Boolean(t));
      const updatedIds: number[] = [];
      for (const t of targets) {
        t.cash_balance = adjustBalance(t.cash_balance, input.mode, input.amount);
        if (input.also_update_starting) {
          t.starting_fund = adjustBalance(t.starting_fund, input.mode, input.amount);
        }
        t.state_ver = (t.state_ver ?? 0) + 1;
        updatedIds.push(t.id);
      }
      if (updatedIds.length > 0) bumpSync(['admin']);
      return { updated: updatedIds.length, updatedIds };
    },

    async bulkLogoutTeams(input) {
      const targets = input.all
        ? Array.from(teams.values())
        : Array.from(new Set(input.team_ids ?? []))
            .map((id) => teams.get(id))
            .filter((t): t is TeamDoc => Boolean(t));
      const updatedIds: number[] = [];
      for (const t of targets) {
        if (t.active_session_id) {
          t.active_session_id = null;
          updatedIds.push(t.id);
        }
      }
      if (updatedIds.length > 0) bumpSync(['admin']);
      return { logged_out: updatedIds.length, updatedIds };
    },

    async bulkResetTeamPasswords(updates) {
      const reset: Array<{ id: number; team_code: string; name: string }> = [];
      for (const u of updates) {
        const t = teams.get(u.id);
        if (!t) continue;
        t.password_hash = u.password_hash;
        t.active_session_id = null;
        t.state_ver = (t.state_ver ?? 0) + 1;
        reset.push({ id: t.id, team_code: t.team_code, name: t.name });
      }
      if (reset.length > 0) bumpSync(['admin']);
      return { reset };
    },

    async updateTeamFunds(teamId, cashBalance, startingFund) {
      const t = teams.get(teamId);
      if (!t) return { ok: false, reason: 'NOT_FOUND' };
      const nextCash = roundCurrency(cashBalance);
      const nextStart =
        startingFund !== undefined ? roundCurrency(startingFund) : roundCurrency(t.starting_fund);
      if (roundCurrency(t.cash_balance) === nextCash && roundCurrency(t.starting_fund) === nextStart) {
        return { ok: true, changed: false };
      }
      t.cash_balance = nextCash;
      t.starting_fund = nextStart;
      t.state_ver = (t.state_ver ?? 0) + 1;
      bumpSync(['admin']);
      return { ok: true, changed: true };
    },

    async updateGlobalStartingFund(startingFund, resetCash) {
      for (const t of teams.values()) {
        t.starting_fund = startingFund;
        if (resetCash) t.cash_balance = startingFund;
        t.state_ver = (t.state_ver ?? 0) + 1;
      }
      bumpSync(['market', 'admin']);
    },

    async resetTeamPassword(teamId, passwordHash) {
      const t = teams.get(teamId);
      if (!t) return { ok: false, reason: 'NOT_FOUND' };
      t.password_hash = passwordHash;
      t.active_session_id = null;
      t.state_ver = (t.state_ver ?? 0) + 1;
      bumpSync(['admin']);
      return { ok: true };
    },

    async deleteTeam(teamId) {
      const existed = teams.delete(teamId);
      if (!existed) return { deleted: false };
      for (const k of Array.from(holdings.keys())) {
        if (k.startsWith(`${teamId}:`)) holdings.delete(k);
      }
      for (const k of Array.from(snapshots.keys())) {
        if (k.endsWith(`_${teamId}`)) snapshots.delete(k);
      }
      for (let i = trades.length - 1; i >= 0; i--) {
        if (trades[i].team_id === teamId) trades.splice(i, 1);
      }
      bumpSync(['admin']);
      return { deleted: true };
    },

    async bulkDeleteTeams(input) {
      const targetIds = input.all
        ? Array.from(teams.keys())
        : Array.from(
            new Set((input.team_ids ?? []).filter((id) => Number.isInteger(id) && id > 0))
          );
      const deletedIds: number[] = [];
      for (const teamId of targetIds) {
        if (teams.delete(teamId)) {
          deletedIds.push(teamId);
          for (const k of Array.from(holdings.keys())) {
            if (k.startsWith(`${teamId}:`)) holdings.delete(k);
          }
          for (const k of Array.from(snapshots.keys())) {
            if (k.endsWith(`_${teamId}`)) snapshots.delete(k);
          }
        }
      }
      if (deletedIds.length > 0) {
        const deletedSet = new Set(deletedIds);
        for (let i = trades.length - 1; i >= 0; i--) {
          if (deletedSet.has(trades[i].team_id)) trades.splice(i, 1);
        }
        bumpSync(['admin']);
      }
      return { deleted: deletedIds.length, deletedIds };
    },

    async getSuperAdmin() {
      for (const a of admins.values()) {
        if (a.role === 'SUPER_ADMIN') return { ...a };
      }
      return null;
    },

    async isBootstrapLocked() {
      if (superAdminLocked) return true;
      for (const a of admins.values()) {
        if (a.role === 'SUPER_ADMIN') return true;
      }
      return false;
    },

    async getAdminByUsername(username) {
      for (const a of admins.values()) {
        if (a.username === username) return { ...a };
      }
      return null;
    },

    async getAdminById(adminId) {
      const a = admins.get(adminId);
      return a ? { ...a } : null;
    },

    async getAdminWithSyncVersion(adminId) {
      const a = admins.get(adminId);
      return a
        ? {
            admin: { ...a },
            admin_ver: syncVersions.admin_ver,
            market_status: marketState.status,
            round_ends_at:
              marketState.status === 'OPEN' ? marketState.round_ends_at ?? null : null,
          }
        : null;
    },

    async getSyncVersions() {
      return { ...syncVersions };
    },

    async setAdminSession(adminId, sessionId, expectedSid) {
      const a = admins.get(adminId);
      if (!a) return;
      if (expectedSid === undefined || a.active_session_id === expectedSid) {
        a.active_session_id = sessionId;
        bumpSync(['admin']);
      }
    },

    async createAdmin(input) {
      const normalizedUsername = input.username.trim().toLowerCase();
      if (input.role === 'SUPER_ADMIN' && superAdminLocked) {
        return { ok: false, reason: 'ALREADY_BOOTSTRAPPED' };
      }
      for (const a of admins.values()) {
        if (input.role === 'SUPER_ADMIN' && a.role === 'SUPER_ADMIN') {
          superAdminLocked = true;
          return { ok: false, reason: 'ALREADY_BOOTSTRAPPED' };
        }
        if (a.username === normalizedUsername) return { ok: false, reason: 'DUPLICATE' };
      }
      const id = ++counters.admins;
      const admin: AdminDoc = {
        id,
        username: normalizedUsername,
        password_hash: input.password_hash,
        role: input.role,
        active_session_id: input.active_session_id,
        created_at: nowIso(),
      };
      admins.set(id, admin);
      if (input.role === 'SUPER_ADMIN') {
        superAdminLocked = true;
      }
      bumpSync(['admin']);
      return { ok: true, admin: { ...admin } };
    },

    async listAdmins() {
      return Array.from(admins.values())
        .sort((a, b) =>
          a.role === b.role ? a.username.localeCompare(b.username) : a.role.localeCompare(b.role)
        )
        .map((a) => ({ id: a.id, username: a.username, role: a.role, created_at: a.created_at }));
    },

    async deleteModerator(adminId) {
      const a = admins.get(adminId);
      if (a?.role === 'MODERATOR') {
        admins.delete(adminId);
        bumpSync(['admin']);
      }
    },

    async getParticipantState(team) {
      const allCompanies = Array.from(companies.values()).sort((a, b) =>
        a.sector === b.sector ? a.ticker.localeCompare(b.ticker) : a.sector.localeCompare(b.sector)
      );
      const companyMap = new Map(allCompanies.map((c) => [c.id, c]));
      const activeCompanies = allCompanies
        .filter((c) => c.is_active === 1)
        .map((c) => ({
          id: c.id,
          ticker: c.ticker,
          name: c.name,
          sector: c.sector,
          current_price: roundCurrency(c.current_price),
          previous_price: roundCurrency(c.previous_price),
        }));

      const teamHoldings: HoldingRecord[] = [];
      for (const [k, h] of holdings.entries()) {
        if (k.startsWith(`${team.id}:`) && h.shares > 0) teamHoldings.push({ ...h });
      }

      const allTeamTrades = trades
        .filter((t) => t.team_id === team.id)
        .sort((a, b) => b.id - a.id);

      const teamTrades = allTeamTrades.slice(0, 120).map((t) => {
        const comp = companyMap.get(t.company_id);
        return {
          id: t.id,
          ticker: comp?.ticker ?? t.ticker ?? '',
          side: t.side,
          shares: t.shares,
          price_at_trade: roundCurrency(t.price_at_trade),
          total_amount: roundCurrency(t.total_amount),
          created_at: t.created_at,
        };
      });

      const cashBalance = roundCurrency(team.cash_balance);
      let holdingsValue = 0;
      const minimalHoldings = teamHoldings
        .map((h) => {
          const comp = companyMap.get(h.company_id);
          if (!comp || h.shares <= 0) return null;
          const currentPrice = roundCurrency(comp.current_price);
          const marketValue = roundCurrency(h.shares * currentPrice);
          holdingsValue = roundCurrency(holdingsValue + marketValue);
          return {
            company_id: comp.id,
            ticker: comp.ticker,
            name: comp.name,
            sector: comp.sector,
            shares: h.shares,
            current_price: currentPrice,
            market_value: marketValue,
          };
        })
        .filter((item): item is NonNullable<typeof item> => item !== null)
        .sort((a, b) => a.ticker.localeCompare(b.ticker));

      return {
        market_state: {
          status: marketState.status,
          announcement: marketState.announcement,
          market_closes_at:
            marketState.status === 'OPEN' ? marketState.round_ends_at ?? null : null,
          broadcast: buildClientBroadcast(marketState),
        },
        companies: activeCompanies,
        team: {
          team_code: team.team_code,
          name: team.name,
        },
        portfolio: {
          cash_balance: cashBalance,
          holdings_value: holdingsValue,
          total_equity: roundCurrency(cashBalance + holdingsValue),
          holdings: minimalHoldings,
        },
        trades: teamTrades,
      };
    },

    async executeTrade({ teamId, companyId, side, shares }) {
      if (isRoundTimerExpired(marketState.status, marketState.round_ends_at)) {
        await this.finalizeExpiredRoundIfNeeded();
        return {
          ok: false,
          status: 409,
          error: 'Trading round timer has expired. Market is now closed.',
          expired: true,
        };
      }
      if (marketState.status !== 'OPEN') {
        return {
          ok: false,
          status: 409,
          error: 'Market is currently paused. Trading is disabled.',
        };
      }
      const team = teams.get(teamId);
      if (!team) return { ok: false, status: 404, error: 'Team not found.' };
      const company = companies.get(companyId);
      if (!company || company.is_active !== 1) {
        return { ok: false, status: 404, error: 'Company not found or inactive.' };
      }
      const hKey = `${teamId}:${companyId}`;
      const holding = holdings.get(hKey) ?? {
        company_id: companyId,
        shares: 0,
        avg_buy_price: 0,
      };

      const check = validateTradeOrder({
        side,
        shares,
        cashBalance: team.cash_balance,
        ownedShares: holding.shares,
        avgBuyPrice: holding.avg_buy_price,
        price: company.current_price,
        marketStatus: marketState.status,
      });
      if (!check.ok) return { ok: false, status: 400, error: check.error };

      team.cash_balance = check.nextCash;
      team.state_ver = (team.state_ver ?? 0) + 1;
      holdings.set(hKey, {
        company_id: companyId,
        shares: check.nextShares,
        avg_buy_price: check.nextAvgBuyPrice,
      });

      const tradeId = ++counters.trades;
      trades.push({
        id: tradeId,
        team_id: teamId,
        company_id: companyId,
        round_id: marketState.active_round_id,
        ticker: company.ticker,
        company_name: company.name,
        side,
        shares,
        price_at_trade: roundCurrency(company.current_price),
        total_amount: check.totalAmount,
        realized_pnl: check.realizedPnl,
        created_at: nowIso(),
      });
      bumpSync(['admin']);

      return {
        ok: true,
        trade_executed: {
          side,
          ticker: company.ticker,
          shares,
          price: roundCurrency(company.current_price),
          total_amount: check.totalAmount,
        },
        updatedTeam: { ...team },
      };
    },

    async getAdminOverview(admin, allowTeamDelete) {
      const roundList = Array.from(rounds.values()).sort(
        (a, b) => a.round_number - b.round_number
      );
      const companyList = Array.from(companies.values()).sort((a, b) =>
        a.sector === b.sector ? a.ticker.localeCompare(b.ticker) : a.sector.localeCompare(b.sector)
      );
      const companyMap = new Map(companyList.map((c) => [c.id, c]));
      const roundMap = new Map(roundList.map((r) => [r.id, r]));

      const allTradeList: AdminTradePageRow[] = trades
        .map((t) => {
          const tm = teams.get(t.team_id);
          const comp = companyMap.get(t.company_id);
          const round = t.round_id ? roundMap.get(t.round_id) : undefined;
          return {
            id: Number(t.id),
            team_id: Number(t.team_id),
            team_code: tm?.team_code ?? `TEAM-${t.team_id}`,
            team_name: tm?.name ?? '',
            round_id: Number(t.round_id ?? 1),
            round_number: Number(round?.round_number ?? 1),
            round_title: round?.title ?? 'Round 1',
            company_id: Number(t.company_id),
            ticker: comp?.ticker ?? t.ticker ?? '',
            company_name: comp?.name ?? t.company_name ?? '',
            side: t.side,
            shares: Number(t.shares),
            price_at_trade: roundCurrency(t.price_at_trade),
            total_amount: roundCurrency(t.total_amount),
            realized_pnl: roundCurrency(t.realized_pnl),
            created_at: t.created_at,
          };
        })
        .sort((a, b) => b.id - a.id);

      const totalsByTeam = new Map<number, PortfolioTradeTotals>();
      const tradeCountByRound = new Map<number, number>();
      const tradesByTeam = new Map<number, TradeRecord[]>();

      for (const t of allTradeList) {
        const totals = totalsByTeam.get(t.team_id) ?? {
          realized_pnl: 0,
          total_buy_volume: 0,
          total_sell_volume: 0,
        };
        totals.realized_pnl = roundCurrency(totals.realized_pnl + (t.realized_pnl || 0));
        if (t.side === 'BUY') {
          totals.total_buy_volume = roundCurrency(totals.total_buy_volume + t.total_amount);
        } else {
          totals.total_sell_volume = roundCurrency(totals.total_sell_volume + t.total_amount);
        }
        totalsByTeam.set(t.team_id, totals);
        if (t.round_id) {
          tradeCountByRound.set(t.round_id, (tradeCountByRound.get(t.round_id) ?? 0) + 1);
        }

        const teamList = tradesByTeam.get(t.team_id) ?? [];
        if (teamList.length < ADMIN_OVERVIEW_TEAM_TRADES_LIMIT) {
          teamList.push(t);
          tradesByTeam.set(t.team_id, teamList);
        }
      }

      const recentTrades = allTradeList.slice(0, ADMIN_OVERVIEW_RECENT_TRADES_LIMIT);

      const snapshotCountByRound = new Map<number, number>();
      for (const snap of snapshots.values()) {
        snapshotCountByRound.set(
          snap.round_id,
          (snapshotCountByRound.get(snap.round_id) ?? 0) + 1
        );
      }

      const activeRound =
        roundList.find((r) => r.id === marketState.active_round_id) ??
        roundList[roundList.length - 1];

      const enrichedTeams = Array.from(teams.values())
        .sort((a, b) => a.team_code.localeCompare(b.team_code))
        .map((t) => {
          const teamHoldings: HoldingRecord[] = [];
          for (const [k, h] of holdings.entries()) {
            if (k.startsWith(`${t.id}:`) && h.shares > 0) teamHoldings.push(h);
          }
          const teamTrades = tradesByTeam.get(t.id) ?? [];
          const portfolio = calculatePortfolioSummary({
            cashBalance: t.cash_balance,
            startingFund: t.starting_fund,
            holdings: teamHoldings,
            companies: companyList,
            trades: teamTrades,
            tradeTotals: totalsByTeam.get(t.id) ?? {
              realized_pnl: 0,
              total_buy_volume: 0,
              total_sell_volume: 0,
            },
          });

          const roundProgress = roundList
            .map((r) => {
              const snap = snapshots.get(`${r.id}_${t.id}`);
              const isCurrent = activeRound?.id === r.id;
              if (snap && (!isCurrent || marketState.status === 'CLOSED')) {
                return {
                  round_id: r.id,
                  round_number: r.round_number,
                  round_title: r.title,
                  preset_name: r.preset_name,
                  round_status: r.status,
                  is_live: false,
                  cash_balance: snap.cash_balance,
                  holdings_value: snap.holdings_value,
                  total_equity: snap.total_equity,
                  realized_pnl: snap.realized_pnl,
                  unrealized_pnl: snap.unrealized_pnl,
                  total_pnl: snap.total_pnl,
                  holdings: snap.holdings,
                  captured_at: snap.captured_at,
                };
              }
              if (isCurrent) {
                return {
                  round_id: r.id,
                  round_number: r.round_number,
                  round_title: r.title,
                  preset_name: r.preset_name,
                  round_status: r.status,
                  is_live: true,
                  cash_balance: portfolio.cash_balance,
                  holdings_value: portfolio.holdings_value,
                  total_equity: portfolio.total_equity,
                  realized_pnl: portfolio.realized_pnl,
                  unrealized_pnl: portfolio.unrealized_pnl,
                  total_pnl: portfolio.total_pnl,
                  holdings: portfolio.holdings,
                  captured_at: null,
                };
              }
              return null;
            })
            .filter((x): x is NonNullable<typeof x> => x !== null);

          return {
            id: t.id,
            team_code: t.team_code,
            name: t.name,
            cash_balance: t.cash_balance,
            starting_fund: t.starting_fund,
            is_online: Boolean(t.active_session_id),
            created_at: t.created_at,
            portfolio,
            round_progress: roundProgress,
            trades: teamTrades,
          };
        });

      const moderators = admin.role === 'SUPER_ADMIN' ? await this.listAdmins() : [];

      const quietActive = isQuietModeActive(marketState.quiet_until);
      const broadcastActive = isBroadcastActive(
        marketState.broadcast_message,
        marketState.broadcast_until
      );
      return {
        admin: { id: admin.id, username: admin.username, role: admin.role },
        allow_team_delete: allowTeamDelete,
        market_state: {
          ...marketState,
          round_ends_at:
            marketState.status === 'OPEN' ? marketState.round_ends_at ?? null : null,
          quiet_until: quietActive ? marketState.quiet_until ?? null : null,
          quiet_message: quietActive ? marketState.quiet_message ?? '' : '',
          quiet_override_code: quietActive ? marketState.quiet_override_code ?? null : null,
          broadcast_id: broadcastActive ? marketState.broadcast_id ?? null : null,
          broadcast_message: broadcastActive ? marketState.broadcast_message ?? '' : '',
          broadcast_until: broadcastActive ? marketState.broadcast_until ?? null : null,
          server_time: nowIso(),
          round_number: activeRound?.round_number ?? 1,
          round_title: activeRound?.title ?? 'Round 1',
          active_preset_name: activeRound?.preset_name ?? 'Custom',
        },
        rounds: roundList.map((r) => ({
          ...r,
          trade_count: tradeCountByRound.get(r.id) ?? 0,
          snapshot_count: snapshotCountByRound.get(r.id) ?? 0,
        })),
        companies: companyList,
        presets: Array.from(presets.values()).sort((a, b) => a.id - b.id),
        teams: enrichedTeams,
        recent_trades: recentTrades,
        total_trades: allTradeList.length,
        trades_truncated: allTradeList.length > recentTrades.length,
        moderators,
      };
    },

    async listAdminTrades(query) {
      const limit = Math.max(1, Math.min(200, Math.floor(query.limit)));
      const offset = Math.max(0, Math.floor(query.offset));
      const allEnriched: AdminTradePageRow[] = [...trades]
        .sort((a, b) => b.id - a.id)
        .map((tr) => {
          const tm = teams.get(tr.team_id);
          const comp = companies.get(tr.company_id);
          const r = tr.round_id ? rounds.get(tr.round_id) : undefined;
          return {
            id: Number(tr.id),
            team_id: Number(tr.team_id),
            team_code: tm?.team_code ?? `TEAM-${tr.team_id}`,
            team_name: tm?.name ?? '',
            round_id: Number(tr.round_id ?? 1),
            round_number: Number(r?.round_number ?? 1),
            round_title: r?.title ?? 'Round 1',
            company_id: Number(tr.company_id),
            ticker: comp?.ticker ?? tr.ticker ?? '',
            company_name: comp?.name ?? tr.company_name ?? '',
            side: tr.side,
            shares: Number(tr.shares),
            price_at_trade: roundCurrency(Number(tr.price_at_trade)),
            total_amount: roundCurrency(Number(tr.total_amount)),
            realized_pnl: roundCurrency(Number(tr.realized_pnl)),
            created_at: tr.created_at,
          };
        });
      return filterAndStatTrades(allEnriched, { ...query, limit, offset });
    },

    async exportAllTrades(limit = 50_000) {
      const sorted = [...trades].sort((a, b) => a.id - b.id);
      const truncated = sorted.length > limit;
      const rows = (truncated ? sorted.slice(0, limit) : sorted).map((tr) => {
        const tm = teams.get(tr.team_id);
        const comp = companies.get(tr.company_id);
        const r = tr.round_id ? rounds.get(tr.round_id) : undefined;
        return {
          id: Number(tr.id),
          team_id: Number(tr.team_id),
          team_code: tm?.team_code ?? `TEAM-${tr.team_id}`,
          team_name: tm?.name ?? '',
          round_id: Number(tr.round_id ?? 1),
          round_number: Number(r?.round_number ?? 1),
          round_title: r?.title ?? 'Round 1',
          company_id: Number(tr.company_id),
          ticker: comp?.ticker ?? tr.ticker ?? '',
          company_name: comp?.name ?? tr.company_name ?? '',
          side: tr.side,
          shares: Number(tr.shares),
          price_at_trade: roundCurrency(Number(tr.price_at_trade)),
          total_amount: roundCurrency(Number(tr.total_amount)),
          realized_pnl: roundCurrency(Number(tr.realized_pnl)),
          created_at: tr.created_at,
        };
      });
      return { trades: rows, truncated };
    },

    async createRound({
      title,
      preset_name,
      announcement,
      prices,
      open_immediately,
      duration_seconds,
    }) {
      captureSnapshots(marketState.active_round_id);
      const prev = rounds.get(marketState.active_round_id);
      if (prev) {
        prev.status = 'CLOSED';
        prev.closed_at = prev.closed_at ?? nowIso();
      }
      const roundId = ++counters.rounds;
      let maxNum = 0;
      for (const r of rounds.values()) {
        if (r.round_number > maxNum) maxNum = r.round_number;
      }
      const nextNum = maxNum + 1;
      const nextAnnouncement =
        announcement !== undefined ? announcement : marketState.announcement;
      const marketStatus: MarketStatus = open_immediately ? 'OPEN' : 'CLOSED';
      const roundEndsAt = open_immediately ? computeEndsAt(duration_seconds) : null;

      const created: RoundDoc = {
        id: roundId,
        round_number: nextNum,
        title: title || `Round ${nextNum}`,
        preset_name: preset_name || 'Custom Shock',
        announcement: nextAnnouncement,
        status: open_immediately ? 'OPEN' : 'PENDING',
        opened_at: open_immediately ? nowIso() : null,
        closed_at: null,
        created_at: nowIso(),
      };
      rounds.set(roundId, created);

      if (prices) {
        for (const [idStr, newPrice] of Object.entries(prices)) {
          const companyId = Number(idStr);
          const comp = companies.get(companyId);
          if (comp) {
            comp.previous_price = comp.current_price;
            comp.current_price = roundCurrency(newPrice);
          }
        }
      }

      marketState = {
        ...marketState,
        id: 1,
        status: marketStatus,
        active_round_id: roundId,
        announcement: nextAnnouncement,
        round_ends_at: roundEndsAt,
        updated_at: nowIso(),
      };
      bumpSync(['market', 'admin']);
      return { round: { ...created }, market_status: marketStatus, round_ends_at: roundEndsAt };
    },

    async activateRound(roundId, openImmediately, durationSeconds) {
      const target = rounds.get(roundId);
      if (!target) return { ok: false, reason: 'NOT_FOUND' };
      if (marketState.active_round_id !== target.id) {
        captureSnapshots(marketState.active_round_id);
        const prev = rounds.get(marketState.active_round_id);
        if (prev) {
          prev.status = 'CLOSED';
          prev.closed_at = prev.closed_at ?? nowIso();
        }
      }
      const marketStatus: MarketStatus = openImmediately ? 'OPEN' : 'CLOSED';
      const roundEndsAt = openImmediately ? computeEndsAt(durationSeconds) : null;
      target.status = openImmediately
        ? 'OPEN'
        : target.status === 'PENDING'
        ? 'PENDING'
        : 'CLOSED';
      if (openImmediately) {
        target.opened_at = target.opened_at ?? nowIso();
        target.closed_at = null;
      }
      marketState = {
        ...marketState,
        id: 1,
        status: marketStatus,
        active_round_id: target.id,
        announcement: target.announcement,
        round_ends_at: roundEndsAt,
        updated_at: nowIso(),
      };
      bumpSync(['market', 'admin']);
      return {
        ok: true,
        round: { ...target },
        market_status: marketStatus,
        round_ends_at: roundEndsAt,
      };
    },

    async resetToRoundOne({ reset_portfolios, open_immediately, prices, duration_seconds }) {
      const defaultAnnouncement = 'Trading opens shortly.';
      const marketStatus: MarketStatus = open_immediately ? 'OPEN' : 'CLOSED';
      const roundEndsAt = open_immediately ? computeEndsAt(duration_seconds) : null;
      const roundStatus: RoundDoc['status'] = open_immediately ? 'OPEN' : 'PENDING';
      const timestamp = nowIso();

      const sorted = Array.from(rounds.values()).sort((a, b) => a.round_number - b.round_number);
      const round1Id = sorted[0]?.id ?? 1;
      const round1: RoundDoc = {
        id: round1Id,
        round_number: 1,
        title: 'Opening Round',
        preset_name: 'Custom',
        announcement: defaultAnnouncement,
        status: roundStatus,
        opened_at: open_immediately ? timestamp : null,
        closed_at: null,
        created_at: sorted[0]?.created_at ?? timestamp,
      };
      rounds.clear();
      rounds.set(round1Id, round1);
      counters.rounds = round1Id;
      snapshots.clear();

      if (reset_portfolios) {
        trades.length = 0;
        holdings.clear();
        counters.trades = 0;
        for (const t of teams.values()) {
          t.cash_balance = t.starting_fund;
          t.state_ver = (t.state_ver ?? 0) + 1;
        }
      } else {
        for (const tr of trades) {
          tr.round_id = round1Id;
        }
      }

      for (const comp of companies.values()) {
        const override = prices?.[String(comp.id)];
        const nextPrice = override !== undefined ? roundCurrency(override) : comp.current_price;
        comp.current_price = nextPrice;
        comp.previous_price = nextPrice;
      }

      marketState = {
        ...marketState,
        id: 1,
        status: marketStatus,
        active_round_id: round1Id,
        announcement: defaultAnnouncement,
        round_ends_at: roundEndsAt,
        broadcast_id: null,
        broadcast_message: '',
        broadcast_until: null,
        updated_at: timestamp,
      };
      bumpSync(['market', 'admin']);
      return { round: { ...round1 }, market_status: marketStatus, round_ends_at: roundEndsAt };
    },

    async setMarketStatus(status, announcement, durationSeconds) {
      const nextAnnouncement =
        announcement !== undefined ? announcement : marketState.announcement;
      let nextEndsAt: string | null = null;
      if (status === 'OPEN') {
        if (durationSeconds === null) {
          nextEndsAt = null;
        } else if (typeof durationSeconds === 'number') {
          nextEndsAt = computeEndsAt(durationSeconds);
        } else if (
          marketState.status === 'OPEN' &&
          marketState.round_ends_at &&
          !isRoundTimerExpired(marketState.status, marketState.round_ends_at)
        ) {
          nextEndsAt = marketState.round_ends_at;
        }
      }
      if (
        marketState.status === status &&
        marketState.announcement === nextAnnouncement &&
        sameNullableIso(marketState.round_ends_at, nextEndsAt)
      ) {
        return { round_ends_at: marketState.round_ends_at ?? null, changed: false };
      }

      marketState = {
        ...marketState,
        status,
        announcement: nextAnnouncement,
        round_ends_at: nextEndsAt,
        updated_at: nowIso(),
      };
      const round = rounds.get(marketState.active_round_id);
      if (round) {
        round.status = status;
        round.announcement = nextAnnouncement;
        if (status === 'OPEN') {
          round.opened_at = round.opened_at ?? nowIso();
          round.closed_at = null;
        } else {
          round.closed_at = nowIso();
          captureSnapshots(round.id);
        }
      }
      bumpSync(['market', 'admin']);
      return { round_ends_at: nextEndsAt, changed: true };
    },

    async applyBulkPrices({ prices, preset_name, open_market, duration_seconds }) {
      let priceChanged = false;
      for (const [idStr, newPrice] of Object.entries(prices)) {
        const comp = companies.get(Number(idStr));
        const nextVal = roundCurrency(newPrice);
        if (comp && comp.current_price !== nextVal) {
          priceChanged = true;
        }
      }

      const round = rounds.get(marketState.active_round_id);
      const presetChanged = Boolean(round && preset_name && round.preset_name !== preset_name);

      let nextEndsAt = marketState.round_ends_at ?? null;
      let marketChanged = false;
      if (open_market) {
        nextEndsAt =
          duration_seconds === null
            ? null
            : typeof duration_seconds === 'number'
            ? computeEndsAt(duration_seconds)
            : marketState.status === 'OPEN' &&
              !isRoundTimerExpired(marketState.status, marketState.round_ends_at)
            ? marketState.round_ends_at ?? null
            : null;
        marketChanged =
          marketState.status !== 'OPEN' || !sameNullableIso(marketState.round_ends_at, nextEndsAt);
      } else if (duration_seconds !== undefined && marketState.status === 'OPEN') {
        nextEndsAt = duration_seconds === null ? null : computeEndsAt(duration_seconds);
        marketChanged = !sameNullableIso(marketState.round_ends_at, nextEndsAt);
      }

      if (!priceChanged && !presetChanged && !marketChanged) {
        return { changed: false };
      }

      for (const [idStr, newPrice] of Object.entries(prices)) {
        const comp = companies.get(Number(idStr));
        const nextVal = roundCurrency(newPrice);
        if (comp && comp.current_price !== nextVal) {
          comp.previous_price = comp.current_price;
          comp.current_price = nextVal;
        }
      }
      if (round && preset_name) round.preset_name = preset_name;
      if (open_market) {
        marketState = {
          ...marketState,
          status: 'OPEN',
          round_ends_at: nextEndsAt,
          updated_at: nowIso(),
        };
        if (round) {
          round.status = 'OPEN';
          round.opened_at = round.opened_at ?? nowIso();
          round.closed_at = null;
        }
      } else if (duration_seconds !== undefined && marketState.status === 'OPEN') {
        marketState = { ...marketState, round_ends_at: nextEndsAt, updated_at: nowIso() };
      } else {
        marketState = { ...marketState, updated_at: nowIso() };
      }
      bumpSync(['market', 'admin']);
      return { changed: true };
    },

    async upsertPreset(input) {
      for (const p of presets.values()) {
        if (p.name === input.name) {
          if (p.description === input.description && priceMapsEqual(p.prices, input.prices)) {
            return { changed: false };
          }
          p.description = input.description;
          p.prices = { ...input.prices };
          bumpSync(['admin']);
          return { changed: true };
        }
      }
      const id = ++counters.presets;
      presets.set(id, {
        id,
        name: input.name,
        description: input.description,
        prices: { ...input.prices },
        created_at: nowIso(),
      });
      bumpSync(['admin']);
      return { changed: true };
    },

    async updatePreset(presetId, patch) {
      const preset = presets.get(presetId);
      if (!preset) return { ok: false, reason: 'NOT_FOUND' };
      const nextName = patch.name ?? preset.name;
      if (nextName !== preset.name) {
        for (const other of presets.values()) {
          if (other.id !== presetId && other.name === nextName) {
            return { ok: false, reason: 'DUPLICATE' };
          }
        }
      }
      const nextDesc = patch.description ?? preset.description;
      const nextPrices = patch.prices ?? preset.prices;
      if (
        nextName === preset.name &&
        nextDesc === preset.description &&
        priceMapsEqual(preset.prices, nextPrices)
      ) {
        return { ok: true, changed: false };
      }
      preset.name = nextName;
      preset.description = nextDesc;
      preset.prices = { ...nextPrices };
      bumpSync(['admin']);
      return { ok: true, changed: true };
    },

    async deletePreset(presetId) {
      if (presets.delete(presetId)) {
        bumpSync(['admin']);
      }
    },

    async createCompany(input) {
      for (const c of companies.values()) {
        if (c.ticker === input.ticker) return { ok: false, reason: 'DUPLICATE' };
      }
      const id = ++counters.companies;
      companies.set(id, {
        id,
        ticker: input.ticker,
        name: input.name,
        sector: input.sector,
        current_price: input.current_price,
        previous_price: input.current_price,
        is_active: 1,
      });
      companyCreatedAt.set(id, nowIso());
      bumpSync(['market', 'admin']);
      return { ok: true };
    },

    async bulkImportCompanies(input) {
      const byTicker = new Map(
        Array.from(companies.values()).map((c) => [c.ticker.toUpperCase(), c])
      );
      const seen = new Set<string>();
      let created = 0;
      let updated = 0;
      const skipped: Array<{ ticker: string; reason: string }> = [];
      const ts = nowIso();

      for (const item of input.companies) {
        const ticker = item.ticker.trim().toUpperCase();
        if (seen.has(ticker)) {
          skipped.push({ ticker, reason: 'Duplicate ticker in upload batch.' });
          continue;
        }
        seen.add(ticker);
        const price = roundCurrency(item.current_price);
        const existing = byTicker.get(ticker);
        if (existing) {
          if (input.update_existing) {
            existing.name = item.name.trim();
            existing.sector = item.sector.trim();
            existing.previous_price = existing.current_price;
            existing.current_price = price;
            if (item.is_active !== undefined) existing.is_active = item.is_active ? 1 : 0;
            updated += 1;
          } else {
            skipped.push({ ticker, reason: 'Ticker already exists.' });
          }
        } else {
          const id = ++counters.companies;
          const next: CompanyRecord = {
            id,
            ticker,
            name: item.name.trim(),
            sector: item.sector.trim(),
            current_price: price,
            previous_price: price,
            is_active: item.is_active === false ? 0 : 1,
          };
          companies.set(id, next);
          companyCreatedAt.set(id, ts);
          byTicker.set(ticker, next);
          created += 1;
        }
      }
      if (created > 0 || updated > 0) bumpSync(['market', 'admin']);
      return { created, updated, skipped };
    },

    async updateCompany(companyId, patch) {
      const comp = companies.get(companyId);
      if (!comp) return { ok: false, reason: 'NOT_FOUND' };
      const nextTicker = patch.ticker ? patch.ticker.toUpperCase() : comp.ticker;
      if (nextTicker !== comp.ticker) {
        for (const other of companies.values()) {
          if (other.id !== companyId && other.ticker === nextTicker) {
            return { ok: false, reason: 'DUPLICATE' };
          }
        }
      }
      const nextName = patch.name ?? comp.name;
      const nextSector = patch.sector ?? comp.sector;
      const nextPrice =
        patch.current_price !== undefined ? roundCurrency(patch.current_price) : comp.current_price;
      const nextActive =
        patch.is_active !== undefined ? (patch.is_active ? 1 : 0) : comp.is_active;

      if (
        nextTicker === comp.ticker &&
        nextName === comp.name &&
        nextSector === comp.sector &&
        nextPrice === comp.current_price &&
        nextActive === comp.is_active
      ) {
        return { ok: true, changed: false };
      }

      comp.ticker = nextTicker;
      comp.name = nextName;
      comp.sector = nextSector;
      if (nextPrice !== comp.current_price) {
        comp.previous_price = comp.current_price;
        comp.current_price = nextPrice;
      }
      comp.is_active = nextActive;
      bumpSync(['market', 'admin']);
      return { ok: true, changed: true };
    },

    async deleteCompany(companyId) {
      const existed = companies.delete(companyId);
      if (!existed) return { deleted: false };
      companyCreatedAt.delete(companyId);
      for (const k of Array.from(holdings.keys())) {
        if (k.endsWith(`:${companyId}`)) holdings.delete(k);
      }
      for (let i = trades.length - 1; i >= 0; i--) {
        if (trades[i].company_id === companyId) trades.splice(i, 1);
      }
      bumpSync(['market', 'admin']);
      return { deleted: true };
    },

    async exportSnapshot() {
      const exportedAt = nowIso();
      const companyList = Array.from(companies.values()).sort((a, b) => a.id - b.id);
      const companyMap = new Map(companyList.map((c) => [c.id, c]));

      const allHoldings: MigrationSnapshot['holdings'] = [];
      for (const [key, h] of holdings.entries()) {
        if (h.shares <= 0) continue;
        const [teamIdStr] = key.split(':');
        const teamId = Number(teamIdStr);
        allHoldings.push({
          team_id: teamId,
          company_id: h.company_id,
          shares: h.shares,
          avg_buy_price: roundCurrency(h.avg_buy_price),
        });
      }
      allHoldings.sort((a, b) =>
        a.team_id === b.team_id ? a.company_id - b.company_id : a.team_id - b.team_id
      );

      return {
        schema_version: 1,
        exported_at: exportedAt,
        source_platform: 'vercel-hono-supabase',
        market_state: {
          status: marketState.status,
          active_round_id: marketState.active_round_id,
          announcement: marketState.announcement,
          round_ends_at: marketState.round_ends_at ?? null,
          updated_at: marketState.updated_at,
        },
        admins: Array.from(admins.values())
          .sort((a, b) => a.id - b.id)
          .map((a) => ({
            id: a.id,
            username: a.username,
            password_hash: a.password_hash,
            role: a.role,
            created_at: a.created_at,
          })),
        teams: Array.from(teams.values())
          .sort((a, b) => a.id - b.id)
          .map((t) => ({
            id: t.id,
            team_code: t.team_code,
            name: t.name,
            password_hash: t.password_hash,
            cash_balance: roundCurrency(t.cash_balance),
            starting_fund: roundCurrency(t.starting_fund),
            created_at: t.created_at,
          })),
        companies: companyList.map((c) => ({
          id: c.id,
          ticker: c.ticker,
          name: c.name,
          sector: c.sector,
          current_price: roundCurrency(c.current_price),
          previous_price: roundCurrency(c.previous_price),
          is_active: c.is_active === 1 ? 1 : 0,
          created_at: companyCreatedAt.get(c.id) ?? exportedAt,
        })),
        price_presets: Array.from(presets.values())
          .sort((a, b) => a.id - b.id)
          .map((p) => ({
            id: p.id,
            name: p.name,
            description: p.description,
            prices: { ...p.prices },
            created_at: p.created_at,
          })),
        rounds: Array.from(rounds.values())
          .sort((a, b) => a.id - b.id)
          .map((r) => ({
            id: r.id,
            round_number: r.round_number,
            title: r.title,
            preset_name: r.preset_name,
            announcement: r.announcement,
            status: r.status,
            opened_at: r.opened_at,
            closed_at: r.closed_at,
            created_at: r.created_at,
          })),
        holdings: allHoldings,
        trades: [...trades]
          .sort((a, b) => a.id - b.id)
          .map((tr) => {
            const comp = companyMap.get(tr.company_id);
            const ticker = comp?.ticker ?? tr.ticker;
            const companyName = comp?.name ?? tr.company_name;
            return {
              id: tr.id,
              team_id: tr.team_id,
              company_id: tr.company_id,
              round_id: tr.round_id ?? marketState.active_round_id,
              ...(ticker ? { ticker } : {}),
              ...(companyName ? { company_name: companyName } : {}),
              side: tr.side,
              shares: tr.shares,
              price_at_trade: roundCurrency(tr.price_at_trade),
              total_amount: roundCurrency(tr.total_amount),
              realized_pnl: roundCurrency(tr.realized_pnl),
              created_at: tr.created_at,
            };
          }),
        round_snapshots: Array.from(snapshots.values())
          .sort((a, b) => a.id - b.id)
          .map((s) => ({
            id: s.id,
            round_id: s.round_id,
            team_id: s.team_id,
            cash_balance: roundCurrency(s.cash_balance),
            holdings_value: roundCurrency(s.holdings_value),
            total_equity: roundCurrency(s.total_equity),
            realized_pnl: roundCurrency(s.realized_pnl),
            unrealized_pnl: roundCurrency(s.unrealized_pnl),
            total_pnl: roundCurrency(s.total_pnl),
            holdings: normalizeSnapshotHoldings(s.holdings),
            captured_at: s.captured_at,
          })),
      };
    },

    async importSnapshot(snapshot, options) {
      const summary = summarizeSnapshot(snapshot);
      if (options?.dryRun) {
        return { summary };
      }

      admins.clear();
      teams.clear();
      companies.clear();
      companyCreatedAt.clear();
      presets.clear();
      rounds.clear();
      holdings.clear();
      snapshots.clear();
      trades.length = 0;

      const companyMap = new Map(snapshot.companies.map((c) => [c.id, c]));

      for (const a of snapshot.admins) {
        admins.set(a.id, {
          id: a.id,
          username: a.username.trim().toLowerCase(),
          password_hash: a.password_hash,
          role: a.role,
          active_session_id: null,
          created_at: a.created_at,
        });
      }
      if (snapshot.admins.some((a) => a.role === 'SUPER_ADMIN')) {
        superAdminLocked = true;
      }
      for (const t of snapshot.teams) {
        teams.set(t.id, {
          id: t.id,
          team_code: t.team_code.trim().toUpperCase(),
          name: t.name.trim(),
          password_hash: t.password_hash,
          cash_balance: roundCurrency(t.cash_balance),
          starting_fund: roundCurrency(t.starting_fund),
          active_session_id: null,
          state_ver: 0,
          created_at: t.created_at,
        });
      }
      for (const c of snapshot.companies) {
        companies.set(c.id, {
          id: c.id,
          ticker: c.ticker.trim().toUpperCase(),
          name: c.name.trim(),
          sector: c.sector.trim(),
          current_price: roundCurrency(c.current_price),
          previous_price: roundCurrency(c.previous_price),
          is_active: c.is_active,
        });
        companyCreatedAt.set(c.id, c.created_at);
      }
      for (const p of snapshot.price_presets) {
        presets.set(p.id, {
          id: p.id,
          name: p.name.trim(),
          description: p.description,
          prices: { ...p.prices },
          created_at: p.created_at,
        });
      }
      for (const r of snapshot.rounds) {
        rounds.set(r.id, {
          id: r.id,
          round_number: r.round_number,
          title: r.title.trim(),
          preset_name: r.preset_name,
          announcement: r.announcement,
          status: r.status,
          opened_at: r.opened_at,
          closed_at: r.closed_at,
          created_at: r.created_at,
        });
      }
      marketState = {
        id: 1,
        status: snapshot.market_state.status,
        active_round_id: snapshot.market_state.active_round_id,
        announcement: snapshot.market_state.announcement,
        round_ends_at: snapshot.market_state.round_ends_at ?? null,
        quiet_until: null,
        quiet_message: '',
        quiet_override_code: null,
        updated_at: snapshot.market_state.updated_at,
      };
      for (const h of snapshot.holdings) {
        if (h.shares <= 0) continue;
        holdings.set(`${h.team_id}:${h.company_id}`, {
          company_id: h.company_id,
          shares: h.shares,
          avg_buy_price: roundCurrency(h.avg_buy_price),
        });
      }
      for (const tr of snapshot.trades) {
        const comp = companyMap.get(tr.company_id);
        trades.push({
          id: tr.id,
          team_id: tr.team_id,
          company_id: tr.company_id,
          round_id: tr.round_id,
          ticker: tr.ticker ?? comp?.ticker,
          company_name: tr.company_name ?? comp?.name,
          side: tr.side,
          shares: tr.shares,
          price_at_trade: roundCurrency(tr.price_at_trade),
          total_amount: roundCurrency(tr.total_amount),
          realized_pnl: roundCurrency(tr.realized_pnl),
          created_at: tr.created_at,
        });
      }
      for (const s of snapshot.round_snapshots) {
        snapshots.set(`${s.round_id}_${s.team_id}`, {
          id: s.id,
          round_id: s.round_id,
          team_id: s.team_id,
          cash_balance: roundCurrency(s.cash_balance),
          holdings_value: roundCurrency(s.holdings_value),
          total_equity: roundCurrency(s.total_equity),
          realized_pnl: roundCurrency(s.realized_pnl),
          unrealized_pnl: roundCurrency(s.unrealized_pnl),
          total_pnl: roundCurrency(s.total_pnl),
          holdings: s.holdings as EnrichedHolding[],
          captured_at: s.captured_at,
        });
      }

      const maxId = (rows: Array<{ id: number }>) =>
        rows.reduce((m, r) => (r.id > m ? r.id : m), 0);
      counters.admins = maxId(snapshot.admins);
      counters.teams = maxId(snapshot.teams);
      counters.companies = maxId(snapshot.companies);
      counters.presets = maxId(snapshot.price_presets);
      counters.rounds = maxId(snapshot.rounds);
      counters.trades = maxId(snapshot.trades);
      initialized = true;
      bumpSync(['market', 'admin']);
      return { summary };
    },
  };
}
