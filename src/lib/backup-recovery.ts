import type { PgExecutor, PgQueryClient } from './supabase.js';
import {
  normalizeSnapshotHoldings,
  summarizeSnapshot,
  type MigrationSnapshot,
  type MigrationSummary,
} from './migration.js';
import { roundCurrency, type MarketStatus, type TradeSide } from './trading.js';

function nowIso(): string {
  return new Date().toISOString();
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

export async function exportSnapshotPg(executor: PgExecutor): Promise<MigrationSnapshot> {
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
}

export async function importSnapshotPg(
  executor: PgExecutor,
  snapshot: MigrationSnapshot,
  options: { dryRun?: boolean } | undefined,
  bumpVersionsTx: (tx: PgQueryClient, scopes: Array<'market' | 'admin'>) => Promise<void>,
  onImported: () => void
): Promise<{ summary: MigrationSummary }> {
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

  onImported();
  return { summary };
}
