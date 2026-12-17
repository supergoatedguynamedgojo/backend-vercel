import test from 'node:test';
import assert from 'node:assert/strict';
import { PGlite } from '@electric-sql/pglite';
import { createVercelApp } from './application.js';
import { createMemoryStore, createSupabaseStore, isMissingTableError } from './lib/store.js';
import { createPgliteExecutor } from './lib/supabase.js';

function createTestApp() {
  const store = createMemoryStore();
  return createVercelApp({
    store,
    sessionSecret: 'vercel-test-secret-32-characters-min',
    allowTeamDelete: false,
  });
}

test('Vercel Supabase Backend: security hardening, open CORS, ETag 304, hidden round info, dynamic rounds, snapshots, single-session kick', async () => {
  const app = createTestApp();

  // 0. Root & Health + security headers + open CORS
  const rootRes = await app.fetch(new Request('http://localhost/'));
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get('access-control-allow-origin'), '*');
  const rootData = (await rootRes.json()) as { ok: boolean; app: string; platform: string };
  assert.equal(rootData.ok, true);
  assert.equal(rootData.app, 'Stock Shocks');
  assert.equal(rootData.platform, 'vercel-hono-supabase');

  const healthRes = await app.fetch(new Request('http://localhost/api/health'));
  assert.equal(healthRes.status, 200);
  assert.equal(healthRes.headers.get('access-control-allow-origin'), '*');
  assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(healthRes.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
  const healthData = (await healthRes.json()) as {
    ok: boolean;
    app: string;
    event: string;
    platform: string;
  };
  assert.equal(healthData.ok, true);
  assert.equal(healthData.app, 'Stock Shocks');
  assert.equal(healthData.event, 'ACE');
  assert.equal(healthData.platform, 'vercel-hono-supabase');

  // 0b. Reject bad content-type, oversized body, and .strict() shadow fields
  const badCtRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
    })
  );
  assert.equal(badCtRes.status, 415);

  const oversizedRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: 'x'.repeat(70_000),
    })
  );
  assert.equal(oversizedRes.status, 413);

  const shadowFieldRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword', role: 'SUPER_ADMIN' }),
    })
  );
  assert.equal(shadowFieldRes.status, 400);

  // 1. Bootstrap Super Admin
  const bootRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
    })
  );
  assert.equal(bootRes.status, 201);
  const { token: adminToken } = (await bootRes.json()) as { token: string };

  // 2. Empty DB + ETag 304 check
  const initOverviewRes = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminToken}` },
    })
  );
  assert.equal(initOverviewRes.status, 200);
  const etag = initOverviewRes.headers.get('etag');
  assert.ok(etag);
  const initOverview = (await initOverviewRes.json()) as {
    companies: Array<{ id: number }>;
    presets: Array<{ id: number }>;
  };
  assert.equal(initOverview.companies.length, 0);
  assert.equal(initOverview.presets.length, 0);

  const cachedOverviewRes = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: {
        Authorization: `Bearer ${adminToken}`,
        'If-None-Match': etag,
      },
    })
  );
  assert.equal(cachedOverviewRes.status, 304);

  // 3. Create company & team
  const createCompanyRes = await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        ticker: 'ACE',
        name: 'Apex Capital Holdings',
        sector: 'Finance',
        current_price: 145,
      }),
    })
  );
  assert.equal(createCompanyRes.status, 201);

  const createTeamRes = await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        team_code: 'TEAM-01',
        name: 'Nebula Capital',
        password: 'teampassword1',
        starting_fund: 10000,
      }),
    })
  );
  assert.equal(createTeamRes.status, 201);

  // 4. Sign in & verify round secrecy
  const loginARes = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'TEAM-01', password: 'teampassword1' }),
    })
  );
  assert.equal(loginARes.status, 200);
  const loginAText = await loginARes.text();
  assert.equal(loginAText.includes('round_number'), false);
  assert.equal(loginAText.includes('round_id'), false);
  const loginAData = JSON.parse(loginAText) as {
    token: string;
    companies: Array<{ id: number }>;
  };
  const teamTokenA = loginAData.token;
  const aceId = loginAData.companies[0].id;

  // 5. Open Round 1 and execute trade + block delete when ALLOW_TEAM_DELETE=false
  const openR1 = await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ status: 'OPEN' }),
    })
  );
  assert.equal(openR1.status, 200);

  const buyRes = await app.fetch(
    new Request('http://localhost/api/trade', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${teamTokenA}`,
      },
      body: JSON.stringify({ company_id: aceId, side: 'BUY', shares: 10 }),
    })
  );
  assert.equal(buyRes.status, 200);

  const blockedDelete = await app.fetch(
    new Request('http://localhost/api/admin/teams/1', {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminToken}` },
    })
  );
  assert.equal(blockedDelete.status, 403);

  // 6. ETag on /api/market/state
  const stateRes = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${teamTokenA}` },
    })
  );
  assert.equal(stateRes.status, 200);
  const stateEtag = stateRes.headers.get('etag');
  assert.ok(stateEtag);

  const state304 = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${teamTokenA}`, 'If-None-Match': stateEtag },
    })
  );
  assert.equal(state304.status, 304);

  // 7. Create Round 2 dynamically with price shock
  const createR2 = await app.fetch(
    new Request('http://localhost/api/admin/rounds', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        title: 'Rate Hike Surge',
        preset_name: 'Rate Hike',
        prices: { [String(aceId)]: 210 },
        open_immediately: true,
      }),
    })
  );
  assert.equal(createR2.status, 201);

  // 8. Verify snapshots & equity progression
  const overviewRes = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminToken}` },
    })
  );
  assert.equal(overviewRes.status, 200);
  const overview = (await overviewRes.json()) as {
    rounds: Array<{ round_number: number }>;
    teams: Array<{
      round_progress: Array<{ round_number: number; total_equity: number }>;
    }>;
  };
  assert.equal(overview.rounds.length, 2);
  assert.equal(overview.teams[0].round_progress[1].total_equity, 10650);

  // 9. Single-session kick
  const loginBRes = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'TEAM-01', password: 'teampassword1' }),
    })
  );
  assert.equal(loginBRes.status, 200);

  const kickedRes = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${teamTokenA}` },
    })
  );
  assert.equal(kickedRes.status, 401);
  const kickedData = (await kickedRes.json()) as { code: string };
  assert.equal(kickedData.code, 'SESSION_SUPERSEDED');
});

function extractCookiePair(res: Response): string {
  const getSetCookie = (res.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  const list =
    typeof getSetCookie === 'function'
      ? getSetCookie.call(res.headers)
      : [res.headers.get('set-cookie') ?? ''];
  const raw = list.find((item) => item.includes('='));
  assert.ok(raw, 'Expected Set-Cookie header');
  return raw.split(';')[0];
}

test('Vercel Firebase Backend: HttpOnly refresh persistence, immediate multi-device logout, round continue & reset to Round 1', async () => {
  const app = createTestApp();

  // 1. Credentialed CORS + Secure Partitioned cookie on HTTPS
  const bootRes = await app.fetch(
    new Request('https://api.example.com/api/admin/bootstrap', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://frontend.example.com',
      },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
    })
  );
  assert.equal(bootRes.status, 201);
  assert.equal(bootRes.headers.get('access-control-allow-origin'), 'https://frontend.example.com');
  assert.equal(bootRes.headers.get('access-control-allow-credentials'), 'true');
  const adminSetCookie = bootRes.headers.get('set-cookie') ?? '';
  assert.ok(adminSetCookie.includes('HttpOnly'));
  assert.ok(adminSetCookie.includes('SameSite=None'));
  assert.ok(adminSetCookie.includes('Secure'));
  const adminCookieA = extractCookiePair(bootRes);
  const { token: adminTokenA } = (await bootRes.json()) as { token: string };

  // 2. Refresh restores admin session via cookie
  const adminRefreshA = await app.fetch(
    new Request('http://localhost/api/admin/session', {
      headers: { Cookie: adminCookieA },
    })
  );
  assert.equal(adminRefreshA.status, 200);
  const adminRefreshData = (await adminRefreshA.json()) as { token: string };
  assert.equal(adminRefreshData.token, adminTokenA);

  // 3. Seed company & team
  await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenA}` },
      body: JSON.stringify({ ticker: 'NVX', name: 'NovaX', sector: 'Tech', current_price: 100 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenA}` },
      body: JSON.stringify({
        team_code: 'ALPHA',
        name: 'Alpha Desk',
        password: 'teampassword1',
        starting_fund: 5000,
      }),
    })
  );

  // 4. Team Device A login + cookie refresh
  const teamLoginA = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'ALPHA', password: 'teampassword1' }),
    })
  );
  assert.equal(teamLoginA.status, 200);
  const teamCookieA = extractCookiePair(teamLoginA);
  const teamDataA = (await teamLoginA.json()) as { token: string; companies: Array<{ id: number }> };
  const companyId = teamDataA.companies[0].id;

  const teamRefreshA = await app.fetch(
    new Request('http://localhost/api/auth/session', {
      headers: { Cookie: teamCookieA },
    })
  );
  assert.equal(teamRefreshA.status, 200);

  // 5. Team Device B logs in -> Device A refresh & logout isolation
  const teamLoginB = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'ALPHA', password: 'teampassword1' }),
    })
  );
  const teamCookieB = extractCookiePair(teamLoginB);
  const teamDataB = (await teamLoginB.json()) as { token: string };

  const teamKickedRefresh = await app.fetch(
    new Request('http://localhost/api/auth/session', {
      headers: { Cookie: teamCookieA },
    })
  );
  assert.equal(teamKickedRefresh.status, 401);
  assert.equal(((await teamKickedRefresh.json()) as { code: string }).code, 'SESSION_SUPERSEDED');

  await app.fetch(
    new Request('http://localhost/api/auth/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${teamDataA.token}` },
    })
  );
  const teamStillValidB = await app.fetch(
    new Request('http://localhost/api/auth/session', {
      headers: { Cookie: teamCookieB },
    })
  );
  assert.equal(teamStillValidB.status, 200);

  // 6. Admin Device B logs in -> Admin Device A immediately gets SESSION_SUPERSEDED
  const adminLoginB = await app.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
    })
  );
  const { token: adminTokenB } = (await adminLoginB.json()) as { token: string };

  const adminKickedOverview = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminTokenA}` },
    })
  );
  assert.equal(adminKickedOverview.status, 401);
  assert.equal(((await adminKickedOverview.json()) as { code: string }).code, 'SESSION_SUPERSEDED');

  const adminKickedRefresh = await app.fetch(
    new Request('http://localhost/api/admin/session', {
      headers: { Cookie: adminCookieA },
    })
  );
  assert.equal(adminKickedRefresh.status, 401);
  assert.equal(((await adminKickedRefresh.json()) as { code: string }).code, 'SESSION_SUPERSEDED');

  // 7. Consistent rounds across sessions + switch/continue + reset to Round 1
  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenB}` },
      body: JSON.stringify({ status: 'OPEN' }),
    })
  );
  const tradeRes = await app.fetch(
    new Request('http://localhost/api/trade', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamDataB.token}` },
      body: JSON.stringify({ company_id: companyId, side: 'BUY', shares: 5 }),
    })
  );
  assert.equal(tradeRes.status, 200);

  const createR2Res = await app.fetch(
    new Request('http://localhost/api/admin/rounds', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenB}` },
      body: JSON.stringify({ title: 'Shock 2', prices: { [String(companyId)]: 140 }, open_immediately: true }),
    })
  );
  assert.equal(createR2Res.status, 201);
  const r2Data = (await createR2Res.json()) as { round: { id: number } };

  const activateR1Res = await app.fetch(
    new Request('http://localhost/api/admin/rounds/1/activate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenB}` },
      body: JSON.stringify({ open_immediately: false }),
    })
  );
  assert.equal(activateR1Res.status, 200);

  const adminLoginC = await app.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
    })
  );
  const { token: adminTokenC } = (await adminLoginC.json()) as { token: string };

  const continueR2Res = await app.fetch(
    new Request(`http://localhost/api/admin/rounds/${r2Data.round.id}/activate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenC}` },
      body: JSON.stringify({ open_immediately: true }),
    })
  );
  assert.equal(continueR2Res.status, 200);
  const continueR2Json = (await continueR2Res.json()) as {
    round: { round_number: number; status: string };
    market_status: string;
  };
  assert.equal(continueR2Json.round.round_number, 2);
  assert.equal(continueR2Json.market_status, 'OPEN');

  const resetRes = await app.fetch(
    new Request('http://localhost/api/admin/rounds/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTokenC}` },
      body: JSON.stringify({ reset_portfolios: true, open_immediately: false }),
    })
  );
  assert.equal(resetRes.status, 200);

  const postResetOverview = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${adminTokenC}` },
      })
    )
  ).json()) as {
    market_state: { round_number: number; status: string };
    rounds: Array<{ round_number: number; status: string; trade_count: number }>;
    teams: Array<{ cash_balance: number; portfolio: { holdings: unknown[] } }>;
    companies: Array<{ current_price: number; previous_price: number }>;
  };
  assert.equal(postResetOverview.market_state.round_number, 1);
  assert.equal(postResetOverview.market_state.status, 'CLOSED');
  assert.equal(postResetOverview.rounds.length, 1);
  assert.equal(postResetOverview.rounds[0].status, 'PENDING');
  assert.equal(postResetOverview.rounds[0].trade_count, 0);
  assert.equal(postResetOverview.teams[0].cash_balance, 5000);
  assert.equal(postResetOverview.teams[0].portfolio.holdings.length, 0);
  assert.equal(postResetOverview.companies[0].previous_price, postResetOverview.companies[0].current_price);

  const teamAfterReset = await app.fetch(
    new Request('http://localhost/api/auth/session', {
      headers: { Cookie: teamCookieB },
    })
  );
  assert.equal(teamAfterReset.status, 200);
});

test('Vercel Firebase Backend: 1-lookup 304/isolate-cache hits, ETag seeding from login/session/trade, and mutation invalidation', async () => {
  const baseStore = createMemoryStore();
  let participantStateCalls = 0;
  let adminOverviewCalls = 0;
  let teamSyncCalls = 0;
  let adminSyncCalls = 0;
  const resetCounters = () => {
    participantStateCalls = 0;
    adminOverviewCalls = 0;
    teamSyncCalls = 0;
    adminSyncCalls = 0;
  };

  const spiedStore: typeof baseStore = {
    ...baseStore,
    async getTeamWithSyncVersion(teamId) {
      teamSyncCalls += 1;
      return baseStore.getTeamWithSyncVersion(teamId);
    },
    async getAdminWithSyncVersion(adminId) {
      adminSyncCalls += 1;
      return baseStore.getAdminWithSyncVersion(adminId);
    },
    async getParticipantState(team) {
      participantStateCalls += 1;
      return baseStore.getParticipantState(team);
    },
    async getAdminOverview(admin, allowTeamDelete) {
      adminOverviewCalls += 1;
      return baseStore.getAdminOverview(admin, allowTeamDelete);
    },
  };

  const app = createVercelApp({
    store: spiedStore,
    sessionSecret: 'vercel-test-secret-32-characters-min',
    allowTeamDelete: false,
  });

  const bootRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
    })
  );
  assert.equal(bootRes.status, 201);
  const { token: adminToken } = (await bootRes.json()) as { token: string };

  await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ ticker: 'NVX', name: 'NovaX', sector: 'Tech', current_price: 100 }),
    })
  );

  await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        team_code: 'BETA',
        name: 'Beta Fund',
        password: 'teampassword1',
        starting_fund: 10000,
      }),
    })
  );

  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ status: 'OPEN' }),
    })
  );

  const loginRes = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'BETA', password: 'teampassword1' }),
    })
  );
  assert.equal(loginRes.status, 200);
  const loginEtag = loginRes.headers.get('etag');
  assert.ok(loginEtag, 'Expected ETag on login response');
  const teamCookie = extractCookiePair(loginRes);
  const loginBody = (await loginRes.json()) as { token: string; companies: Array<{ id: number }> };
  const companyId = loginBody.companies[0].id;

  const sessionRes = await app.fetch(
    new Request('http://localhost/api/auth/session', {
      headers: { Cookie: teamCookie },
    })
  );
  assert.equal(sessionRes.status, 200);
  assert.equal(sessionRes.headers.get('etag'), loginEtag);

  // Immediate poll with loginEtag -> 304 with 0 getParticipantState calls
  resetCounters();
  const poll304 = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginBody.token}`, 'If-None-Match': loginEtag },
    })
  );
  assert.equal(poll304.status, 304);
  assert.equal(teamSyncCalls, 1);
  assert.equal(participantStateCalls, 0);

  // Unconditional poll hits warm isolate cache -> 200 with 0 getParticipantState calls
  resetCounters();
  const pollWarm = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    })
  );
  assert.equal(pollWarm.status, 200);
  assert.equal(pollWarm.headers.get('etag'), loginEtag);
  assert.equal(teamSyncCalls, 1);
  assert.equal(participantStateCalls, 0);

  // Trade updates ETag & warms cache -> immediate poll returns 304 with 0 full rebuilds
  const tradeRes = await app.fetch(
    new Request('http://localhost/api/trade', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${loginBody.token}` },
      body: JSON.stringify({ company_id: companyId, side: 'BUY', shares: 4 }),
    })
  );
  assert.equal(tradeRes.status, 200);
  const tradeEtag = tradeRes.headers.get('etag');
  assert.ok(tradeEtag);
  assert.notEqual(tradeEtag, loginEtag);

  resetCounters();
  const postTrade304 = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginBody.token}`, 'If-None-Match': tradeEtag },
    })
  );
  assert.equal(postTrade304.status, 304);
  assert.equal(teamSyncCalls, 1);
  assert.equal(participantStateCalls, 0);

  // Price shock invalidates participant cache
  const priceRes = await app.fetch(
    new Request('http://localhost/api/admin/prices/bulk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ prices: { [String(companyId)]: 135 } }),
    })
  );
  assert.equal(priceRes.status, 200);
  const afterShock = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginBody.token}`, 'If-None-Match': tradeEtag },
    })
  );
  assert.equal(afterShock.status, 200);
  const shockEtag = afterShock.headers.get('etag');
  assert.ok(shockEtag);
  assert.notEqual(shockEtag, tradeEtag);
  const shockJson = (await afterShock.json()) as { companies: Array<{ current_price: number }> };
  assert.equal(shockJson.companies[0].current_price, 135);

  // Admin overview: 1st builds cache, subsequent 304 & warm 200 make 0 getAdminOverview calls
  const ov1 = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminToken}` },
    })
  );
  assert.equal(ov1.status, 200);
  const ovEtag1 = ov1.headers.get('etag');
  assert.ok(ovEtag1);

  resetCounters();
  const ov304 = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminToken}`, 'If-None-Match': ovEtag1 },
    })
  );
  assert.equal(ov304.status, 304);
  assert.equal(adminSyncCalls, 1);
  assert.equal(adminOverviewCalls, 0);

  resetCounters();
  const ovWarm = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminToken}` },
    })
  );
  assert.equal(ovWarm.status, 200);
  assert.equal(ovWarm.headers.get('etag'), ovEtag1);
  assert.equal(adminSyncCalls, 1);
  assert.equal(adminOverviewCalls, 0);

  // Market close + reset invalidate caches cleanly
  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ status: 'CLOSED' }),
    })
  );
  const ovAfterClose = await app.fetch(
    new Request('http://localhost/api/admin/overview', {
      headers: { Authorization: `Bearer ${adminToken}`, 'If-None-Match': ovEtag1 },
    })
  );
  assert.equal(ovAfterClose.status, 200);
  assert.notEqual(ovAfterClose.headers.get('etag'), ovEtag1);

  await app.fetch(
    new Request('http://localhost/api/admin/rounds/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ reset_portfolios: true, open_immediately: false }),
    })
  );
  const stateAfterReset = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginBody.token}`, 'If-None-Match': shockEtag },
    })
  );
  assert.equal(stateAfterReset.status, 200);
  const resetBody = (await stateAfterReset.json()) as {
    team: { team_code: string; name: string };
    portfolio: { cash_balance: number; holdings: unknown[] };
  };
  assert.equal(resetBody.portfolio.cash_balance, 10000);
  assert.equal(resetBody.portfolio.holdings.length, 0);
  assert.equal('cash_balance' in resetBody.team, false);
});

test('Vercel Firebase Backend: inactive held valuation, 409/404 status codes, isolated fund ETag, >120 trade totals, and deleteCompany cascade', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-reg-secret-32-characters-min',
    allowTeamDelete: false,
  });

  const boot = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
      })
    )
  ).json()) as { token: string };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${boot.token}` };

  await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ ticker: 'ACE', name: 'Apex', sector: 'Tech', current_price: 100 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ ticker: 'OLD', name: 'Legacy', sector: 'Ind', current_price: 50 }),
    })
  );
  const seedOv1 = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${boot.token}` },
      })
    )
  ).json()) as { companies: Array<{ id: number; ticker: string }> };
  const c1 = { company: seedOv1.companies.find((c) => c.ticker === 'ACE')! };
  const c2 = { company: seedOv1.companies.find((c) => c.ticker === 'OLD')! };

  // Duplicate ticker PATCH -> 409
  const dupPatch = await app.fetch(
    new Request(`http://localhost/api/admin/companies/${c2.company.id}`, {
      method: 'PATCH',
      headers: adminHeaders,
      body: JSON.stringify({ ticker: 'ace' }),
    })
  );
  assert.equal(dupPatch.status, 409);

  // Missing team -> 404 on funds & reset-password
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/teams/99999/funds', {
          method: 'PATCH',
          headers: adminHeaders,
          body: JSON.stringify({ cash_balance: 5000 }),
        })
      )
    ).status,
    404
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/teams/99999/reset-password', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ new_password: 'newpassword123' }),
        })
      )
    ).status,
    404
  );

  await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_code: 'TA', name: 'Team A', password: 'password123', starting_fund: 100000 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_code: 'TB', name: 'Team B', password: 'password123', starting_fund: 10000 }),
    })
  );
  const seedOv2 = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${boot.token}` },
      })
    )
  ).json()) as { teams: Array<{ id: number; team_code: string }> };
  const tA = { team: seedOv2.teams.find((t) => t.team_code === 'TA')! };
  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ status: 'OPEN' }),
    })
  );

  const loginA = (await (
    await app.fetch(
      new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ team_code: 'TA', password: 'password123' }),
      })
    )
  ).json()) as { token: string };
  const loginBRes = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'TB', password: 'password123' }),
    })
  );
  const etagB = loginBRes.headers.get('etag')!;
  const loginB = (await loginBRes.json()) as { token: string };

  // Updating Team A's funds leaves Team B's ETag intact (304)
  await app.fetch(
    new Request(`http://localhost/api/admin/teams/${tA.team.id}/funds`, {
      method: 'PATCH',
      headers: adminHeaders,
      body: JSON.stringify({ cash_balance: 100000 }),
    })
  );
  const pollB = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginB.token}`, 'If-None-Match': etagB },
    })
  );
  assert.equal(pollB.status, 304);

  // Execute 125 buys directly via store to exceed LIMIT 120
  for (let i = 0; i < 125; i += 1) {
    const tr = await store.executeTrade({
      teamId: tA.team.id,
      companyId: c1.company.id,
      side: 'BUY',
      shares: 1,
    });
    assert.equal(tr.ok, true);
  }
  // Buy OLD and deactivate OLD
  await store.executeTrade({
    teamId: tA.team.id,
    companyId: c2.company.id,
    side: 'BUY',
    shares: 4,
  });
  await app.fetch(
    new Request(`http://localhost/api/admin/companies/${c2.company.id}`, {
      method: 'PATCH',
      headers: adminHeaders,
      body: JSON.stringify({ is_active: false }),
    })
  );

  const stateA = (await (
    await app.fetch(
      new Request('http://localhost/api/market/state', {
        headers: { Authorization: `Bearer ${loginA.token}` },
      })
    )
  ).json()) as {
    companies: Array<{ ticker: string }>;
    trades: unknown[];
    portfolio: { holdings_value: number; cash_balance: number; total_equity: number };
  };
  assert.deepEqual(
    stateA.companies.map((c) => c.ticker),
    ['ACE']
  );
  assert.equal(stateA.trades.length, 120);
  assert.equal(stateA.portfolio.holdings_value, 12700);
  const rawStateA = JSON.stringify(stateA);
  for (const forbidden of [
    'realized_pnl',
    'unrealized_pnl',
    'total_pnl',
    'avg_buy_price',
    'starting_fund',
    'total_buy_volume',
    'total_sell_volume',
    'is_active',
    'updated_at',
  ]) {
    assert.equal(rawStateA.includes(forbidden), false, `client payload leaked ${forbidden}`);
  }

  // 125 ACE @ 100 (12500) + 4 inactive OLD @ 50 (200) = 12700 (proves admin overview totals are exact)
  const adminOvBefore = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${boot.token}` },
      })
    )
  ).json()) as {
    teams: Array<{ id: number; portfolio: { total_buy_volume: number; holdings_value: number } }>;
  };
  const teamAOvBefore = adminOvBefore.teams.find((t) => t.id === tA.team.id);
  assert.ok(teamAOvBefore);
  assert.equal(teamAOvBefore.portfolio.total_buy_volume, 12700);
  assert.equal(teamAOvBefore.portfolio.holdings_value, 12700);

  // Deleting OLD cascades removal of OLD holdings & trades
  const delOld = await app.fetch(
    new Request(`http://localhost/api/admin/companies/${c2.company.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${boot.token}` },
    })
  );
  assert.equal(delOld.status, 200);
  const stateAfterDel = (await (
    await app.fetch(
      new Request('http://localhost/api/market/state', {
        headers: { Authorization: `Bearer ${loginA.token}` },
      })
    )
  ).json()) as { portfolio: { holdings_value: number } };
  assert.equal(stateAfterDel.portfolio.holdings_value, 12500);

  const adminOvAfter = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${boot.token}` },
      })
    )
  ).json()) as {
    teams: Array<{ id: number; portfolio: { total_buy_volume: number } }>;
  };
  const teamAOvAfter = adminOvAfter.teams.find((t) => t.id === tA.team.id);
  assert.ok(teamAOvAfter);
  assert.equal(teamAOvAfter.portfolio.total_buy_volume, 12500);
});


test('Vercel Firebase Backend: round timer auto-close, announcement timer preservation, participant secrecy, preset PATCH, bulk ops, and trade export', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-upgrade-secret-32-chars-min!!',
    allowTeamDelete: false,
  });

  const boot = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
      })
    )
  ).json()) as { token: string };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${boot.token}` };

  // Bulk company import: create + skip + update_existing
  const comp1 = await app.fetch(
    new Request('http://localhost/api/admin/companies/bulk', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        companies: [
          { ticker: 'ALP', name: 'Alpha Corp', sector: 'Tech', current_price: 100 },
          { ticker: 'BET', name: 'Beta Energy', sector: 'Energy', current_price: 50 },
        ],
        update_existing: false,
      }),
    })
  );
  assert.equal(comp1.status, 201);
  assert.equal(((await comp1.json()) as { created: number }).created, 2);

  const compUpd = await app.fetch(
    new Request('http://localhost/api/admin/companies/bulk', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        companies: [{ ticker: 'ALP', name: 'Alpha Updated', sector: 'Tech', current_price: 120 }],
        update_existing: true,
      }),
    })
  );
  assert.equal(compUpd.status, 201);
  assert.equal(((await compUpd.json()) as { updated: number }).updated, 1);

  const ov1 = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', { headers: { Authorization: `Bearer ${boot.token}` } })
    )
  ).json()) as { companies: Array<{ id: number; ticker: string; current_price: number }> };
  const alp = ov1.companies.find((c) => c.ticker === 'ALP')!;
  const bet = ov1.companies.find((c) => c.ticker === 'BET')!;
  assert.equal(alp.current_price, 120);

  // Preset PATCH + duplicate 409 + missing 404
  await app.fetch(
    new Request('http://localhost/api/admin/presets', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ name: 'Bull', prices: { [String(alp.id)]: 130 } }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/presets', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ name: 'Bear', prices: { [String(alp.id)]: 90 } }),
    })
  );
  const ovP = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', { headers: { Authorization: `Bearer ${boot.token}` } })
    )
  ).json()) as { presets: Array<{ id: number; name: string }> };
  const bull = ovP.presets.find((p) => p.name === 'Bull')!;
  assert.equal(
    (
      await app.fetch(
        new Request(`http://localhost/api/admin/presets/${bull.id}`, {
          method: 'PATCH',
          headers: adminHeaders,
          body: JSON.stringify({ name: 'Bull v2', prices: { [String(alp.id)]: 140, [String(bet.id)]: 55 } }),
        })
      )
    ).status,
    200
  );
  assert.equal(
    (
      await app.fetch(
        new Request(`http://localhost/api/admin/presets/${bull.id}`, {
          method: 'PATCH',
          headers: adminHeaders,
          body: JSON.stringify({ name: 'Bear' }),
        })
      )
    ).status,
    409
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/presets/99999', {
          method: 'PATCH',
          headers: adminHeaders,
          body: JSON.stringify({ name: 'Missing' }),
        })
      )
    ).status,
    404
  );

  // Bulk teams creation
  const btRes = await app.fetch(
    new Request('http://localhost/api/admin/teams/bulk', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        teams: [
          { team_code: 'TEAM01', name: 'Team One', starting_fund: 10000 },
          { team_code: 'TEAM02', name: 'Team Two', starting_fund: 8000 },
          { team_code: 'TEAM01', name: 'Dup', starting_fund: 5000 },
        ],
        password_length: 10,
        skip_duplicates: true,
      }),
    })
  );
  assert.equal(btRes.status, 201);
  const btJson = (await btRes.json()) as {
    created: Array<{ id: number; team_code: string; password: string }>;
    skipped: unknown[];
  };
  assert.equal(btJson.created.length, 2);
  assert.equal(btJson.skipped.length, 1);
  const [t1, t2] = btJson.created;
  assert.notEqual(t1.password, t2.password);

  // Bulk funds
  await app.fetch(
    new Request('http://localhost/api/admin/teams/bulk-funds', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_ids: [t1.id], mode: 'add', amount: 2500 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/teams/bulk-funds', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_ids: [t2.id], mode: 'subtract', amount: 999999 }),
    })
  );
  const ovF = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', { headers: { Authorization: `Bearer ${boot.token}` } })
    )
  ).json()) as { teams: Array<{ id: number; cash_balance: number }> };
  assert.equal(ovF.teams.find((t) => t.id === t1.id)?.cash_balance, 12500);
  assert.equal(ovF.teams.find((t) => t.id === t2.id)?.cash_balance, 0);

  // Timer set, extend, announcement preserves timer
  const setT = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/timer', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ action: 'set', seconds: 300, open_market: true }),
      })
    )
  ).json()) as { status: string; round_ends_at: string; server_time: string };
  assert.equal(setT.status, 'OPEN');
  assert.ok(setT.round_ends_at);
  assert.ok(setT.server_time);

  const extT = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/timer', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ action: 'extend', seconds: 120 }),
      })
    )
  ).json()) as { round_ends_at: string };
  assert.ok(Date.parse(extT.round_ends_at) > Date.parse(setT.round_ends_at) + 100_000);

  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ status: 'OPEN', announcement: 'Flash news' }),
    })
  );
  const ovAnn = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', { headers: { Authorization: `Bearer ${boot.token}` } })
    )
  ).json()) as { market_state: { round_ends_at: string | null } };
  assert.equal(ovAnn.market_state.round_ends_at, extT.round_ends_at);

  // Participant login + secrecy check
  const loginRes = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: t1.team_code, password: t1.password }),
    })
  );
  assert.equal(loginRes.status, 200);
  const loginBody = (await loginRes.json()) as {
    token: string;
    server_time?: string;
    market_state: Record<string, unknown>;
  };
  assert.ok(loginBody.server_time);
  assert.equal(loginBody.market_state.market_closes_at, extT.round_ends_at);
  for (const forbidden of ['round_ends_at', 'round_id', 'round_number', 'round_title']) {
    assert.equal(forbidden in loginBody.market_state, false, `Must not expose ${forbidden}`);
  }

  const pubBody = (await (await app.fetch(new Request('http://localhost/api/market/public'))).json()) as {
    server_time?: string;
    market_state: Record<string, unknown>;
  } & Record<string, unknown>;
  assert.ok(pubBody.server_time);
  assert.equal(pubBody.market_state.market_closes_at, extT.round_ends_at);
  for (const forbidden of ['round_ends_at', 'round_id', 'round_number', 'round_title']) {
    assert.equal(forbidden in pubBody, false, `Public endpoint must not expose ${forbidden}`);
    assert.equal(forbidden in pubBody.market_state, false, `Public market_state must not expose ${forbidden}`);
  }

  // Trade + full trade export
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/trade', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${loginBody.token}` },
          body: JSON.stringify({ company_id: alp.id, side: 'BUY', shares: 2 }),
        })
      )
    ).status,
    200
  );
  const exp = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/trades/export', {
        headers: { Authorization: `Bearer ${boot.token}` },
      })
    )
  ).json()) as { total: number; trades: Array<{ team_code: string; ticker: string; round_number: number }> };
  assert.equal(exp.total, 1);
  assert.equal(exp.trades[0].team_code, 'TEAM01');
  assert.equal(exp.trades[0].ticker, 'ALP');
  assert.equal(exp.trades[0].round_number, 1);

  // Bulk logout
  await app.fetch(
    new Request('http://localhost/api/admin/teams/bulk-logout', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_ids: [t1.id] }),
    })
  );
  const kicked = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    })
  );
  assert.equal(kicked.status, 401);
  assert.equal(((await kicked.json()) as { code: string }).code, 'SESSION_SUPERSEDED');

  // Bulk reset passwords
  const resetRes = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/teams/bulk-reset-passwords', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ team_ids: [t1.id], password_length: 12 }),
      })
    )
  ).json()) as { reset: Array<{ password: string }> };
  const newPw = resetRes.reset[0].password;
  assert.notEqual(newPw, t1.password);
  const relogin = (await (
    await app.fetch(
      new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ team_code: 'TEAM01', password: newPw }),
      })
    )
  ).json()) as { token: string };
  assert.ok(relogin.token);

  // Lazy auto-close via expired round_ends_at snapshot: direct trade triggers auto-close with 409 MARKET_CLOSED
  const snap = await store.exportSnapshot();
  snap.market_state.round_ends_at = '2020-01-01T00:00:00.000Z';
  await store.importSnapshot(snap, { dryRun: false });

  const relogin2 = (await (
    await app.fetch(
      new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ team_code: 'TEAM01', password: newPw }),
      })
    )
  ).json()) as { token: string; market_state: { status: string; market_closes_at: string | null } };
  // Login itself lazily finalizes the expired round
  assert.equal(relogin2.market_state.status, 'CLOSED');
  assert.equal(relogin2.market_state.market_closes_at, null);

  const lateTrade = await app.fetch(
    new Request('http://localhost/api/trade', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${relogin2.token}` },
      body: JSON.stringify({ company_id: alp.id, side: 'BUY', shares: 1 }),
    })
  );
  assert.equal(lateTrade.status, 409);
  assert.equal(((await lateTrade.json()) as { code: string }).code, 'MARKET_CLOSED');

  const reAdmin = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
      })
    )
  ).json()) as { token: string };
  const ovClosed = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${reAdmin.token}` },
      })
    )
  ).json()) as { market_state: { status: string; round_ends_at: string | null }; rounds: Array<{ status: string }> };
  assert.equal(ovClosed.market_state.status, 'CLOSED');
  assert.equal(ovClosed.market_state.round_ends_at, null);
  assert.equal(ovClosed.rounds[0].status, 'CLOSED');
});

test('Vercel Firebase Backend: Quiet Mode 503 blocking, secrecy, override verification, rotate revocation, and stop', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-quiet-secret-32-chars-minimum!',
    allowTeamDelete: false,
  });

  const boot = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'supersecretpassword' }),
      })
    )
  ).json()) as { token: string };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${boot.token}` };

  await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ ticker: 'NVX', name: 'NovaX', sector: 'Tech', current_price: 100 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_code: 'QUIET1', name: 'Quiet Team', password: 'teampassword1', starting_fund: 10000 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ status: 'OPEN', duration_seconds: 600 }),
    })
  );

  const teamLogin = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'QUIET1', password: 'teampassword1' }),
    })
  );
  assert.equal(teamLogin.status, 200);
  const teamEtag = teamLogin.headers.get('etag')!;
  const { token: teamToken, companies } = (await teamLogin.json()) as {
    token: string;
    companies: Array<{ id: number }>;
  };
  const companyId = companies[0].id;

  const startRes = await app.fetch(
    new Request('http://localhost/api/admin/quiet-mode', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ action: 'start', duration_seconds: 120, message: 'Brief stage break' }),
    })
  );
  assert.equal(startRes.status, 200);
  const startJson = (await startRes.json()) as {
    active: boolean;
    quiet_until: string;
    quiet_message: string;
    quiet_override_code: string;
  };
  assert.equal(startJson.active, true);
  assert.equal(startJson.quiet_message, 'Brief stage break');
  assert.match(startJson.quiet_override_code, /^[A-Z0-9]{4}-[A-Z0-9]{4}$/);

  const checkBlocked = async (res: Response, label: string) => {
    assert.equal(res.status, 503, `${label} must return 503`);
    assert.ok(Number(res.headers.get('retry-after')) >= 1, `${label} must include Retry-After`);
    const text = await res.text();
    assert.equal(text.includes(startJson.quiet_override_code), false, `${label} must never leak override code`);
    for (const forbidden of ['round_number', 'round_title', 'round_ends_at', 'quiet_override_code']) {
      assert.equal(text.includes(forbidden), false, `${label} must not contain ${forbidden}`);
    }
    const parsed = JSON.parse(text) as { code: string; quiet_message: string };
    assert.equal(parsed.code, 'SERVER_QUIET_MODE');
    assert.equal(parsed.quiet_message, 'Brief stage break');
  };

  await checkBlocked(await app.fetch(new Request('http://localhost/api/market/public')), 'public');
  await checkBlocked(await app.fetch(new Request('http://localhost/api/auth/session')), 'unauth session');
  await checkBlocked(
    await app.fetch(
      new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ team_code: 'QUIET1', password: 'teampassword1' }),
      })
    ),
    'login'
  );
  await checkBlocked(
    await app.fetch(
      new Request('http://localhost/api/market/state', {
        headers: { Authorization: `Bearer ${teamToken}`, 'If-None-Match': teamEtag },
      })
    ),
    'authenticated state with matching ETag'
  );
  await checkBlocked(
    await app.fetch(
      new Request('http://localhost/api/trade', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
        body: JSON.stringify({ company_id: companyId, side: 'BUY', shares: 1 }),
      })
    ),
    'trade'
  );

  assert.equal((await app.fetch(new Request('http://localhost/api/health'))).status, 200);
  const ovRes = await app.fetch(
    new Request('http://localhost/api/admin/overview', { headers: { Authorization: `Bearer ${boot.token}` } })
  );
  assert.equal(ovRes.status, 200);
  assert.equal(
    ((await ovRes.json()) as { market_state: { quiet_override_code: string } }).market_state.quiet_override_code,
    startJson.quiet_override_code
  );

  const badOverride = await app.fetch(
    new Request('http://localhost/api/quiet/override', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ code: 'WRONG-CODE' }),
    })
  );
  assert.equal(badOverride.status, 403);

  const okOverride = await app.fetch(
    new Request('http://localhost/api/quiet/override', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.11' },
      body: JSON.stringify({ code: startJson.quiet_override_code.replace('-', '').toLowerCase() }),
    })
  );
  assert.equal(okOverride.status, 200);
  const setCookie = okOverride.headers.get('set-cookie') ?? '';
  assert.ok(setCookie.includes('stock_shocks_quiet_override='));
  assert.ok(setCookie.includes('HttpOnly'));
  const overrideCookie = extractCookiePair(okOverride);
  const { override_token: overrideToken } = (await okOverride.json()) as { override_token: string };
  assert.ok(overrideToken.startsWith('qo1.'));

  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/public', { headers: { 'X-Quiet-Override': overrideToken } })
      )
    ).status,
    200
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/state', {
          headers: { Authorization: `Bearer ${teamToken}`, Cookie: overrideCookie },
        })
      )
    ).status,
    200
  );

  // Extend keeps override valid
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/quiet-mode', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ action: 'extend', duration_seconds: 60 }),
        })
      )
    ).status,
    200
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/public', { headers: { 'X-Quiet-Override': overrideToken } })
      )
    ).status,
    200
  );

  // Rotate revokes previous token and cookie
  const rotRes = await app.fetch(
    new Request('http://localhost/api/admin/quiet-mode', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ action: 'regenerate' }),
    })
  );
  assert.equal(rotRes.status, 200);
  assert.notEqual(
    ((await rotRes.json()) as { quiet_override_code: string }).quiet_override_code,
    startJson.quiet_override_code
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/public', { headers: { 'X-Quiet-Override': overrideToken } })
      )
    ).status,
    503
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/state', {
          headers: { Authorization: `Bearer ${teamToken}`, Cookie: overrideCookie },
        })
      )
    ).status,
    503
  );

  // Stop resumes all clients
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/quiet-mode', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ action: 'stop' }),
        })
      )
    ).status,
    200
  );
  assert.equal((await app.fetch(new Request('http://localhost/api/market/public'))).status, 200);
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/state', { headers: { Authorization: `Bearer ${teamToken}` } })
      )
    ).status,
    200
  );
});

test('Vercel Firebase Backend: single SUPER_ADMIN one-time bootstrap lock & envPass safety', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-test-secret-32-characters-min',
    allowTeamDelete: false,
  });

  // Uninitialized status reports needs_bootstrap: true
  const statusBefore = (await (await app.fetch(new Request('http://localhost/api/admin/status'))).json()) as {
    needs_bootstrap: boolean;
  };
  assert.equal(statusBefore.needs_bootstrap, true);

  // Concurrent bootstrap race: strictly 1 succeeds (201), all others rejected (403)
  const raceResults = await Promise.all([
    app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'founder', password: 'founder-strong-password' }),
      })
    ),
    app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'attacker', password: 'attacker-strong-password' }),
      })
    ),
  ]);
  const statuses = raceResults.map((r) => r.status).sort((a, b) => a - b);
  assert.deepEqual(statuses, [201, 403]);

  const winnerRes = raceResults.find((r) => r.status === 201)!;
  const winnerData = (await winnerRes.json()) as {
    token: string;
    admin: { id: number; username: string; role: string };
  };
  assert.equal(winnerData.admin.role, 'SUPER_ADMIN');
  const superToken = winnerData.token;
  const superId = winnerData.admin.id;
  const superUsername = winnerData.admin.username;

  // Status is now permanently locked
  const statusAfter = (await (await app.fetch(new Request('http://localhost/api/admin/status'))).json()) as {
    needs_bootstrap: boolean;
  };
  assert.equal(statusAfter.needs_bootstrap, false);

  // Second sequential bootstrap is blocked (403)
  const secondBoot = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin2', password: 'another-strong-password' }),
    })
  );
  assert.equal(secondBoot.status, 403);

  // Moderator endpoint rejects shadow role escalation and creates a moderator named "admin"
  const shadowMod = await app.fetch(
    new Request('http://localhost/api/admin/moderators', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${superToken}`,
      },
      body: JSON.stringify({ username: 'modbad', password: 'mod-password-123', role: 'SUPER_ADMIN' }),
    })
  );
  assert.equal(shadowMod.status, 400);

  const createModRes = await app.fetch(
    new Request('http://localhost/api/admin/moderators', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${superToken}`,
      },
      body: JSON.stringify({ username: 'admin', password: 'mod-own-password-123' }),
    })
  );
  assert.equal(createModRes.status, 201);

  // SUPER_ADMIN cannot be deleted via API or store.deleteModerator
  const delSelfRes = await app.fetch(
    new Request(`http://localhost/api/admin/moderators/${superId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${superToken}` },
    })
  );
  assert.equal(delSelfRes.status, 400);
  await store.deleteModerator(superId);
  assert.ok(await store.getSuperAdmin());

  // Mount app with SUPER_ADMIN_PASSWORD env override sharing the same store
  const envApp = createVercelApp({
    store,
    sessionSecret: 'vercel-test-secret-32-characters-min',
    superAdminPassword: 'env-master-password-999',
    allowTeamDelete: false,
  });

  // Moderator named "admin" MUST NOT authenticate using SUPER_ADMIN_PASSWORD
  const modWithEnvPass = await envApp.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'env-master-password-999' }),
    })
  );
  assert.equal(modWithEnvPass.status, 401);

  // Moderator named "admin" still signs in with their own password as MODERATOR
  const modWithOwnPass = await envApp.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'mod-own-password-123' }),
    })
  );
  assert.equal(modWithOwnPass.status, 200);
  const modLoginData = (await modWithOwnPass.json()) as { admin: { role: string } };
  assert.equal(modLoginData.admin.role, 'MODERATOR');

  // Existing custom-named SUPER_ADMIN signs in cleanly with SUPER_ADMIN_PASSWORD
  const superEnvLogin = await envApp.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: superUsername, password: 'env-master-password-999' }),
    })
  );
  assert.equal(superEnvLogin.status, 200);

  // Logging in as "admin" when a custom SUPER_ADMIN exists returns 401 (no 500, no 2nd SUPER_ADMIN)
  const adminsList = await store.listAdmins();
  const modAdmin = adminsList.find((a) => a.username === 'admin' && a.role === 'MODERATOR')!;
  await store.deleteModerator(modAdmin.id);
  const wrongSuperUsername = await envApp.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'env-master-password-999' }),
    })
  );
  assert.equal(wrongSuperUsername.status, 401);
  const finalAdmins = await store.listAdmins();
  assert.equal(finalAdmins.filter((a) => a.role === 'SUPER_ADMIN').length, 1);

  // Fresh store with SUPER_ADMIN_PASSWORD disables bootstrap immediately and creates 1 SUPER_ADMIN on first login
  const freshEnvStore = createMemoryStore();
  const freshEnvApp = createVercelApp({
    store: freshEnvStore,
    sessionSecret: 'vercel-test-secret-32-characters-min',
    superAdminPassword: 'env-master-password-999',
    allowTeamDelete: false,
  });
  const envStatus = (await (await freshEnvApp.fetch(new Request('http://localhost/api/admin/status'))).json()) as {
    needs_bootstrap: boolean;
  };
  assert.equal(envStatus.needs_bootstrap, false);
  const blockedEnvBoot = await freshEnvApp.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'trying-to-bootstrap' }),
    })
  );
  assert.equal(blockedEnvBoot.status, 403);
  const firstEnvLogin = await freshEnvApp.fetch(
    new Request('http://localhost/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'env-master-password-999' }),
    })
  );
  assert.equal(firstEnvLogin.status, 200);
  assert.equal((await freshEnvStore.listAdmins()).filter((a) => a.role === 'SUPER_ADMIN').length, 1);
});

test('Vercel Supabase Backend: PGlite store, lean overview truncation, paginated /api/admin/trades, no-op skips, and stale fallback', async () => {
  const pg = new PGlite();
  const executor = createPgliteExecutor(pg);
  const store = createSupabaseStore(executor);
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-pglite-secret-32-chars-min!!',
    allowTeamDelete: false,
  });

  try {
    const bootRes = await app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'pgadmin', password: 'StrongPgPassword1!' }),
      })
    );
    assert.equal(bootRes.status, 201);
    const { token: adminToken } = (await bootRes.json()) as { token: string };
    const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };

    await app.fetch(
      new Request('http://localhost/api/admin/companies', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ ticker: 'ACE', name: 'Apex Core', sector: 'Tech', current_price: 100 }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/companies', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ ticker: 'NVX', name: 'NovaX', sector: 'Tech', current_price: 50 }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/teams', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({
          team_code: 'T1',
          name: 'Desk One',
          password: 'TeamPassword1!',
          starting_fund: 50000,
        }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/market', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ status: 'OPEN', announcement: 'Opening' }),
      })
    );

    const loginRes = await app.fetch(
      new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ team_code: 'T1', password: 'TeamPassword1!' }),
      })
    );
    assert.equal(loginRes.status, 200);
    const { token: teamToken, companies } = (await loginRes.json()) as {
      token: string;
      companies: Array<{ id: number; ticker: string }>;
    };
    const aceId = companies.find((c) => c.ticker === 'ACE')!.id;
    const nvxId = companies.find((c) => c.ticker === 'NVX')!.id;

    // Atomic trade validation rollback check (selling unheld shares must fail 400)
    const badSell = await app.fetch(
      new Request('http://localhost/api/trade', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
        body: JSON.stringify({ company_id: aceId, side: 'SELL', shares: 1 }),
      })
    );
    assert.equal(badSell.status, 400);

    // Execute 25 trades across ACE and NVX (including profitable SELLs) to trigger lean truncation (>20 / >15)
    for (let i = 0; i < 15; i += 1) {
      const r = await app.fetch(
        new Request('http://localhost/api/trade', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
          body: JSON.stringify({ company_id: aceId, side: 'BUY', shares: 1 }),
        })
      );
      assert.equal(r.status, 200);
    }
    for (let i = 0; i < 8; i += 1) {
      const r = await app.fetch(
        new Request('http://localhost/api/trade', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
          body: JSON.stringify({ company_id: nvxId, side: 'BUY', shares: 2 }),
        })
      );
      assert.equal(r.status, 200);
    }
    await app.fetch(
      new Request('http://localhost/api/admin/prices/bulk', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ prices: { [String(aceId)]: 120 } }),
      })
    );
    for (let i = 0; i < 2; i += 1) {
      const r = await app.fetch(
        new Request('http://localhost/api/trade', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
          body: JSON.stringify({ company_id: aceId, side: 'SELL', shares: 2 }),
        })
      );
      assert.equal(r.status, 200);
    }

    // Lean overview: recent_trades capped at 20, per-team trades capped at 15, totals exact across all 25
    const ovRes = await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    );
    assert.equal(ovRes.status, 200);
    const ovEtag = ovRes.headers.get('etag')!;
    const ov = (await ovRes.json()) as {
      total_trades: number;
      trades_truncated: boolean;
      recent_trades: Array<{ id: number }>;
      teams: Array<{
        id: number;
        trades: unknown[];
        portfolio: { total_buy_volume: number; total_sell_volume: number; realized_pnl: number };
      }>;
    };
    assert.equal(ov.total_trades, 25);
    assert.equal(ov.trades_truncated, true);
    assert.equal(ov.recent_trades.length, 20);
    assert.equal(ov.teams[0].trades.length, 15);
    // 15*100 + 8*2*50 = 2300 buy vol; 2*2*120 = 480 sell vol; realized PnL = 4*(120-100) = 80
    assert.equal(ov.teams[0].portfolio.total_buy_volume, 2300);
    assert.equal(ov.teams[0].portfolio.total_sell_volume, 480);
    assert.equal(ov.teams[0].portfolio.realized_pnl, 80);

    // No-op write skipping preserves admin & team ETags (304)
    const stateRes = await app.fetch(
      new Request('http://localhost/api/market/state', {
        headers: { Authorization: `Bearer ${teamToken}` },
      })
    );
    const stateEtag = stateRes.headers.get('etag')!;
    await app.fetch(
      new Request('http://localhost/api/admin/market', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ status: 'OPEN', announcement: 'Opening' }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/prices/bulk', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ prices: { [String(aceId)]: 120 } }),
      })
    );
    await app.fetch(
      new Request(`http://localhost/api/admin/companies/${aceId}`, {
        method: 'PATCH',
        headers: adminHeaders,
        body: JSON.stringify({ ticker: 'ACE', current_price: 120 }),
      })
    );
    await app.fetch(
      new Request(`http://localhost/api/admin/teams/${ov.teams[0].id}/funds`, {
        method: 'PATCH',
        headers: adminHeaders,
        body: JSON.stringify({ cash_balance: 50000 - 2300 + 480 }),
      })
    );
    const ovStill304 = await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${adminToken}`, 'If-None-Match': ovEtag },
      })
    );
    assert.equal(ovStill304.status, 304);
    const stateStill304 = await app.fetch(
      new Request('http://localhost/api/market/state', {
        headers: { Authorization: `Bearer ${teamToken}`, 'If-None-Match': stateEtag },
      })
    );
    assert.equal(stateStill304.status, 304);

    // /api/admin/trades auth, strict query rejection, filters, and pagination
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/trades', {
            headers: { Authorization: `Bearer ${teamToken}` },
          })
        )
      ).status,
      401
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/trades?unknownParam=1', {
            headers: { Authorization: `Bearer ${adminToken}` },
          })
        )
      ).status,
      400
    );
    const page1 = (await (
      await app.fetch(
        new Request('http://localhost/api/admin/trades?limit=10&offset=0&side=BUY&search=NVX', {
          headers: { Authorization: `Bearer ${adminToken}` },
        })
      )
    ).json()) as {
      trades: Array<{ ticker: string; side: string }>;
      total: number;
      has_more: boolean;
      stats: { count: number; total_volume: number; buy_count: number; sell_count: number };
    };
    assert.equal(page1.total, 8);
    assert.equal(page1.trades.length, 8);
    assert.equal(page1.has_more, false);
    assert.equal(page1.stats.count, 8);
    assert.equal(page1.stats.total_volume, 800);
    assert.equal(page1.stats.buy_count, 8);
    assert.equal(page1.stats.sell_count, 0);

    const pageAll1 = (await (
      await app.fetch(
        new Request('http://localhost/api/admin/trades?limit=10&offset=0', {
          headers: { Authorization: `Bearer ${adminToken}` },
        })
      )
    ).json()) as { trades: unknown[]; total: number; has_more: boolean };
    assert.equal(pageAll1.total, 25);
    assert.equal(pageAll1.trades.length, 10);
    assert.equal(pageAll1.has_more, true);

    // Stale fallback / 503 on transient PG error when /api/market/public queries store.getMarketState
    const warmPub = await app.fetch(new Request('http://localhost/api/market/public'));
    assert.equal(warmPub.status, 200);

    let failPublic = false;
    const flakyStore: typeof store = {
      ...store,
      async getMarketState() {
        if (failPublic) {
          const err = new Error('Connection terminated unexpectedly') as Error & { code?: string };
          err.code = '57P01';
          throw err;
        }
        return store.getMarketState();
      },
    };
    const flakyApp = createVercelApp({
      store: flakyStore,
      sessionSecret: 'vercel-pglite-secret-32-chars-min!!',
    });
    assert.equal((await flakyApp.fetch(new Request('http://localhost/api/market/public'))).status, 200);
    failPublic = true;
    const uncachedFlaky = createVercelApp({
      store: flakyStore,
      sessionSecret: 'vercel-pglite-secret-32-chars-min!!',
    });
    assert.equal(
      (await uncachedFlaky.fetch(new Request('http://localhost/api/market/public'))).status,
      503
    );
  } finally {
    await pg.close();
  }
});

test('Vercel Supabase Backend: non-cascading Supabase FK schema allows team & company deletion, evicts caches, returns 404, and enforces security headers', async () => {
  const pg = new PGlite();
  const prevAllowDelete = process.env.ALLOW_TEAM_DELETE;
  process.env.ALLOW_TEAM_DELETE = ' "TrUe" ';

  try {
    // Provision schema mirroring the user's Supabase schema WITHOUT ON DELETE CASCADE on FKs
    await pg.exec(`
      CREATE TABLE public.teams (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        team_code text NOT NULL UNIQUE,
        name text NOT NULL,
        password_hash text NOT NULL,
        cash_balance numeric NOT NULL DEFAULT 10000.00 CHECK (cash_balance >= 0::numeric),
        starting_fund numeric NOT NULL DEFAULT 10000.00 CHECK (starting_fund >= 0::numeric),
        active_session_id text,
        state_ver bigint NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.rounds (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        round_number integer NOT NULL UNIQUE CHECK (round_number >= 1),
        title text NOT NULL,
        preset_name text NOT NULL DEFAULT 'Custom'::text,
        announcement text NOT NULL DEFAULT ''::text,
        status text NOT NULL DEFAULT 'PENDING'::text CHECK (status IN ('PENDING', 'OPEN', 'CLOSED')),
        opened_at timestamptz,
        closed_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.round_snapshots (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        round_id integer NOT NULL REFERENCES public.rounds(id),
        team_id integer NOT NULL REFERENCES public.teams(id),
        cash_balance numeric NOT NULL,
        holdings_value numeric NOT NULL,
        total_equity numeric NOT NULL,
        realized_pnl numeric NOT NULL,
        unrealized_pnl numeric NOT NULL,
        total_pnl numeric NOT NULL,
        holdings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
        captured_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (round_id, team_id)
      );
      CREATE TABLE public.companies (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        ticker text NOT NULL UNIQUE,
        name text NOT NULL,
        sector text NOT NULL,
        current_price numeric NOT NULL CHECK (current_price > 0::numeric),
        previous_price numeric NOT NULL CHECK (previous_price > 0::numeric),
        is_active smallint NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.holdings (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        team_id integer NOT NULL REFERENCES public.teams(id),
        company_id integer NOT NULL REFERENCES public.companies(id),
        shares integer NOT NULL DEFAULT 0 CHECK (shares >= 0),
        avg_buy_price numeric NOT NULL DEFAULT 0.00 CHECK (avg_buy_price >= 0::numeric),
        UNIQUE (team_id, company_id)
      );
      CREATE TABLE public.trades (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        team_id integer NOT NULL REFERENCES public.teams(id),
        company_id integer NOT NULL REFERENCES public.companies(id),
        round_id integer NOT NULL REFERENCES public.rounds(id),
        side text NOT NULL CHECK (side IN ('BUY', 'SELL')),
        shares integer NOT NULL CHECK (shares > 0),
        price_at_trade numeric NOT NULL CHECK (price_at_trade > 0::numeric),
        total_amount numeric NOT NULL CHECK (total_amount > 0::numeric),
        realized_pnl numeric NOT NULL DEFAULT 0.00,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.market_state (
        id smallint PRIMARY KEY CHECK (id = 1),
        status text NOT NULL DEFAULT 'CLOSED'::text CHECK (status IN ('OPEN', 'CLOSED')),
        active_round_id integer NOT NULL REFERENCES public.rounds(id),
        announcement text NOT NULL DEFAULT ''::text,
        round_ends_at timestamptz,
        quiet_until timestamptz,
        quiet_message text NOT NULL DEFAULT ''::text,
        quiet_override_code text,
        updated_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.price_presets (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        name text NOT NULL UNIQUE,
        description text NOT NULL DEFAULT ''::text,
        prices_json jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.admins (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        username text NOT NULL UNIQUE,
        password_hash text NOT NULL,
        role text NOT NULL CHECK (role IN ('SUPER_ADMIN', 'MODERATOR')),
        active_session_id text,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE public.cache_versions (
        scope text PRIMARY KEY,
        ver bigint NOT NULL DEFAULT 1
      );
      CREATE TABLE public.rate_limits (
        rate_key text PRIMARY KEY,
        hits integer NOT NULL DEFAULT 0,
        reset_at bigint NOT NULL
      );
    `);

    const executor = createPgliteExecutor(pg);
    const store = createSupabaseStore(executor);
    const app = createVercelApp({
      store,
      sessionSecret: 'vercel-noncascade-secret-32-chars!!',
    });

    const optRes = await app.fetch(new Request('http://localhost/api/admin/teams/1', { method: 'OPTIONS' }));
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers.get('x-content-type-options'), 'nosniff');

    const bootRes = await app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'supaboss', password: 'StrongPgPassword1!' }),
      })
    );
    assert.equal(bootRes.status, 201);
    const { token: adminToken } = (await bootRes.json()) as { token: string };
    const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };

    await app.fetch(
      new Request('http://localhost/api/admin/companies', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ ticker: 'FK1', name: 'Constraint Co', sector: 'Tech', current_price: 80 }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/companies', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ ticker: 'FK2', name: 'Company Del', sector: 'Energy', current_price: 40 }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/teams', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({
          team_code: 'DELTEAM',
          name: 'Delete Target',
          password: 'TeamPassword1!',
          starting_fund: 10000,
        }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/teams', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({
          team_code: 'KEEPTEAM',
          name: 'Keeper Desk',
          password: 'TeamPassword1!',
          starting_fund: 10000,
        }),
      })
    );
    await app.fetch(
      new Request('http://localhost/api/admin/market', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ status: 'OPEN' }),
      })
    );

    const loginDel = (await (
      await app.fetch(
        new Request('http://localhost/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ team_code: 'DELTEAM', password: 'TeamPassword1!' }),
        })
      )
    ).json()) as { token: string; companies: Array<{ id: number; ticker: string }> };
    const loginKeep = (await (
      await app.fetch(
        new Request('http://localhost/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ team_code: 'KEEPTEAM', password: 'TeamPassword1!' }),
        })
      )
    ).json()) as { token: string };

    const fk1Id = loginDel.companies.find((c) => c.ticker === 'FK1')!.id;
    const fk2Id = loginDel.companies.find((c) => c.ticker === 'FK2')!.id;

    // Both teams buy shares, and Round 2 captures round_snapshots referencing teams without ON DELETE CASCADE
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/trade', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${loginDel.token}` },
            body: JSON.stringify({ company_id: fk1Id, side: 'BUY', shares: 3 }),
          })
        )
      ).status,
      200
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/trade', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${loginKeep.token}` },
            body: JSON.stringify({ company_id: fk2Id, side: 'BUY', shares: 5 }),
          })
        )
      ).status,
      200
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/rounds', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ title: 'Snapshot Round' }),
          })
        )
      ).status,
      201
    );

    // Warm participant cache & admin overview cache
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/market/state', {
            headers: { Authorization: `Bearer ${loginDel.token}` },
          })
        )
      ).status,
      200
    );
    const ov1 = (await (
      await app.fetch(
        new Request('http://localhost/api/admin/overview', {
          headers: { Authorization: `Bearer ${adminToken}` },
        })
      )
    ).json()) as { allow_team_delete: boolean; teams: Array<{ id: number; team_code: string }> };
    assert.equal(ov1.allow_team_delete, true);
    const delTeamId = ov1.teams.find((t) => t.team_code === 'DELTEAM')!.id;

    // Delete DELTEAM and FK2 without hitting PostgreSQL 23503 FK constraint violations
    const delTeamRes = await app.fetch(
      new Request(`http://localhost/api/admin/teams/${delTeamId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    );
    assert.equal(delTeamRes.status, 200);

    const delCompRes = await app.fetch(
      new Request(`http://localhost/api/admin/companies/${fk2Id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    );
    assert.equal(delCompRes.status, 200);

    // Cached team session must fail immediately and admin overview must reflect deletion
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/market/state', {
            headers: { Authorization: `Bearer ${loginDel.token}` },
          })
        )
      ).status,
      401
    );
    const ov2 = (await (
      await app.fetch(
        new Request('http://localhost/api/admin/overview', {
          headers: { Authorization: `Bearer ${adminToken}` },
        })
      )
    ).json()) as { teams: Array<{ team_code: string }>; companies: Array<{ ticker: string }> };
    assert.deepEqual(
      ov2.teams.map((t) => t.team_code),
      ['KEEPTEAM']
    );
    assert.deepEqual(
      ov2.companies.map((c) => c.ticker),
      ['FK1']
    );

    // Deleting missing IDs returns 404
    assert.equal(
      (
        await app.fetch(
          new Request(`http://localhost/api/admin/teams/${delTeamId}`, {
            method: 'DELETE',
            headers: { Authorization: `Bearer ${adminToken}` },
          })
        )
      ).status,
      404
    );
    assert.equal(
      (
        await app.fetch(
          new Request(`http://localhost/api/admin/companies/${fk2Id}`, {
            method: 'DELETE',
            headers: { Authorization: `Bearer ${adminToken}` },
          })
        )
      ).status,
      404
    );
  } finally {
    if (prevAllowDelete === undefined) delete process.env.ALLOW_TEAM_DELETE;
    else process.env.ALLOW_TEAM_DELETE = prevAllowDelete;
    await pg.close();
  }
});

test('Vercel Supabase Backend: automatic missing-table schema recovery (SQLi-safe) & bulk team delete', async () => {
  assert.equal(isMissingTableError({ code: '42P01', message: 'relation "teams" does not exist' }), true);
  assert.equal(isMissingTableError({ code: '42703', message: 'column "state_ver" does not exist' }), true);
  assert.equal(
    isMissingTableError({
      cause: new Error('relation "teams; DROP TABLE admins;--" does not exist'),
    }),
    true
  );
  assert.equal(isMissingTableError({ code: '23505', message: 'duplicate key value' }), false);
  assert.equal(isMissingTableError(new Error('connection timeout')), false);

  const pg = new PGlite();
  const executor = createPgliteExecutor(pg);
  const store = createSupabaseStore(executor);
  const prevAllowDelete = process.env.ALLOW_TEAM_DELETE;
  process.env.ALLOW_TEAM_DELETE = 'true';

  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-bulk-recovery-secret-32-chars!',
  });

  try {
    const bootRes = await app.fetch(
      new Request('http://localhost/api/admin/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'vbulksup', password: 'StrongAdminPassword1!' }),
      })
    );
    assert.equal(bootRes.status, 201);
    const { token: adminToken } = (await bootRes.json()) as { token: string };
    const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };

    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/moderators', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ username: 'vmod', password: 'ModPassword123!' }),
          })
        )
      ).status,
      201
    );
    const modLogin = (await (
      await app.fetch(
        new Request('http://localhost/api/admin/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'vmod', password: 'ModPassword123!' }),
        })
      )
    ).json()) as { token: string };

    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/companies', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ ticker: 'VRC', name: 'Vercel Co', sector: 'Cloud', current_price: 80 }),
          })
        )
      ).status,
      201
    );

    for (const [code, name] of [
      ['VB1', 'Vercel Bulk 1'],
      ['VB2', 'Vercel Bulk 2'],
      ['VK1', 'Vercel Keep 1'],
    ]) {
      assert.equal(
        (
          await app.fetch(
            new Request('http://localhost/api/admin/teams', {
              method: 'POST',
              headers: adminHeaders,
              body: JSON.stringify({ team_code: code, name, password: 'TeamPassword1!', starting_fund: 6000 }),
            })
          )
        ).status,
        201
      );
    }

    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/market', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ status: 'OPEN' }),
          })
        )
      ).status,
      200
    );

    const loginVb1 = (await (
      await app.fetch(
        new Request('http://localhost/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ team_code: 'VB1', password: 'TeamPassword1!' }),
        })
      )
    ).json()) as { token: string; companies: Array<{ id: number }> };
    const loginVk1 = (await (
      await app.fetch(
        new Request('http://localhost/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ team_code: 'VK1', password: 'TeamPassword1!' }),
        })
      )
    ).json()) as { token: string };

    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/trade', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${loginVb1.token}` },
            body: JSON.stringify({ company_id: loginVb1.companies[0].id, side: 'BUY', shares: 2 }),
          })
        )
      ).status,
      200
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/rounds', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ title: 'Snap R2' }),
          })
        )
      ).status,
      201
    );

    // Warm participant and admin overview caches
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/market/state', {
            headers: { Authorization: `Bearer ${loginVb1.token}` },
          })
        )
      ).status,
      200
    );
    const ov1 = (await (
      await app.fetch(
        new Request('http://localhost/api/admin/overview', {
          headers: { Authorization: `Bearer ${adminToken}` },
        })
      )
    ).json()) as { teams: Array<{ id: number; team_code: string }> };

    const bulkIds = ov1.teams.filter((t) => t.team_code === 'VB1' || t.team_code === 'VB2').map((t) => t.id);
    assert.equal(bulkIds.length, 2);

    // Feature flag disabled -> 403
    process.env.ALLOW_TEAM_DELETE = 'false';
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/teams/bulk-delete', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ team_ids: bulkIds }),
          })
        )
      ).status,
      403
    );
    process.env.ALLOW_TEAM_DELETE = 'true';

    // Moderator forbidden -> 403; empty / conflicting payloads -> 400
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/teams/bulk-delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${modLogin.token}` },
            body: JSON.stringify({ team_ids: bulkIds }),
          })
        )
      ).status,
      403
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/teams/bulk-delete', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ team_ids: [] }),
          })
        )
      ).status,
      400
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/teams/bulk-delete', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ team_ids: bulkIds, all: true }),
          })
        )
      ).status,
      400
    );

    // Selective bulk delete removes child records and evicts deleted sessions while VK1 survives
    const selRes = await app.fetch(
      new Request('http://localhost/api/admin/teams/bulk-delete', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ team_ids: bulkIds }),
      })
    );
    assert.equal(selRes.status, 200);
    assert.deepEqual(await selRes.json(), { ok: true, deleted: 2 });

    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/market/state', {
            headers: { Authorization: `Bearer ${loginVb1.token}` },
          })
        )
      ).status,
      401
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/market/state', {
            headers: { Authorization: `Bearer ${loginVk1.token}` },
          })
        )
      ).status,
      200
    );

    // Delete all remaining teams
    const allRes = await app.fetch(
      new Request('http://localhost/api/admin/teams/bulk-delete', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ all: true }),
      })
    );
    assert.equal(allRes.status, 200);
    assert.deepEqual(await allRes.json(), { ok: true, deleted: 1 });

    // Runtime DROP TABLE recovery directly on PGlite
    await pg.exec('DROP TABLE IF EXISTS round_snapshots, trades, holdings, teams, market_state, rounds CASCADE;');

    const ovRecoveredRes = await app.fetch(
      new Request('http://localhost/api/admin/overview', {
        headers: { Authorization: `Bearer ${adminToken}` },
      })
    );
    assert.equal(ovRecoveredRes.status, 200);
    const ovRecovered = (await ovRecoveredRes.json()) as {
      rounds: Array<{ round_number: number }>;
      teams: unknown[];
    };
    assert.equal(ovRecovered.rounds.length >= 1, true);
    assert.equal(ovRecovered.teams.length, 0);

    // Verify recovered schema supports creating a team, logging in, opening market, and executing a trade
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/teams', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ team_code: 'VREC1', name: 'Recovered Team', password: 'TeamPassword1!' }),
          })
        )
      ).status,
      201
    );
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/admin/market', {
            method: 'POST',
            headers: adminHeaders,
            body: JSON.stringify({ status: 'OPEN' }),
          })
        )
      ).status,
      200
    );
    const recovLogin = (await (
      await app.fetch(
        new Request('http://localhost/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ team_code: 'VREC1', password: 'TeamPassword1!' }),
        })
      )
    ).json()) as { token: string; companies: Array<{ id: number }> };
    assert.equal(
      (
        await app.fetch(
          new Request('http://localhost/api/trade', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${recovLogin.token}` },
            body: JSON.stringify({ company_id: recovLogin.companies[0].id, side: 'BUY', shares: 1 }),
          })
        )
      ).status,
      200
    );
  } finally {
    if (prevAllowDelete === undefined) delete process.env.ALLOW_TEAM_DELETE;
    else process.env.ALLOW_TEAM_DELETE = prevAllowDelete;
    await pg.close();
  }
});

test('Vercel Supabase Backend: live broadcast lifecycle, repeat same-text ID bump, ETag invalidation, active trading, and stop clear', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-broadcast-secret-32-chars-min',
    allowTeamDelete: false,
  });

  const bootRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'vbcadmin', password: 'StrongPassword1!' }),
    })
  );
  assert.equal(bootRes.status, 201);
  const { token: adminToken } = (await bootRes.json()) as { token: string };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };

  await app.fetch(
    new Request('http://localhost/api/admin/companies', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ ticker: 'VBC', name: 'Vercel Broadcast', sector: 'Tech', current_price: 30 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/teams', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ team_code: 'VBTM1', name: 'Vercel Desk', password: 'TeamPassword1!', starting_fund: 5000 }),
    })
  );
  await app.fetch(
    new Request('http://localhost/api/admin/market', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ status: 'OPEN' }),
    })
  );

  const loginRes = await app.fetch(
    new Request('http://localhost/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ team_code: 'VBTM1', password: 'TeamPassword1!' }),
    })
  );
  assert.equal(loginRes.status, 200);
  const { token: teamToken, companies } = (await loginRes.json()) as {
    token: string;
    companies: Array<{ id: number }>;
  };

  const unauthBc = await app.fetch(
    new Request('http://localhost/api/admin/broadcast', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
      body: JSON.stringify({ action: 'start', message: 'Hijack' }),
    })
  );
  assert.equal(unauthBc.status === 401 || unauthBc.status === 403, true);

  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/broadcast', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ action: 'start', message: '  ' }),
        })
      )
    ).status,
    400
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/broadcast', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ action: 'start', message: 'Notice', unexpected: 1 }),
        })
      )
    ).status,
    400
  );

  const start1Res = await app.fetch(
    new Request('http://localhost/api/admin/broadcast', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ action: 'start', duration_seconds: null, message: 'Floor alert active' }),
    })
  );
  assert.equal(start1Res.status, 200);
  const start1 = (await start1Res.json()) as {
    ok: boolean;
    active: boolean;
    broadcast_id: string | null;
    broadcast_until: string | null;
  };
  assert.equal(start1.ok, true);
  assert.equal(start1.active, true);
  assert.equal(start1.broadcast_until, null);

  const state1Res = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${teamToken}` },
    })
  );
  assert.equal(state1Res.status, 200);
  const etag1 = state1Res.headers.get('etag')!;
  const state1 = (await state1Res.json()) as {
    market_state: { broadcast: { id: string; message: string; expires_at: string | null } | null };
  };
  assert.deepEqual(state1.market_state.broadcast, {
    id: start1.broadcast_id,
    message: 'Floor alert active',
    expires_at: null,
  });
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/market/state', {
          headers: { Authorization: `Bearer ${teamToken}`, 'If-None-Match': etag1 },
        })
      )
    ).status,
    304
  );

  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/trade', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${teamToken}` },
          body: JSON.stringify({ company_id: companies[0].id, side: 'BUY', shares: 2 }),
        })
      )
    ).status,
    200
  );

  const start2 = (await (
    await app.fetch(
      new Request('http://localhost/api/admin/broadcast', {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ action: 'start', duration_seconds: 120, message: 'Floor alert active' }),
      })
    )
  ).json()) as { broadcast_id: string };
  assert.notEqual(start2.broadcast_id, start1.broadcast_id);

  const state2Res = await app.fetch(
    new Request('http://localhost/api/market/state', {
      headers: { Authorization: `Bearer ${teamToken}`, 'If-None-Match': etag1 },
    })
  );
  assert.equal(state2Res.status, 200);

  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/broadcast', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ action: 'stop' }),
        })
      )
    ).status,
    200
  );
  const pubData = (await (
    await app.fetch(new Request('http://localhost/api/market/public'))
  ).json()) as { market_state: { broadcast: unknown } };
  assert.equal(pubData.market_state.broadcast, null);
});

test('Vercel Supabase Backend: bulk team creation accepts optional per-team or default passwords and rejects invalid ones', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-bulkpw-secret-32-chars-min!',
    allowTeamDelete: false,
  });

  const bootRes = await app.fetch(
    new Request('http://localhost/api/admin/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'vbulkpwadmin', password: 'StrongPassword1!' }),
    })
  );
  assert.equal(bootRes.status, 201);
  const { token: adminToken } = (await bootRes.json()) as { token: string };
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };

  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/teams/bulk', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            teams: [{ team_code: 'BAD1', name: 'Bad Pass', password: '123' }],
          }),
        })
      )
    ).status,
    400
  );
  assert.equal(
    (
      await app.fetch(
        new Request('http://localhost/api/admin/teams/bulk', {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            teams: [{ team_code: 'BAD2', name: 'Blank Default' }],
            default_password: '      ',
          }),
        })
      )
    ).status,
    400
  );

  const res1 = await app.fetch(
    new Request('http://localhost/api/admin/teams/bulk', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        teams: [
          { team_code: 'VBP1', name: 'Custom One', starting_fund: 12000, password: 'CustomPass!1' },
          { team_code: 'VBP2', name: 'Default Fallback', starting_fund: 9000 },
        ],
        default_password: 'SharedDefault22',
      }),
    })
  );
  assert.equal(res1.status, 201);
  const body1 = (await res1.json()) as {
    created: Array<{ team_code: string; password: string }>;
  };
  assert.equal(body1.created.find((t) => t.team_code === 'VBP1')?.password, 'CustomPass!1');
  assert.equal(body1.created.find((t) => t.team_code === 'VBP2')?.password, 'SharedDefault22');

  const res2 = await app.fetch(
    new Request('http://localhost/api/admin/teams/bulk', {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        teams: [{ team_code: 'VBP3', name: 'Auto Random' }],
        password_length: 11,
      }),
    })
  );
  assert.equal(res2.status, 201);
  const body2 = (await res2.json()) as {
    created: Array<{ team_code: string; password: string }>;
  };
  assert.equal(body2.created[0].password.length, 11);

  for (const [team_code, password] of [
    ['VBP1', 'CustomPass!1'],
    ['VBP2', 'SharedDefault22'],
    ['VBP3', body2.created[0].password],
  ]) {
    const login = await app.fetch(
      new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ team_code, password }),
      })
    );
    assert.equal(login.status, 200);
  }
});

test('Vercel optimizations: 2s public cache, Server-Timing headers, and verifyDummyPassword matches PASSWORD_HASH_ALGO', async () => {
  const store = createMemoryStore();
  const app = createVercelApp({
    store,
    sessionSecret: 'vercel-opt-secret-32-chars-minimum!!',
    superAdminPassword: 'super-admin-password-123',
  });

  const pubRes = await app.fetch(new Request('http://localhost/api/market/public'));
  assert.equal(pubRes.status, 200);
  assert.equal(pubRes.headers.get('cache-control'), 'public, s-maxage=2');
  const timing = pubRes.headers.get('server-timing') ?? '';
  assert.match(timing, /total;dur=/);

  const statusRes = await app.fetch(new Request('http://localhost/api/admin/status'));
  assert.equal(statusRes.status, 200);
  assert.equal(statusRes.headers.get('cache-control'), 'no-store, no-cache, must-revalidate, private');
  assert.match(statusRes.headers.get('server-timing') ?? '', /total;dur=/);

  const { verifyDummyPassword, getActivePasswordHashAlgo } = await import('./lib/crypto.js');
  const prevAlgo = process.env.PASSWORD_HASH_ALGO;
  try {
    process.env.PASSWORD_HASH_ALGO = 'pbkdf2';
    assert.equal(getActivePasswordHashAlgo(), 'pbkdf2_sha256');
    await verifyDummyPassword('non-existent-team-pass');

    process.env.PASSWORD_HASH_ALGO = 'scrypt';
    assert.equal(getActivePasswordHashAlgo(), 'scrypt');
    await verifyDummyPassword('non-existent-team-pass');
  } finally {
    if (prevAlgo === undefined) delete process.env.PASSWORD_HASH_ALGO;
    else process.env.PASSWORD_HASH_ALGO = prevAlgo;
  }
});





