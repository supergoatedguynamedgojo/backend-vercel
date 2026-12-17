import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildPgPoolConfig,
  loadLocalEnvFiles,
  parseEnvFileContent,
  redactConnectionString,
  resolveSupabaseConfig,
} from './supabase.js';

test('resolveSupabaseConfig: uses only DB_URL and auto-enables TLS on Neon/managed hosts', () => {
  const cfg = resolveSupabaseConfig({
    DB_URL:
      'postgresql://neondb_owner:secretpass@ep-example-pooler.c-5.ap-southeast-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require',
    DATABASE_URL: 'postgresql://local:local@127.0.0.1:5432/other',
  });

  assert.equal(cfg.ssl, true);
  assert.equal(cfg.sslRejectUnauthorized, false);
  assert.equal(cfg.poolMax, 3);
  assert.ok(cfg.connectionString.includes('ep-example-pooler.c-5.ap-southeast-1.aws.neon.tech'));
  assert.equal(cfg.connectionString.includes('sslmode='), false);
  assert.ok(cfg.connectionString.includes('channel_binding=require'));

  const poolCfg = buildPgPoolConfig(cfg);
  assert.deepEqual(poolCfg.ssl, { rejectUnauthorized: false });
  assert.equal(poolCfg.max, 3);
  assert.equal('statement_timeout' in poolCfg, false);
  assert.equal(poolCfg.query_timeout, 10_000);

  // Legacy DB env vars are ignored when DB_URL is not set
  assert.throws(
    () =>
      resolveSupabaseConfig({
        SUPABASE_DB_URL: 'postgresql://user:pass@127.0.0.1:5432/db',
        DATABASE_URL: 'postgresql://user:pass@127.0.0.1:5432/db',
        POSTGRES_URL: 'postgresql://user:pass@127.0.0.1:5432/db',
        SUPABASE_POSTGRES_URL: 'postgresql://user:pass@127.0.0.1:5432/db',
      }),
    (err: unknown) => err instanceof Error && /DB_URL/.test(err.message)
  );
});

test('resolveSupabaseConfig: handles sslmode variants in DB_URL and loopback hosts', () => {
  const verifyFull = resolveSupabaseConfig({
    DB_URL: 'postgres://user:my-secret-pw@db.customhost.internal:5432/app?sslmode=verify-full',
  });

  assert.equal(verifyFull.ssl, true);
  assert.equal(verifyFull.sslRejectUnauthorized, true);
  assert.equal(verifyFull.poolMax, 3);
  assert.equal(verifyFull.connectionString.includes('sslmode='), false);

  const localCfg = resolveSupabaseConfig({
    DB_URL: 'postgresql://postgres:postgres@127.0.0.1:5432/stock_shocks',
  });
  assert.equal(localCfg.ssl, false);
  assert.equal(buildPgPoolConfig(localCfg).ssl, undefined);

  const forcedOff = resolveSupabaseConfig({
    DB_URL: 'postgresql://neondb_owner:pass@ep-example.neon.tech/neondb?sslmode=disable',
  });
  assert.equal(forcedOff.ssl, false);
});

test('resolveSupabaseConfig & redactConnectionString: never leak passwords in errors or redacted URIs', () => {
  assert.throws(
    () => resolveSupabaseConfig({}),
    (err: unknown) => err instanceof Error && /DB_URL/.test(err.message)
  );

  assert.throws(
    () =>
      resolveSupabaseConfig({
        DB_URL: 'https://example.neon.tech',
      }),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /DB_URL/);
      assert.match(err.message, /postgres:\/\//i);
      return true;
    }
  );

  assert.throws(
    () =>
      resolveSupabaseConfig({
        DB_URL:
          'postgresql://neondb_owner:[YOUR-PASSWORD]@ep-example.neon.tech/neondb?sslmode=require',
      }),
    (err: unknown) => err instanceof Error && /\[YOUR-PASSWORD\]/.test(err.message)
  );

  assert.throws(
    () =>
      resolveSupabaseConfig({
        DB_URL: 'http://user:TOP_SECRET_PASSWORD@bad.host/db',
      }),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /postgres:\/\//i);
      assert.equal(err.message.includes('TOP_SECRET_PASSWORD'), false);
      return true;
    }
  );

  const redacted = redactConnectionString(
    'postgresql://adminuser:MY_SUPER_SECRET@ep-example.neon.tech/neondb?sslmode=require'
  );
  assert.equal(redacted.includes('MY_SUPER_SECRET'), false);
  assert.equal(redacted.includes('adminuser'), false);
  assert.ok(redacted.includes('ep-example.neon.tech/neondb'));
});

test('parseEnvFileContent & loadLocalEnvFiles: preserves env precedence (shell > .env.local > .env)', () => {
  const parsed = parseEnvFileContent(
    [
      '# Database configuration',
      'DB_URL="postgresql://neondb_owner:pw123@ep-example.neon.tech/neondb?sslmode=require"',
      "export SESSION_SECRET='super-secret-value'",
      'PORT=3000 # inline comment',
    ].join('\r\n')
  );

  assert.equal(
    parsed.DB_URL,
    'postgresql://neondb_owner:pw123@ep-example.neon.tech/neondb?sslmode=require'
  );
  assert.equal(parsed.SESSION_SECRET, 'super-secret-value');
  assert.equal(parsed.PORT, '3000');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ace-supa-env-'));
  const prevA = process.env.ACE_SUPA_A;
  const prevB = process.env.ACE_SUPA_B;
  const prevC = process.env.ACE_SUPA_C;
  try {
    fs.writeFileSync(
      path.join(tmpDir, '.env'),
      'ACE_SUPA_A=from_env\nACE_SUPA_B=from_env\nACE_SUPA_C=from_env\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, '.env.local'),
      'ACE_SUPA_A=from_env_local\nACE_SUPA_B=from_env_local\n',
      'utf8'
    );
    process.env.ACE_SUPA_A = 'from_shell';
    delete process.env.ACE_SUPA_B;
    delete process.env.ACE_SUPA_C;

    loadLocalEnvFiles({ force: true, cwd: tmpDir });
    assert.equal(process.env.ACE_SUPA_A, 'from_shell');
    assert.equal(process.env.ACE_SUPA_B, 'from_env_local');
    assert.equal(process.env.ACE_SUPA_C, 'from_env');
  } finally {
    if (prevA === undefined) delete process.env.ACE_SUPA_A;
    else process.env.ACE_SUPA_A = prevA;
    if (prevB === undefined) delete process.env.ACE_SUPA_B;
    else process.env.ACE_SUPA_B = prevB;
    if (prevC === undefined) delete process.env.ACE_SUPA_C;
    else process.env.ACE_SUPA_C = prevC;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
