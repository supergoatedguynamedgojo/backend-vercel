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

test('resolveSupabaseConfig: prefers SUPABASE_DB_URL and auto-enables TLS on Supabase pooler hosts', () => {
  const cfg = resolveSupabaseConfig({
    SUPABASE_DB_URL:
      'postgresql://postgres.projref:secretpass@aws-0-ap-south-1.pooler.supabase.com:6543/postgres?pgbouncer=true',
    DATABASE_URL: 'postgresql://local:local@127.0.0.1:5432/other',
  });

  assert.equal(cfg.ssl, true);
  assert.equal(cfg.sslRejectUnauthorized, false);
  assert.equal(cfg.poolMax, 3);
  assert.ok(cfg.connectionString.includes('aws-0-ap-south-1.pooler.supabase.com:6543'));
  assert.ok(cfg.connectionString.includes('pgbouncer=true'));

  const poolCfg = buildPgPoolConfig(cfg);
  assert.deepEqual(poolCfg.ssl, { rejectUnauthorized: false });
  assert.equal(poolCfg.max, 3);
  assert.equal('statement_timeout' in poolCfg, false);
  assert.equal(poolCfg.query_timeout, 10_000);
});

test('resolveSupabaseConfig: strips sslmode query param and respects explicit SSL overrides', () => {
  const withSslMode = resolveSupabaseConfig({
    DATABASE_URL: 'postgres://user:my-secret-pw@db.customhost.internal:5432/app?sslmode=require',
    SUPABASE_POOL_MAX: '5',
    SUPABASE_SSL_REJECT_UNAUTHORIZED: 'true',
  });

  assert.equal(withSslMode.ssl, true);
  assert.equal(withSslMode.sslRejectUnauthorized, true);
  assert.equal(withSslMode.poolMax, 5);
  assert.equal(withSslMode.connectionString.includes('sslmode='), false);

  const localCfg = resolveSupabaseConfig({
    SUPABASE_DB_URL: 'postgresql://postgres:postgres@127.0.0.1:5432/stock_shocks',
  });
  assert.equal(localCfg.ssl, false);
  assert.equal(buildPgPoolConfig(localCfg).ssl, undefined);

  const forcedOff = resolveSupabaseConfig({
    SUPABASE_DB_URL: 'postgresql://postgres.abc:pass@aws-0-us-east-1.pooler.supabase.com:6543/postgres',
    SUPABASE_SSL: 'false',
  });
  assert.equal(forcedOff.ssl, false);
});

test('resolveSupabaseConfig & redactConnectionString: never leak passwords in errors or redacted URIs', () => {
  assert.throws(
    () => resolveSupabaseConfig({}),
    (err: unknown) => err instanceof Error && /SUPABASE_DB_URL/.test(err.message)
  );

  assert.throws(
    () =>
      resolveSupabaseConfig({
        SUPABASE_DB_URL: 'https://projref.supabase.co',
      }),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /Transaction pooler/i);
      assert.match(err.message, /postgres:\/\//i);
      return true;
    }
  );

  assert.throws(
    () =>
      resolveSupabaseConfig({
        SUPABASE_DB_URL:
          'postgresql://postgres.projref:[YOUR-PASSWORD]@aws-0-ap-south-1.pooler.supabase.com:6543/postgres',
      }),
    (err: unknown) => err instanceof Error && /\[YOUR-PASSWORD\]/.test(err.message)
  );

  assert.throws(
    () =>
      resolveSupabaseConfig({
        SUPABASE_DB_URL: 'http://user:TOP_SECRET_PASSWORD@bad.host/db',
      }),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /postgres:\/\//i);
      assert.equal(err.message.includes('TOP_SECRET_PASSWORD'), false);
      return true;
    }
  );

  const redacted = redactConnectionString(
    'postgresql://adminuser:MY_SUPER_SECRET@aws-0-us-east-1.pooler.supabase.com:6543/postgres'
  );
  assert.equal(redacted.includes('MY_SUPER_SECRET'), false);
  assert.equal(redacted.includes('adminuser'), false);
  assert.ok(redacted.includes('aws-0-us-east-1.pooler.supabase.com:6543'));
});

test('parseEnvFileContent & loadLocalEnvFiles: preserves env precedence (shell > .env.local > .env)', () => {
  const parsed = parseEnvFileContent(
    [
      '# Supabase configuration',
      'SUPABASE_DB_URL="postgresql://postgres.ref:pw123@aws-0-ap-south-1.pooler.supabase.com:6543/postgres"',
      "export SESSION_SECRET='super-secret-value'",
      'SUPABASE_POOL_MAX=4 # inline comment',
    ].join('\r\n')
  );

  assert.equal(
    parsed.SUPABASE_DB_URL,
    'postgresql://postgres.ref:pw123@aws-0-ap-south-1.pooler.supabase.com:6543/postgres'
  );
  assert.equal(parsed.SESSION_SECRET, 'super-secret-value');
  assert.equal(parsed.SUPABASE_POOL_MAX, '4');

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
