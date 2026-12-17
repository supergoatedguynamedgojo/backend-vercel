import crypto from 'node:crypto';
import { addHashTiming, nowMs } from './timing.js';

export interface SessionTokenPayload {
  sub: number;
  kind: 'TEAM' | 'ADMIN';
  role?: 'SUPER_ADMIN' | 'MODERATOR';
  sid: string;
  iat: number;
  exp: number;
}

const PBKDF2_ITERATIONS = 100000;
let fallbackSecretHex: string | null = null;
const DUMMY_SCRYPT_HASH =
  'scrypt$16384$8$1$00112233445566778899aabbccddeeff$' + '00'.repeat(32);
const DUMMY_PBKDF2_HASH =
  `pbkdf2_sha256$${PBKDF2_ITERATIONS}$00112233445566778899aabbccddeeff$` + '00'.repeat(32);

export function resolveSessionSecret(configuredSecret?: string): string {
  if (configuredSecret && configuredSecret.trim().length >= 16) {
    return configuredSecret.trim();
  }
  if (!fallbackSecretHex) {
    fallbackSecretHex = crypto.randomBytes(32).toString('hex');
  }
  return fallbackSecretHex;
}

export function generateSessionId(): string {
  return crypto.randomUUID();
}

const PASS_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const PASS_LOWER = 'abcdefghjkmnpqrstuvwxyz';
const PASS_DIGITS = '23456789';
const PASS_ALL = `${PASS_UPPER}${PASS_LOWER}${PASS_DIGITS}`;

export function generateReadablePassword(length = 10): string {
  const targetLen = Math.max(8, Math.min(24, Math.floor(length)));
  const chars: string[] = [
    PASS_UPPER[crypto.randomInt(PASS_UPPER.length)],
    PASS_LOWER[crypto.randomInt(PASS_LOWER.length)],
    PASS_DIGITS[crypto.randomInt(PASS_DIGITS.length)],
  ];
  while (chars.length < targetLen) {
    chars.push(PASS_ALL[crypto.randomInt(PASS_ALL.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  const maxLen = Math.max(aBuf.length, bBuf.length);
  const aPadded = Buffer.alloc(maxLen);
  const bPadded = Buffer.alloc(maxLen);
  aBuf.copy(aPadded);
  bBuf.copy(bPadded);
  return crypto.timingSafeEqual(aPadded, bPadded) && aBuf.length === bBuf.length;
}

const HEX_RE = /^[0-9a-f]+$/i;

function isValidHex(value: string, minBytes: number, maxBytes: number): boolean {
  return (
    value.length >= minBytes * 2 &&
    value.length <= maxBytes * 2 &&
    value.length % 2 === 0 &&
    HEX_RE.test(value)
  );
}

function scryptDerive(password: string, salt: Buffer, n = 16384, r = 8, p = 1): Promise<Buffer> {
  const t0 = nowMs();
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 32, { N: n, r, p }, (err, derivedKey) => {
      addHashTiming(nowMs() - t0);
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

function pbkdf2Derive(password: string, salt: Buffer, iterations = PBKDF2_ITERATIONS): Promise<Buffer> {
  const t0 = nowMs();
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, iterations, 32, 'sha256', (err, derivedKey) => {
      addHashTiming(nowMs() - t0);
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

export function getActivePasswordHashAlgo(): 'scrypt' | 'pbkdf2_sha256' {
  const algo = (process.env.PASSWORD_HASH_ALGO ?? 'scrypt').trim().toLowerCase();
  return algo === 'pbkdf2' || algo === 'pbkdf2_sha256' ? 'pbkdf2_sha256' : 'scrypt';
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  if (getActivePasswordHashAlgo() === 'pbkdf2_sha256') {
    const derived = await pbkdf2Derive(password, salt, PBKDF2_ITERATIONS);
    return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${salt.toString('hex')}$${derived.toString('hex')}`;
  }
  const derived = await scryptDerive(password, salt);
  return `scrypt$16384$8$1$${salt.toString('hex')}$${derived.toString('hex')}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts.length === 4 && parts[0] === 'pbkdf2_sha256') {
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 10000 || iterations > 500000) {
      return false;
    }
    if (!isValidHex(parts[2], 8, 64) || !isValidHex(parts[3], 32, 32)) {
      return false;
    }
    const salt = Buffer.from(parts[2], 'hex');
    const expected = Buffer.from(parts[3], 'hex');
    const actual = await pbkdf2Derive(password, salt, iterations);
    return crypto.timingSafeEqual(actual, expected);
  }
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (
    !Number.isInteger(n) ||
    !Number.isInteger(r) ||
    !Number.isInteger(p) ||
    n < 4096 ||
    n > 65536 ||
    (n & (n - 1)) !== 0 ||
    r < 1 ||
    r > 16 ||
    p < 1 ||
    p > 4
  ) {
    return false;
  }
  if (!isValidHex(parts[4], 8, 64) || !isValidHex(parts[5], 32, 32)) {
    return false;
  }
  const salt = Buffer.from(parts[4], 'hex');
  const expected = Buffer.from(parts[5], 'hex');
  const actual = await scryptDerive(password, salt, n, r, p);
  return crypto.timingSafeEqual(actual, expected);
}

export async function verifyDummyPassword(password: string): Promise<void> {
  const dummyHash =
    getActivePasswordHashAlgo() === 'pbkdf2_sha256' ? DUMMY_PBKDF2_HASH : DUMMY_SCRYPT_HASH;
  await verifyPassword(password, dummyHash);
}

export function signSessionToken(
  payload: Omit<SessionTokenPayload, 'iat' | 'exp'>,
  secret: string,
  ttlSeconds = 60 * 60 * 12
): string {
  const now = Math.floor(Date.now() / 1000);
  const fullPayload: SessionTokenPayload = {
    ...payload,
    iat: now,
    exp: now + ttlSeconds,
  };
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac('sha256', secret).update(signingInput).digest('base64url');
  return `${signingInput}.${sig}`;
}

export function verifySessionToken(token: string, secret: string): SessionTokenPayload | null {
  try {
    if (token.length > 2048) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, sigB64] = parts;

    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as {
      alg?: string;
      typ?: string;
    };
    if (header?.alg !== 'HS256' || header?.typ !== 'JWT') {
      return null;
    }

    const signingInput = `${headerB64}.${payloadB64}`;
    const expectedSig = crypto.createHmac('sha256', secret).update(signingInput).digest();
    const actualSig = Buffer.from(sigB64, 'base64url');
    if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
      return null;
    }

    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as SessionTokenPayload;
    const now = Math.floor(Date.now() / 1000);
    if (
      !parsed ||
      typeof parsed.sub !== 'number' ||
      !Number.isInteger(parsed.sub) ||
      (parsed.kind !== 'TEAM' && parsed.kind !== 'ADMIN') ||
      typeof parsed.sid !== 'string' ||
      parsed.sid.length < 8 ||
      typeof parsed.exp !== 'number' ||
      parsed.exp <= now
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function computeEtag(body: string): string {
  const digest = crypto.createHash('sha256').update(body).digest('base64url').slice(0, 20);
  return `W/"${digest}-${body.length.toString(16)}"`;
}

const QUIET_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function generateQuietOverrideCode(): string {
  const chars: string[] = [];
  for (let i = 0; i < 8; i++) {
    chars.push(QUIET_CODE_ALPHABET[crypto.randomInt(QUIET_CODE_ALPHABET.length)]);
  }
  return `${chars.slice(0, 4).join('')}-${chars.slice(4).join('')}`;
}

export function normalizeQuietCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function isQuietModeActive(quietUntil?: string | null, nowMs = Date.now()): boolean {
  if (!quietUntil) return false;
  const endMs = Date.parse(quietUntil);
  return Number.isFinite(endMs) && endMs > nowMs;
}

export function signQuietOverrideToken(overrideCode: string, secret: string): string {
  const normalized = normalizeQuietCode(overrideCode);
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`quiet-override:v1:${normalized}`)
    .digest('base64url');
  return `qo1.${sig}`;
}

export function verifyQuietOverrideToken(
  token: string | null | undefined,
  activeOverrideCode: string | null | undefined,
  secret: string
): boolean {
  if (!token || !activeOverrideCode || token.length > 256) return false;
  if (!token.startsWith('qo1.')) return false;
  const expected = signQuietOverrideToken(activeOverrideCode, secret);
  const actualBuf = Buffer.from(token, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export interface ClientBroadcastPayload {
  id: string;
  message: string;
  expires_at: string | null;
}

export function generateBroadcastId(): string {
  return `bc_${generateSessionId().slice(0, 16)}`;
}

export function isBroadcastActive(
  broadcastMessage?: string | null,
  broadcastUntil?: string | null,
  nowMs = Date.now()
): boolean {
  const msg = (broadcastMessage ?? '').trim();
  if (!msg) return false;
  if (!broadcastUntil) return true;
  const endMs = Date.parse(broadcastUntil);
  return Number.isFinite(endMs) && endMs > nowMs;
}

export function buildClientBroadcast(
  state: {
    broadcast_id?: string | null;
    broadcast_message?: string | null;
    broadcast_until?: string | null;
  },
  nowMs = Date.now()
): ClientBroadcastPayload | null {
  if (!isBroadcastActive(state.broadcast_message, state.broadcast_until, nowMs)) {
    return null;
  }
  const msg = (state.broadcast_message ?? '').trim();
  const id = state.broadcast_id && state.broadcast_id.trim() ? state.broadcast_id.trim() : 'bc_live';
  return {
    id,
    message: msg,
    expires_at: state.broadcast_until ?? null,
  };
}


