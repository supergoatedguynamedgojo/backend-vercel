import { AsyncLocalStorage } from 'node:async_hooks';
import { performance } from 'node:perf_hooks';
import { metric, waitUntil } from '@vercel/functions';
import { track } from '@vercel/analytics/server';
import type { Context } from 'hono';

export interface RequestTimingMetrics {
  dbMs: number;
  hashMs: number;
}

const timingStorage = new AsyncLocalStorage<RequestTimingMetrics>();

export function runWithRequestTiming<T>(
  fn: (metrics: RequestTimingMetrics) => Promise<T>
): Promise<T> {
  const metrics: RequestTimingMetrics = { dbMs: 0, hashMs: 0 };
  return timingStorage.run(metrics, () => fn(metrics));
}

export function addDbTiming(ms: number): void {
  const store = timingStorage.getStore();
  if (store) store.dbMs += ms;
}

export function addHashTiming(ms: number): void {
  const store = timingStorage.getStore();
  if (store) store.hashMs += ms;
}

export function nowMs(): number {
  return performance.now();
}

export function formatServerTiming(totalMs: number, metrics: RequestTimingMetrics): string {
  const parts = [`total;dur=${totalMs.toFixed(1)}`];
  if (metrics.dbMs > 0) parts.push(`db;dur=${metrics.dbMs.toFixed(1)}`);
  if (metrics.hashMs > 0) parts.push(`hash;dur=${metrics.hashMs.toFixed(1)}`);
  return parts.join(', ');
}

export function recordRequestObservability(
  route: string,
  status: number,
  totalMs: number,
  metrics: RequestTimingMetrics
): void {
  try {
    const tags = { route, status: String(status) };
    metric('api.request_ms', Math.round(totalMs * 100) / 100, tags);
    if (metrics.dbMs > 0) {
      metric('api.db_ms', Math.round(metrics.dbMs * 100) / 100, { route });
    }
    if (metrics.hashMs > 0) {
      metric('api.hash_ms', Math.round(metrics.hashMs * 100) / 100, { route });
    }
  } catch {
    // Never fail user requests due to metrics emission
  }
}

export function trackVercelEvent(
  c: Context,
  eventName: string,
  properties?: Record<string, string | number | boolean | null>
): void {
  if (
    process.env.VERCEL !== '1' ||
    (!process.env.VERCEL_URL && !process.env.VERCEL_WEB_ANALYTICS_ENDPOINT)
  ) {
    return;
  }
  try {
    const p = track(eventName, properties, {
      headers: c.req.raw.headers,
    }).catch(() => {});
    waitUntil(p);
  } catch {
    // Ignore non-Vercel or missing request context errors
  }
}
