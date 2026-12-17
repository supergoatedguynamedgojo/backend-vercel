import http from 'node:http';
import { loadLocalEnvFiles } from './lib/supabase.js';

// Load backend-vercel/.env.local & .env (without overriding exported shell vars) before app init.
loadLocalEnvFiles();

const { default: app } = await import('./index.js');

const PORT = Number(process.env.PORT || process.env.BACKEND_PORT || 3000);

const server = http.createServer(async (req, res) => {
  try {
    const host = req.headers.host || `127.0.0.1:${PORT}`;
    const url = `http://${host}${req.url || '/'}`;

    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) {
        for (const item of v) headers.append(k, item);
      } else if (v !== undefined) {
        headers.set(k, v);
      }
    }

    const chunks: Buffer[] = [];
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
    }

    const body = chunks.length > 0 ? (new Uint8Array(Buffer.concat(chunks)) as BodyInit) : undefined;
    const webRequest = new Request(url, {
      method: req.method,
      headers,
      body,
    });

    const webResponse = await app.fetch(webRequest);
    res.statusCode = webResponse.status;
    webResponse.headers.forEach((value, key) => {
      if (key.toLowerCase() !== 'set-cookie') {
        res.setHeader(key, value);
      }
    });
    const getSetCookie = (webResponse.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
    const setCookies = typeof getSetCookie === 'function' ? getSetCookie.call(webResponse.headers) : [];
    if (setCookies.length > 0) {
      res.setHeader('set-cookie', setCookies);
    }
    const arrayBuf = await webResponse.arrayBuffer();
    res.end(Buffer.from(arrayBuf));
  } catch (err) {
    console.error('Stock Shocks Vercel+Supabase local error:', err);
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Internal server error.' }));
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Stock Shocks Vercel Hono + Supabase API listening on http://0.0.0.0:${PORT}`);
});

const shutdown = () => {
  server.close(() => {
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 1000).unref();
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
