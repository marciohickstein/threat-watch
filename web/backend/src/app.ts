import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { agentApi } from './agents/routes.js';
import { alertsApi } from './alerts/routes.js';
import { adminApi } from './machines/routes.js';

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  // Cheap, safe response headers (clickjacking, MIME sniffing, referrer). CSP/HSTS belong at nginx.
  app.use((_req, res, next) => {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });
  // 2 MiB per batch (spec §4); express's default 100 kB would 413 ordinary batches.
  app.use(express.json({ limit: '2mb' }));
  app.use('/api/v1', agentApi);
  app.use('/api', adminApi);
  app.use('/api', alertsApi);
  app.get('/health', (_req, res) => { res.json({ ok: true }); });
  // In the container, serve the built dashboard (STATIC_DIR set). Dev/tests leave it unset.
  const staticDir = process.env.STATIC_DIR;
  if (staticDir) {
    app.use(express.static(staticDir));
    app.use((req, res, next) => {
      if (req.method !== 'GET' || req.path.startsWith('/api/')) return next(); // SPA fallback, never /api
      res.sendFile(path.join(staticDir, 'index.html'));
    });
  }
  app.use((err: Error & { status?: number }, _req: Request, res: Response, _next: NextFunction) => {
    // body-parser sets 400 (bad JSON) / 413 (too large); anything else is ours: 500 so the agent retries later.
    const status = err.status && err.status < 500 ? err.status : 500;
    if (status === 500) console.error(JSON.stringify({ level: 'error', msg: err.message }));
    res.status(status).json({ error: status === 500 ? 'internal' : err.message });
  });
  return app;
}
