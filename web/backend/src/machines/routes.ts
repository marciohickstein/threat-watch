import { Router } from 'express';
// shortcut: geoip-lite keeps its bundled GeoLite DB in RAM (~115 MB RSS) and ages with the package; switch to a
// refreshed MaxMind mmdb (`npm run updatedb` with a license key) if accuracy or memory starts to matter.
import geoip from 'geoip-lite';
import { QueryTypes } from 'sequelize';
import { select, sequelize } from '../db.js';
import { EVENT_TYPES } from '../events/validate.js';

// shortcut: no login/RBAC yet (spec stage 1) — the server binds to 127.0.0.1 by default; never expose it as is.
export const adminApi = Router();
const UUID = /^[0-9a-f-]{36}$/i;
const OFFLINE_AFTER_SEC = 300;

adminApi.get('/machines', async (_req, res) => {
  const rows = await select<Record<string, unknown>>(
    `SELECT m.id, m.name, m.hostname, m.environment, c.name "client",
            a.id "agentId", a.version, a.reported_hostname "reportedHostname", a.reported_os "reportedOs",
            a.last_seen "lastSeen", a.health, m.notify_emails "notifyEmails",
            m.notify_security "notifySecurity", m.notify_operational "notifyOperational",
            m.notify_last_sent_at "notifyLastSentAt", m.notify_last_error "notifyLastError", m.notify_last_error_at "notifyLastErrorAt",
            (SELECT max(occurred_at) FROM events e WHERE e.agent_id = a.id) "lastEvent",
            CASE WHEN a.id IS NULL OR a.last_seen IS NULL THEN 'pending'
                 WHEN a.last_seen < now() - make_interval(secs => $1) THEN 'offline'
                 WHEN coalesce(a.health->>'collectorStatus', 'healthy') NOT IN ('healthy', 'starting') THEN 'degraded'
                 ELSE 'online' END "status"
       FROM machines m JOIN clients c ON c.id = m.client_id
       LEFT JOIN agents a ON a.machine_id = m.id AND a.revoked_at IS NULL
      WHERE m.active ORDER BY c.name, m.name`, [OFFLINE_AFTER_SEC]);
  res.json(rows);
});

// Email recipients for this machine's alerts, per category (security / operational).
const EMAIL = /^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$/;
adminApi.put('/machines/:id/notifications', async (req, res) => {
  const { emails, security, operational } = req.body ?? {};
  if (!UUID.test(req.params.id)) return res.status(400).json({ error: 'id' });
  if (!Array.isArray(emails) || emails.length > 20 ||
      !emails.every((e) => typeof e === 'string' && e.length <= 254 && EMAIL.test(e)))
    return res.status(400).json({ error: 'emails' });
  if (typeof security !== 'boolean' || typeof operational !== 'boolean') return res.status(400).json({ error: 'invalid_body' });
  const unique = [...new Set(emails.map((e: string) => e.toLowerCase()))];
  const updated = await sequelize.transaction(async (t) => {
    const rows = await sequelize.query(
      `UPDATE machines SET notify_emails = $2, notify_security = $3, notify_operational = $4 WHERE id = $1 AND active RETURNING id`,
      { bind: [req.params.id, unique, security, operational], type: QueryTypes.SELECT, transaction: t });
    if (rows.length)
      await sequelize.query(
        `INSERT INTO audit_logs (actor, action, target_type, target_id, details) VALUES ('local-admin', 'machine.notifications', 'machine', $1, $2)`,
        { bind: [req.params.id, JSON.stringify({ emails: unique, security, operational })], transaction: t });
    return rows.length;
  });
  if (!updated) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true });
});

// Queues a test email: a resolved (so it never shows as active) alert the worker mails like any new one.
// Only the worker has the SMTP settings; the result shows up as the machine's last send / last error.
adminApi.post('/machines/:id/notifications/test', async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(400).json({ error: 'id' });
  const result = await sequelize.transaction(async (t) => {
    const [m] = await sequelize.query<{ id: string; client_id: string; emails: string[]; security: boolean; operational: boolean }>(
      `SELECT id, client_id, notify_emails emails, notify_security security, notify_operational operational
         FROM machines WHERE id = $1 AND active`, { bind: [req.params.id], type: QueryTypes.SELECT, transaction: t });
    if (!m) return 404;
    if (!m.emails.length || !(m.security || m.operational)) return 409;
    const [rule, category, severity] = m.security ? ['brute_force', 'security', 'high'] : ['agent_offline', 'operational', 'medium'];
    await sequelize.query(
      `INSERT INTO alerts (client_id, machine_id, rule_id, category, severity, fingerprint, status, resolved_at, first_seen, last_seen, count)
       VALUES ($1, $2, $3, $4, $5, 'test:' || gen_random_uuid(), 'resolved', now(), now(), now(), 0)`,
      { bind: [m.client_id, m.id, rule, category, severity], transaction: t });
    await sequelize.query(
      `INSERT INTO audit_logs (actor, action, target_type, target_id, details) VALUES ('local-admin', 'machine.notifications.test', 'machine', $1, $2)`,
      { bind: [m.id, JSON.stringify({ emails: m.emails })], transaction: t });
    return 202;
  });
  if (result === 404) return res.status(404).json({ error: 'not_found' });
  if (result === 409) return res.status(409).json({ error: 'no_recipients' });
  res.status(202).json({ ok: true });
});

// Cursor pagination on (occurred_at, id); filters combine with AND.
adminApi.get('/events', async (req, res) => {
  const q = req.query as Record<string, string | undefined>;
  const limit = Math.min(Math.max(Number(q.limit) || 50, 1), 200);
  const where: string[] = ["e.service = 'ssh'"]; // HTTP requests are seen through their alerts
  const bind: unknown[] = [];
  const add = (sql: string, v: unknown) => { bind.push(v); where.push(sql.replace('?', `$${bind.length}`)); };
  if (q.machineId) { if (!UUID.test(q.machineId)) return res.status(400).json({ error: 'machineId' }); add('m.id = ?', q.machineId); }
  if (q.type) { if (!EVENT_TYPES.includes(q.type)) return res.status(400).json({ error: 'type' }); add('e.type = ?', q.type); }
  if (q.ip) add('host(e.source_ip) = ?', q.ip);
  if (q.username) add('e.username = ?', q.username);
  if (q.before) {
    const [ts, id] = q.before.split('_');
    if (!ts || !/^\d+$/.test(id ?? '') || Number.isNaN(Date.parse(ts))) return res.status(400).json({ error: 'before' });
    bind.push(ts, id);
    where.push(`(e.occurred_at, e.id) < ($${bind.length - 1}::timestamptz, $${bind.length}::bigint)`);
  }
  bind.push(limit + 1);
  const rows = await select<{ id: string; occurredAt: Date }>(
    `SELECT e.id, e.event_id "eventId", e.type, e.occurred_at "occurredAt", e.received_at "receivedAt",
            host(e.source_ip) "sourceIp", e.source_port "sourcePort", e.username, e.method, e.reason, e.truncated,
            m.id "machineId", m.name "machineName"
       FROM events e JOIN agents a ON a.id = e.agent_id JOIN machines m ON m.id = a.machine_id
      WHERE ${where.join(' AND ')}
      ORDER BY e.occurred_at DESC, e.id DESC LIMIT $${bind.length}`, bind);
  const page = rows.slice(0, limit);
  const last = page.at(-1);
  res.json({ events: page, next: rows.length > limit && last ? `${new Date(last.occurredAt).toISOString()}_${last.id}` : null });
});

adminApi.get('/dashboard', async (req, res) => {
  const hours = Math.min(Math.max(Number(req.query.hours) || 24, 1), 24 * 90);
  const since = `now() - make_interval(hours => ${hours})`; // hours is a clamped integer, safe to inline
  const [byType, topIps, topUsers, perHour, ipCounts] = await Promise.all([
    select(`SELECT type, count(*)::int n FROM events WHERE occurred_at > ${since} AND service = 'ssh' GROUP BY type`),
    select(`SELECT host(source_ip) ip, count(*)::int n FROM events
             WHERE occurred_at > ${since} AND type IN ('authentication_failed','invalid_user') AND source_ip IS NOT NULL
             GROUP BY 1 ORDER BY n DESC LIMIT 5`),
    select(`SELECT username, count(*)::int n FROM events
             WHERE occurred_at > ${since} AND type IN ('authentication_failed','invalid_user') AND username IS NOT NULL
             GROUP BY 1 ORDER BY n DESC LIMIT 5`),
    select(`SELECT date_trunc('hour', occurred_at) AS hour, count(*) FILTER (WHERE type IN ('authentication_failed','invalid_user'))::int failures,
                   count(*) FILTER (WHERE type = 'authentication_accepted')::int accepted
              FROM events WHERE occurred_at > ${since} AND service = 'ssh' GROUP BY 1 ORDER BY 1`),
    // Map points: every source IP in the window, failures and accepted logins counted apart.
    select<{ ip: string; failures: number; accepted: number }>(
      `SELECT host(source_ip) ip, count(*) FILTER (WHERE type IN ('authentication_failed','invalid_user'))::int failures,
              count(*) FILTER (WHERE type = 'authentication_accepted')::int accepted
         FROM events WHERE occurred_at > ${since} AND service = 'ssh' AND source_ip IS NOT NULL
        GROUP BY 1 ORDER BY count(*) DESC LIMIT 500`),
  ]);
  // Private/loopback/unknown IPs have no location: left off the map. geoip-lite reports [0, 0] when it knows
  // only the country, which would plot a point in the sea off Africa.
  const geo = ipCounts.flatMap((r) => {
    const g = geoip.lookup(r.ip);
    return g && (g.ll[0] || g.ll[1]) ? [{ ...r, ll: g.ll, country: g.country, city: g.city }] : [];
  });
  res.json({ hours, byType, topIps, topUsers, perHour, geo });
});
