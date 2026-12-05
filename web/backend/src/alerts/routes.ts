import { Router } from 'express';
import { QueryTypes } from 'sequelize';
import { select, sequelize } from '../db.js';

// shortcut: no login yet, so audit entries carry a fixed actor; use the session user once auth (stage 1) lands.
const ACTOR = 'local-admin';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STATUSES = ['open', 'acknowledged', 'resolved'];
// Allowed transitions; resolved is final (a new occurrence opens a new alert).
const NEXT: Record<string, string[]> = { open: ['acknowledged', 'resolved'], acknowledged: ['resolved'], resolved: [] };

export const alertsApi = Router();

const ALERT_COLS = `al.id, al.rule_id "ruleId", r.description "ruleDescription", al.category, al.severity, al.status,
  host(al.source_ip) "sourceIp", al.username, al.first_seen "firstSeen", al.last_seen "lastSeen", al.count,
  al.acknowledged_at "acknowledgedAt", al.resolved_at "resolvedAt", m.id "machineId", m.name "machineName", c.name "client"`;
const ALERT_FROM = `alerts al JOIN detection_rules r ON r.id = al.rule_id JOIN machines m ON m.id = al.machine_id
  JOIN clients c ON c.id = al.client_id`;

alertsApi.get('/alerts', async (req, res) => {
  const q = req.query as Record<string, string | undefined>;
  const where: string[] = [];
  const bind: unknown[] = [];
  const add = (sql: string, v: unknown) => { bind.push(v); where.push(sql.replace('?', `$${bind.length}`)); };
  // status=active (default) = open + acknowledged
  const status = q.status ?? 'active';
  if (status === 'active') where.push(`al.status <> 'resolved'`);
  else if (STATUSES.includes(status)) add('al.status = ?', status);
  else if (status !== 'all') return res.status(400).json({ error: 'status' });
  if (q.category) { if (!['security', 'operational'].includes(q.category)) return res.status(400).json({ error: 'category' }); add('al.category = ?', q.category); }
  if (q.machineId) { if (!UUID.test(q.machineId)) return res.status(400).json({ error: 'machineId' }); add('al.machine_id = ?', q.machineId); }
  // shortcut: newest 200 only; add cursor pagination like /api/events when alert volume grows.
  const rows = await select(
    `SELECT ${ALERT_COLS} FROM ${ALERT_FROM} ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY al.last_seen DESC LIMIT 200`, bind);
  res.json(rows);
});

alertsApi.get('/alerts/:id', async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(400).json({ error: 'id' });
  const [alert] = await select(`SELECT ${ALERT_COLS} FROM ${ALERT_FROM} WHERE al.id = $1`, [req.params.id]);
  if (!alert) return res.status(404).json({ error: 'not_found' });
  const [evidence, history, [stats]] = await Promise.all([
    select(`SELECT e.id, e.type, e.occurred_at "occurredAt", host(e.source_ip) "sourceIp", e.source_port "sourcePort",
                   e.username, e.method, e.http_status "httpStatus", e.path
              FROM alert_events ae JOIN events e ON e.id = ae.event_id WHERE ae.alert_id = $1
             ORDER BY e.occurred_at DESC LIMIT 200`, [req.params.id]),
    select(`SELECT at, actor, action, details FROM audit_logs WHERE target_type = 'alert' AND target_id = $1 ORDER BY at`, [req.params.id]),
    // Distinct users among the evidence: the number that matters for password spraying, where `count` is attempts.
    // On-demand and per alert, so it never touches the worker's hot path.
    select<{ distinctUsers: number }>(
      `SELECT count(DISTINCT e.username)::int "distinctUsers" FROM alert_events ae JOIN events e ON e.id = ae.event_id
        WHERE ae.alert_id = $1 AND e.username IS NOT NULL`, [req.params.id]),
  ]);
  res.json({ ...alert, evidence, history, distinctUsers: stats?.distinctUsers ?? 0 });
});

alertsApi.patch('/alerts/:id', async (req, res) => {
  const { status, comment } = req.body ?? {};
  if (!UUID.test(req.params.id)) return res.status(400).json({ error: 'id' });
  if (!['acknowledged', 'resolved'].includes(status)) return res.status(400).json({ error: 'status' });
  if (comment !== undefined && (typeof comment !== 'string' || comment.length > 2000)) return res.status(400).json({ error: 'comment' });

  const result = await sequelize.transaction(async (t) => {
    const [cur] = await sequelize.query<{ status: string }>('SELECT status FROM alerts WHERE id = $1 FOR UPDATE',
      { bind: [req.params.id], type: QueryTypes.SELECT, transaction: t });
    if (!cur) return 404;
    if (!NEXT[cur.status]!.includes(status)) return 409;
    await sequelize.query(
      `UPDATE alerts SET status = $2, updated_at = now(),
         acknowledged_at = CASE WHEN $2 = 'acknowledged' THEN now() ELSE acknowledged_at END,
         resolved_at = CASE WHEN $2 = 'resolved' THEN now() ELSE resolved_at END
       WHERE id = $1`, { bind: [req.params.id, status], transaction: t });
    await sequelize.query(
      `INSERT INTO audit_logs (actor, action, target_type, target_id, details) VALUES ($1, $2, 'alert', $3, $4)`,
      { bind: [ACTOR, status === 'resolved' ? 'alert.resolve' : 'alert.acknowledge', req.params.id,
        JSON.stringify({ from: cur.status, comment: comment ?? null })], transaction: t });
    await sequelize.query(`SELECT pg_notify('alerts', '')`, { transaction: t });
    return 200;
  });
  if (result === 404) return res.status(404).json({ error: 'not_found' });
  if (result === 409) return res.status(409).json({ error: 'invalid_transition' });
  res.json({ ok: true });
});

alertsApi.get('/rules', async (_req, res) => {
  res.json(await select('SELECT id, category, severity, enabled, threshold, window_sec "windowSec", description FROM detection_rules ORDER BY category, id'));
});

alertsApi.patch('/rules/:id', async (req, res) => {
  const { enabled, threshold, windowSec, severity } = req.body ?? {};
  const intOk = (v: unknown, max: number) => v === undefined || (Number.isInteger(v) && (v as number) >= 1 && (v as number) <= max);
  if ((enabled !== undefined && typeof enabled !== 'boolean') || !intOk(threshold, 10_000) || !intOk(windowSec, 86_400) ||
      (severity !== undefined && !['low', 'medium', 'high'].includes(severity)))
    return res.status(400).json({ error: 'invalid_body' });
  const rows = await sequelize.transaction(async (t) => {
    const updated = await sequelize.query(
      `UPDATE detection_rules SET enabled = COALESCE($2, enabled), threshold = COALESCE($3, threshold),
              window_sec = COALESCE($4, window_sec), severity = COALESCE($5, severity)
        WHERE id = $1 RETURNING id`,
      { bind: [req.params.id, enabled ?? null, threshold ?? null, windowSec ?? null, severity ?? null], type: QueryTypes.SELECT, transaction: t });
    if (updated.length)
      await sequelize.query(`INSERT INTO audit_logs (actor, action, target_type, target_id, details) VALUES ($1, 'rule.update', 'rule', $2, $3)`,
        { bind: [ACTOR, req.params.id, JSON.stringify({ enabled, threshold, windowSec, severity })], transaction: t });
    return updated;
  });
  if (!rows.length) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true });
});
