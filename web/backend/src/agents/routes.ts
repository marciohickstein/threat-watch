import { Router, type NextFunction, type Request, type Response } from 'express';
import { QueryTypes, UniqueConstraintError } from 'sequelize';
import { bearer, hashSecret, newSecret, select, sequelize } from '../db.js';
import { validateEvent } from '../events/validate.js';
import { notify } from '../realtime.js';

export const agentApi = Router();
const MAX_EVENTS = 100;

type AgentCtx = { agentId: string; machineId: string; machineName: string; clientId: string };

// Identity comes only from the credential, never from ids in the body (spec §4).
async function authAgent(req: Request, res: Response, next: NextFunction) {
  const secret = bearer(req.headers.authorization);
  const [row] = secret
    ? await select<AgentCtx>(
        `SELECT a.id "agentId", m.id "machineId", m.name "machineName", m.client_id "clientId"
           FROM agents a JOIN machines m ON m.id = a.machine_id JOIN clients c ON c.id = m.client_id
          WHERE a.credential_hash = $1 AND a.revoked_at IS NULL AND m.active AND c.active`,
        [hashSecret(secret)])
    : [];
  if (!row) return res.status(401).json({ error: 'invalid_credential' });
  res.locals.agent = row;
  next();
}

const optStr = (v: unknown, max: number) => v === undefined || v === null || (typeof v === 'string' && v.length <= max);

agentApi.post('/agents/register', async (req, res) => {
  const token = bearer(req.headers.authorization);
  if (!token) return res.status(401).json({ error: 'invalid_token' });
  const b = req.body ?? {};
  if (!optStr(b.hostname, 255) || !optStr(b.os, 255) || !optStr(b.version, 32)) return res.status(400).json({ error: 'invalid_body' });

  const credential = newSecret();
  try {
    const result = await sequelize.transaction(async (t) => {
      // Single statement consumes the token: two concurrent registrations can't both succeed.
      const [tok] = await sequelize.query<{ machine_id: string; hostname: string }>(
        `UPDATE enrollment_tokens et SET used_at = now()
           FROM machines m
          WHERE et.token_hash = $1 AND et.used_at IS NULL AND et.revoked_at IS NULL AND et.expires_at > now()
            AND m.id = et.machine_id AND m.active
        RETURNING et.machine_id, m.hostname`,
        { bind: [hashSecret(token)], type: QueryTypes.SELECT, transaction: t });
      if (!tok) return null;
      const [agent] = await sequelize.query<{ id: string }>(
        `INSERT INTO agents (machine_id, credential_hash, version, reported_hostname, reported_os)
         VALUES ($1, $2, $3, $4, $5) RETURNING id`,
        { bind: [tok.machine_id, hashSecret(credential), b.version ?? null, b.hostname ?? null, b.os ?? null], type: QueryTypes.SELECT, transaction: t });
      if (b.hostname && b.hostname !== tok.hostname)
        console.warn(JSON.stringify({ level: 'warn', msg: 'hostname mismatch at registration', machineId: tok.machine_id, expected: tok.hostname, reported: b.hostname }));
      return agent.id;
    });
    if (!result) return res.status(401).json({ error: 'invalid_token' });
    notify('machines', null);
    res.status(201).json({ agentId: result, credential });
  } catch (err) {
    // agents_one_active: the machine already has an agent; the token stays unused (transaction rolled back).
    if (err instanceof UniqueConstraintError) return res.status(409).json({ error: 'agent_already_active' });
    throw err;
  }
});

agentApi.post('/events/batch', authAgent, async (req, res) => {
  const events = req.body?.events;
  if (!Array.isArray(events) || events.length === 0) return res.status(400).json({ error: 'invalid_envelope' });
  if (events.length > MAX_EVENTS) return res.status(413).json({ error: 'too_many_events' });
  const agent = res.locals.agent as AgentCtx;

  const valid = [];
  const rejectedIds = [];
  for (const e of events) {
    const v = validateEvent(e);
    if (v) valid.push(v);
    else rejectedIds.push({ eventId: typeof e?.eventId === 'string' ? e.eventId.slice(0, 64) : null, reason: 'invalid_field' });
  }

  let inserted: unknown[] = [];
  if (valid.length) {
    const cols = 14;
    const values = valid.map((_, i) => `(${Array.from({ length: cols }, (_, j) => `$${i * cols + j + 1}`).join(',')})`).join(',');
    const bind = valid.flatMap((v) => [agent.agentId, v.eventId, v.type, v.occurredAt, v.sourceIp, v.sourcePort,
      v.username, v.method, v.reason, v.truncated, v.schemaVersion, v.service, v.httpStatus, v.path]);
    // ON CONFLICT: resent batches are acknowledged again without duplicating rows (spec AC02).
    // The outbox row is written in the same statement, so only newly stored events reach the detection worker, exactly once.
    inserted = await select(
      `WITH ins AS (
         INSERT INTO events (agent_id, event_id, type, occurred_at, source_ip, source_port, username, method, reason, truncated, schema_version,
                             service, http_status, path)
         VALUES ${values} ON CONFLICT (agent_id, event_id) DO NOTHING
         RETURNING id, event_id "eventId", type, occurred_at "occurredAt", host(source_ip) "sourceIp", source_port "sourcePort",
                   username, method, reason, truncated, service),
       ob AS (INSERT INTO outbox (event_id) SELECT id FROM ins)
       SELECT * FROM ins`,
      bind);
  }
  // HTTP requests are mostly normal traffic: they reach the dashboard only as alerts, never in the live event feed.
  const ssh = (inserted as { service: string }[]).filter((r) => r.service === 'ssh');
  if (ssh.length)
    notify('events', ssh.map(({ service: _, ...r }) => ({ ...r, machineId: agent.machineId, machineName: agent.machineName })));
  // Every valid id is acknowledged, including ones already stored: the agent removes only acknowledged ids from its queue.
  res.json({ acceptedIds: valid.map((v) => v.eventId), rejectedIds });
});

agentApi.post('/agents/heartbeat', authAgent, async (req, res) => {
  const b = req.body;
  if (typeof b !== 'object' || b === null || Array.isArray(b) || JSON.stringify(b).length > 4096 || !optStr(b.version, 32))
    return res.status(400).json({ error: 'invalid_body' });
  const agent = res.locals.agent as AgentCtx;
  // last_seen uses the server clock (spec §5); the agent's own timestamps are kept only inside health.
  await sequelize.query(`UPDATE agents SET last_seen = now(), version = COALESCE($2, version), health = $3 WHERE id = $1`,
    { bind: [agent.agentId, b.version ?? null, JSON.stringify(b)] });
  notify('machines', null);
  res.json({ ok: true });
});
