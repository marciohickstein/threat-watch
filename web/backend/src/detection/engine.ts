import { QueryTypes, type Transaction } from 'sequelize';
import { sequelize } from '../db.js';

type Rule = { id: string; category: string; severity: string; enabled: boolean; threshold: number; window_sec: number };
type Ev = {
  id: string; type: string; occurred_at: Date; source_ip: string | null; username: string | null;
  machine_id: string; client_id: string;
};

const q = <T extends object>(t: Transaction, sql: string, bind: unknown[] = []) =>
  sequelize.query<T>(sql, { bind, type: QueryTypes.SELECT, transaction: t });

async function loadRules(t: Transaction) {
  const rows = await q<Rule>(t, 'SELECT * FROM detection_rules WHERE enabled');
  return new Map(rows.map((r) => [r.id, r]));
}

// Failed attempts from one IP against one machine in (T - window, T].
// sshd logs "Invalid user X" and then "Failed password for invalid user X" for the same attempt: an invalid_user only
// counts when no authentication_failed from the same IP:port is near it, so one attempt is never counted twice (spec §7).
// shortcut: windows end at the event's own time, which relies on the agent's FIFO delivery; use sliding windows if
// events start arriving out of order (multiple collectors per machine).
function failures(t: Transaction, ev: Ev, windowSec: number, username?: string) {
  return q<{ id: string; username: string | null }>(t,
    `SELECT e.id, e.username FROM events e
      WHERE e.agent_id IN (SELECT id FROM agents WHERE machine_id = $1)
        AND e.source_ip = $2
        AND e.occurred_at > $3::timestamptz - make_interval(secs => $4) AND e.occurred_at <= $3::timestamptz
        ${username !== undefined ? 'AND e.username = $5' : ''}
        AND (e.type = 'authentication_failed' OR (e.type = 'invalid_user' AND NOT EXISTS (
          SELECT 1 FROM events f
           WHERE f.agent_id = e.agent_id AND f.type = 'authentication_failed'
             AND f.source_ip = e.source_ip AND f.source_port IS NOT DISTINCT FROM e.source_port
             AND f.occurred_at BETWEEN e.occurred_at - interval '2 minutes' AND e.occurred_at + interval '2 minutes')))`,
    [ev.machine_id, ev.source_ip, ev.occurred_at, windowSec, ...(username !== undefined ? [username] : [])]);
}

// Creates the alert or aggregates into the unresolved one with the same fingerprint; evidence is idempotent
// (alert_events PK), so reprocessing an event never inflates the count.
async function raise(t: Transaction, rule: Rule, ev: Ev, fingerprint: string, evidence: string[], username: string | null) {
  const [al] = await q<{ id: string }>(t,
    `INSERT INTO alerts (client_id, machine_id, rule_id, category, severity, fingerprint, source_ip, username, first_seen, last_seen)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
     ON CONFLICT (fingerprint) WHERE status <> 'resolved' DO UPDATE SET updated_at = now()
     RETURNING id`,
    [ev.client_id, ev.machine_id, rule.id, rule.category, rule.severity, fingerprint, ev.source_ip, username, ev.occurred_at]);
  // Update totals from only the newly linked events (bounded by the rule window). Re-aggregating the whole
  // evidence history on every hit is O(n^2) under a sustained attack; the ON CONFLICT dedup makes the increment exact.
  await q(t,
    `WITH ins AS (
       INSERT INTO alert_events (alert_id, event_id) SELECT $1, unnest($2::bigint[])
       ON CONFLICT DO NOTHING RETURNING event_id),
     agg AS (SELECT count(*) n, min(e.occurred_at) lo, max(e.occurred_at) hi FROM ins JOIN events e ON e.id = ins.event_id)
     UPDATE alerts SET count = count + agg.n,
            first_seen = LEAST(first_seen, COALESCE(agg.lo, first_seen)),
            last_seen = GREATEST(last_seen, COALESCE(agg.hi, last_seen))
       FROM agg WHERE id = $1`, [al!.id, evidence]);
}

// Returns true when any alert was created or updated.
async function evaluate(t: Transaction, ev: Ev, rules: Map<string, Rule>): Promise<boolean> {
  if (!ev.source_ip) return false;
  const fp = (rule: string, ...parts: string[]) => [rule, ev.machine_id, ev.source_ip, ...parts].join(':');
  let changed = false;

  if (ev.type === 'authentication_failed' || ev.type === 'invalid_user') {
    const brute = rules.get('brute_force');
    if (brute) {
      const rows = await failures(t, ev, brute.window_sec);
      if (rows.length >= brute.threshold) {
        await raise(t, brute, ev, fp(brute.id), rows.map((r) => r.id), null);
        changed = true;
      }
    }
    const spray = rules.get('password_spraying');
    if (spray) {
      const rows = await failures(t, ev, spray.window_sec);
      if (new Set(rows.map((r) => r.username).filter((u) => u !== null)).size >= spray.threshold) {
        await raise(t, spray, ev, fp(spray.id), rows.map((r) => r.id), null);
        changed = true;
      }
    }
  }

  // A successful login alone is never an alert; only when it follows repeated failures for the same user and IP (AC05).
  const laf = rules.get('login_after_failures');
  if (laf && ev.type === 'authentication_accepted' && ev.username !== null) {
    const rows = await failures(t, ev, laf.window_sec, ev.username);
    if (rows.length >= laf.threshold) {
      await raise(t, laf, ev, fp(laf.id, ev.username), [...rows.map((r) => r.id), ev.id], ev.username);
      changed = true;
    }
  }
  return changed;
}

// Claims up to `limit` queued events, evaluates them and removes them from the outbox in one transaction:
// a crash rolls everything back and the events are evaluated again. SKIP LOCKED lets several workers run.
export async function processOutbox(limit = 500): Promise<number> {
  return sequelize.transaction(async (t) => {
    const rules = await loadRules(t);
    const rows = await q<Ev>(t,
      `SELECT e.id, e.type, e.occurred_at, host(e.source_ip) source_ip, e.username, m.id machine_id, m.client_id
         FROM outbox o JOIN events e ON e.id = o.event_id JOIN agents a ON a.id = e.agent_id JOIN machines m ON m.id = a.machine_id
        ORDER BY o.event_id LIMIT $1 FOR UPDATE OF o SKIP LOCKED`, [limit]);
    let changed = false;
    for (const ev of rows) changed = (await evaluate(t, ev, rules)) || changed;
    if (rows.length) await q(t, 'DELETE FROM outbox WHERE event_id = ANY($1::bigint[])', [rows.map((r) => r.id)]);
    // NOTIFY is delivered on commit, so dashboards never hear about alerts that were rolled back.
    if (changed) await q(t, `SELECT pg_notify('alerts', '')`);
    return rows.length;
  });
}

// Operational warnings: raised while the condition holds, resolved by the system when it clears.
export async function checkAgents(): Promise<void> {
  await sequelize.transaction(async (t) => {
    const rules = await loadRules(t);
    const offline = rules.get('agent_offline');
    const conditions: [string, string][] = [
      ['agent_offline', `a.last_seen < now() - make_interval(secs => ${offline?.window_sec ?? 300})`],
      ['agent_degraded', `a.last_seen >= now() - make_interval(secs => ${offline?.window_sec ?? 300})
                          AND a.health->>'collectorStatus' IN ('degraded', 'error')`],
    ];
    let changed = false;
    for (const [ruleId, cond] of conditions) {
      const state = `SELECT m.id machine_id, m.client_id FROM machines m
                       JOIN agents a ON a.machine_id = m.id AND a.revoked_at IS NULL AND a.last_seen IS NOT NULL
                      WHERE m.active AND ${cond}`;
      const rule = rules.get(ruleId);
      if (rule) {
        const opened = await q(t,
          `INSERT INTO alerts (client_id, machine_id, rule_id, category, severity, fingerprint, first_seen, last_seen, count)
           SELECT s.client_id, s.machine_id, $1, $2, $3, $1 || ':' || s.machine_id, now(), now(), 1 FROM (${state}) s
           ON CONFLICT (fingerprint) WHERE status <> 'resolved' DO UPDATE SET last_seen = now(), updated_at = now()
           RETURNING (xmax = 0) AS created`, [rule.id, rule.category, rule.severity]);
        changed ||= opened.some((r) => (r as { created: boolean }).created);
      }
      // Also clears alerts of rules that were disabled meanwhile.
      const resolved = await q<{ id: string }>(t,
        `UPDATE alerts al SET status = 'resolved', resolved_at = now(), updated_at = now()
          WHERE al.rule_id = $1 AND al.status <> 'resolved' AND ($2 OR al.machine_id NOT IN (SELECT machine_id FROM (${state}) s))
        RETURNING al.id`, [ruleId, !rule]);
      for (const r of resolved)
        await q(t, `INSERT INTO audit_logs (actor, action, target_type, target_id, details) VALUES ('system', 'alert.resolve', 'alert', $1, $2)`,
          [r.id, JSON.stringify({ comment: 'condição normalizada automaticamente' })]);
      changed ||= resolved.length > 0;
    }
    if (changed) await q(t, `SELECT pg_notify('alerts', '')`);
  });
}
