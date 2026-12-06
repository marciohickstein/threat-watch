// Detection rules (spec §7) and alert workflow, end to end: batch API -> outbox -> engine -> alerts API.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, beforeEach, test } from 'node:test';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { hashSecret, migrator, select, sequelize } from '../src/db.js';
import { checkAgents, isExploitPath, processOutbox } from '../src/detection/engine.js';
import { sendNotifications } from '../src/notifications/email.js';

const app = createApp();
const credential = 'cred-' + randomUUID();
let base = Date.parse('2026-11-29T16:00:00Z');
let port = 40000;

type Alert = { id: string; ruleId: string; count: number; status: string; sourceIp: string; username: string | null; category: string };

const at = (sec: number) => new Date(base + sec * 1000).toISOString();
const ev = (type: string, ip: string, user: string, sec: number, p = port++) => ({
  schemaVersion: 1, eventId: randomUUID(), service: 'ssh', eventType: type, timestamp: at(sec),
  sourceIp: ip, sourcePort: p, username: user, method: 'password',
});
const req = (ip: string, status: number, path: string, sec: number) => ({
  schemaVersion: 1, eventId: randomUUID(), service: 'http', eventType: 'http_request', timestamp: at(sec),
  sourceIp: ip, method: 'GET', httpStatus: status, path,
});
async function send(events: object[]) {
  for (let i = 0; i < events.length; i += 100)
    await request(app).post('/api/v1/events/batch').set('Authorization', `Bearer ${credential}`).send({ events: events.slice(i, i + 100) }).expect(200);
  while ((await processOutbox(7)) > 0); // small claims: exercises evaluation across several transactions
}
const alerts = async (qs = 'status=all') => (await request(app).get(`/api/alerts?${qs}`).expect(200)).body as Alert[];
const byRule = async (rule: string) => (await alerts()).filter((a) => a.ruleId === rule);

before(async () => {
  assert.match(process.env.DATABASE_URL ?? '', /_test$/, 'run via npm test (uses the threatwatch_test database)');
  await migrator.up();
});
beforeEach(async () => {
  await sequelize.query('TRUNCATE events, outbox, alert_events, alerts, audit_logs, enrollment_tokens, agents, machines, clients, ip_allowlist CASCADE');
  const [c] = await select<{ id: string }>(`INSERT INTO clients (name) VALUES ('acme') RETURNING id`);
  const [m] = await select<{ id: string }>(`INSERT INTO machines (client_id, name, hostname) VALUES ($1, 'web-01', 'srv') RETURNING id`, [c!.id]);
  await sequelize.query(`INSERT INTO agents (machine_id, credential_hash, last_seen) VALUES ($1, $2, now())`, { bind: [m!.id, hashSecret(credential)] });
  base += 86_400_000; // each test in its own day, far from the others' windows
});
after(() => sequelize.close());

test('brute force: 10 failures in 60 s raise one alert that aggregates; resend and reprocessing are idempotent', async () => {
  const nine = Array.from({ length: 9 }, (_, i) => ev('authentication_failed', '198.51.100.1', `u${i % 2}`, i * 5));
  await send(nine);
  assert.equal((await byRule('brute_force')).length, 0, '9 failures: no alert');

  const tenth = ev('authentication_failed', '198.51.100.1', 'u0', 50);
  await send([tenth]);
  let [a] = await byRule('brute_force');
  assert.equal(a?.count, 10);
  assert.equal(a?.sourceIp, '198.51.100.1');

  await send([...nine, tenth]); // agent resend: deduplicated, never re-queued
  await sequelize.query('INSERT INTO outbox (event_id) SELECT id FROM events'); // crash-replay of the whole outbox
  while ((await processOutbox()) > 0);
  await send([ev('authentication_failed', '198.51.100.1', 'u0', 55)]);
  const all = await byRule('brute_force');
  assert.equal(all.length, 1, 'no repeated alert for the same rule/machine/IP');
  assert.equal(all[0]!.count, 11);

  // Spread out (one per 10 s) from another IP: never 10 inside 60 s.
  await send(Array.from({ length: 20 }, (_, i) => ev('authentication_failed', '198.51.100.2', 'x', 100 + i * 10)));
  assert.equal((await byRule('brute_force')).length, 1);
});

test('allowlist: listed IPs and networks never alert, their events are kept; removing the entry re-enables detection', async () => {
  const add = (cidr: string, note?: string) => request(app).post('/api/allowlist').send({ cidr, note });
  assert.equal((await add('10.9.0.0/16', 'VPN').expect(201)).body.cidr, '10.9.0.0/16');
  assert.equal((await add('198.51.100.8').expect(201)).body.cidr, '198.51.100.8', 'a single IP is shown without /32');
  await add('10.9.0.0/16').expect(409);
  await add('10.9.0.1/16').expect(400); // host bits past the mask: ambiguous, refused
  await add('not-an-ip').expect(400);
  await add('').expect(400);

  const tenFrom = (ip: string, from: number) => Array.from({ length: 10 }, (_, i) => ev('authentication_failed', ip, 'root', from + i));
  await send([...tenFrom('10.9.1.1', 0), ...tenFrom('198.51.100.8', 0)]);
  assert.equal((await alerts()).length, 0, 'allowlisted sources raise nothing');
  const [stored] = await select<{ n: number }>(`SELECT count(*)::int n FROM events WHERE host(source_ip) IN ('10.9.1.1', '198.51.100.8')`);
  assert.equal(stored!.n, 20, 'their events are still stored');

  await request(app).delete(`/api/allowlist/${encodeURIComponent('10.9.0.0/16')}`).expect(200);
  await request(app).delete(`/api/allowlist/${encodeURIComponent('10.9.0.0/16')}`).expect(404);
  assert.deepEqual((await request(app).get('/api/allowlist').expect(200)).body.map((r: { cidr: string }) => r.cidr), ['198.51.100.8']);
  await send(tenFrom('10.9.1.1', 1000));
  assert.equal((await byRule('brute_force')).length, 1, 'detection resumes once the entry is removed');
});

test('invalid_user + authentication_failed for the same attempt count once', async () => {
  const pairs = (n: number, from: number) => Array.from({ length: n }, (_, i) => {
    const p = port++;
    return [ev('invalid_user', '198.51.100.3', `ghost${i}`, from + i, p), ev('authentication_failed', '198.51.100.3', `ghost${i}`, from + i, p)];
  }).flat();
  await send(pairs(9, 0));
  assert.equal((await byRule('brute_force')).length, 0, '9 attempts logged as 18 lines must not trigger');
  await send(pairs(1, 20));
  const [a] = await byRule('brute_force');
  assert.equal(a?.count, 10);
});

test('password spraying: 5 distinct users from one IP within 5 min', async () => {
  await send(['ana', 'bob', 'carol', 'dave'].map((u, i) => ev('authentication_failed', '198.51.100.4', u, i * 60)));
  assert.equal((await byRule('password_spraying')).length, 0);
  await send([ev('authentication_failed', '198.51.100.4', 'erin', 290)]);
  const [a] = await byRule('password_spraying');
  assert.equal(a?.count, 5);
  const detail = (await request(app).get(`/api/alerts/${a!.id}`).expect(200)).body;
  assert.equal(detail.distinctUsers, 5, 'spraying detail reports distinct users, not just attempts');
  assert.equal((await byRule('brute_force')).length, 0);
});

test('login after failures alerts; a normal login does not (AC05)', async () => {
  await send([ev('authentication_accepted', '198.51.100.5', 'deploy', 0)]);
  await send([...Array.from({ length: 2 }, (_, i) => ev('authentication_failed', '198.51.100.5', 'deploy', 10 + i)),
    ev('authentication_accepted', '198.51.100.5', 'deploy', 20)]);
  assert.equal((await alerts()).length, 0, 'typo then success is not an attack');

  await send([...Array.from({ length: 5 }, (_, i) => ev('authentication_failed', '198.51.100.6', 'root', 100 + i)),
    ev('authentication_accepted', '198.51.100.6', 'root', 120)]);
  const [a] = await byRule('login_after_failures');
  assert.equal(a?.username, 'root');
  assert.equal(a?.count, 6, '5 failures + the accepted login as evidence');
});

test('alert workflow: acknowledge with comment, resolve, audit trail, final state, new occurrence opens a new alert', async () => {
  await send(Array.from({ length: 10 }, (_, i) => ev('authentication_failed', '198.51.100.7', 'a', i)));
  const [a] = await byRule('brute_force');
  await request(app).patch(`/api/alerts/${a!.id}`).send({ status: 'acknowledged', comment: 'investigando' }).expect(200);
  await request(app).patch(`/api/alerts/${a!.id}`).send({ status: 'open' }).expect(400);
  await request(app).patch(`/api/alerts/${a!.id}`).send({ status: 'resolved', comment: 'IP bloqueado no firewall' }).expect(200);
  await request(app).patch(`/api/alerts/${a!.id}`).send({ status: 'acknowledged' }).expect(409);
  await request(app).patch(`/api/alerts/${randomUUID()}`).send({ status: 'resolved' }).expect(404);

  const detail = (await request(app).get(`/api/alerts/${a!.id}`).expect(200)).body;
  assert.equal(detail.status, 'resolved');
  assert.equal(detail.evidence.length, 10);
  assert.deepEqual(detail.history.map((h: { action: string; details: { comment: string } }) => [h.action, h.details.comment]),
    [['alert.acknowledge', 'investigando'], ['alert.resolve', 'IP bloqueado no firewall']]);
  assert.equal((await alerts()).filter((x) => x.status !== 'resolved').length, 0);
  assert.equal((await alerts('status=active')).length, 0);

  await send(Array.from({ length: 10 }, (_, i) => ev('authentication_failed', '198.51.100.7', 'a', 30 + i)));
  const again = await byRule('brute_force');
  assert.equal(again.length, 2);
  assert.equal(again.filter((x) => x.status === 'open').length, 1);
});

test('rules are configurable: disabled rules do not fire, thresholds apply', async () => {
  await request(app).patch('/api/rules/brute_force').send({ threshold: 3 }).expect(200);
  await request(app).patch('/api/rules/password_spraying').send({ enabled: false }).expect(200);
  await request(app).patch('/api/rules/brute_force').send({ threshold: 0 }).expect(400);
  await request(app).patch('/api/rules/nope').send({ enabled: true }).expect(404);
  try {
    await send(['a', 'b', 'c', 'd', 'e'].map((u, i) => ev('authentication_failed', '198.51.100.8', u, i)));
    assert.equal((await byRule('brute_force')).length, 1);
    assert.equal((await byRule('password_spraying')).length, 0);
  } finally {
    await sequelize.query(`UPDATE detection_rules SET threshold = 10 WHERE id = 'brute_force'; UPDATE detection_rules SET enabled = true WHERE id = 'password_spraying'`);
  }
});

test('operational: offline and degraded agents raise warnings that resolve automatically', async () => {
  await sequelize.query(`UPDATE agents SET last_seen = now() - interval '10 minutes'`);
  await checkAgents();
  await checkAgents(); // still offline: same alert
  let ops = await alerts('category=operational');
  assert.deepEqual(ops.map((a) => [a.ruleId, a.status]), [['agent_offline', 'open']]);
  assert.equal((await alerts('category=security')).length, 0, 'operational warnings are separate from attack alerts');

  await request(app).post('/api/v1/agents/heartbeat').set('Authorization', `Bearer ${credential}`).send({ collectorStatus: 'degraded' }).expect(200);
  await checkAgents();
  ops = await alerts('category=operational&status=all');
  assert.deepEqual(ops.map((a) => [a.ruleId, a.status]).sort(), [['agent_degraded', 'open'], ['agent_offline', 'resolved']]);

  await request(app).post('/api/v1/agents/heartbeat').set('Authorization', `Bearer ${credential}`).send({ collectorStatus: 'healthy' }).expect(200);
  await checkAgents();
  assert.equal((await alerts('category=operational')).length, 0);
});

test('email: a new alert is mailed once to its machine recipients; aggregation, disabled category and no recipients send nothing', async () => {
  const sent: { to: string[]; subject: string; text: string }[] = [];
  let fail = false;
  const transport = { sendMail: async (m: (typeof sent)[0]) => { if (fail) throw new Error('smtp down'); sent.push(m); return {}; } } as never;
  const burst = (ip: string, from: number) => Array.from({ length: 10 }, (_, i) => ev('authentication_failed', ip, 'root', from + i));
  const [m] = await select<{ id: string }>('SELECT id FROM machines');
  const put = (body: object) => request(app).put(`/api/machines/${m!.id}/notifications`).send(body);

  await send(burst('198.51.100.20', 0));
  assert.equal(await sendNotifications(transport), 0, 'no recipients yet: claimed, never mailed later');

  await put({ emails: ['not-an-email'], security: true, operational: true }).expect(400);
  await put({ emails: ['Ops@Example.com', 'ops@example.com', 'sec@example.com'], security: true, operational: true }).expect(200);
  assert.equal(await sendNotifications(transport), 0, 'settings are not retroactive');

  fail = true;
  await send(burst('198.51.100.21', 100));
  await send(burst('198.51.100.23', 300));
  await assert.rejects(sendNotifications(transport), /smtp down/);
  const status = async () => (await request(app).get('/api/machines').expect(200)).body[0];
  assert.equal((await status()).notifyLastError, 'smtp down');
  assert.equal((await status()).notifyLastSentAt, null);
  fail = false;
  assert.equal(await sendNotifications(transport), 2, 'failed and untried alerts are retried');
  assert.deepEqual(sent[0]!.to, ['ops@example.com', 'sec@example.com']);
  assert.ok((await status()).notifyLastSentAt, 'successful send is recorded');
  assert.match(sent[0]!.subject, /Alerta de segurança: Força bruta.*acme\/web-01/);
  assert.match(sent[0]!.text, /IP de origem: 198\.51\.100\.21/);

  await send([ev('authentication_failed', '198.51.100.21', 'root', 115)]); // aggregates into the same alert
  assert.equal(await sendNotifications(transport), 0);

  const test = () => request(app).post(`/api/machines/${m!.id}/notifications/test`);
  const active = (await alerts('status=active')).length;
  await test().expect(202);
  assert.equal(await sendNotifications(transport), 1, 'test email is sent');
  assert.match(sent[2]!.subject, /E-mail de teste \(acme\/web-01\)/);
  assert.equal((await alerts('status=active')).length, active, 'test alert never shows as active');
  sent.pop();

  await put({ emails: ['sec@example.com'], security: false, operational: true }).expect(200);
  await send(burst('198.51.100.22', 200));
  assert.equal(await sendNotifications(transport), 0, 'security emails disabled for this machine');
  assert.equal(sent.length, 2);

  await put({ emails: [], security: true, operational: true }).expect(200);
  await test().expect(409);
});

test('http: scanner, exploit path, auth brute force and flood rules', async () => {
  // 19 404s: below the scanner threshold; the 20th raises it. 200s from the same IP never count.
  await send([...Array.from({ length: 19 }, (_, i) => req('198.51.100.20', 404, `/x${i}`, i)), req('198.51.100.20', 200, '/', 19)]);
  assert.equal((await byRule('http_scanner')).length, 0);
  await send([req('198.51.100.20', 404, '/x19', 20)]);
  assert.equal((await byRule('http_scanner'))[0]?.count, 20);

  // One request to an exploit path is enough, whatever the status; encoded traversal is caught too.
  await send([req('198.51.100.21', 404, '/.env', 0), req('198.51.100.22', 200, '/static/%2E%2E%2Fetc/passwd', 0),
    req('198.51.100.23', 200, '/environment', 0)]);
  const exploit = await byRule('http_exploit_path');
  assert.deepEqual(exploit.map((a) => a.sourceIp).sort(), ['198.51.100.21', '198.51.100.22']);

  await send(Array.from({ length: 10 }, (_, i) => req('198.51.100.24', i % 2 ? 401 : 403, '/admin', i)));
  assert.equal((await byRule('http_auth_bruteforce'))[0]?.count, 10);

  await send(Array.from({ length: 299 }, (_, i) => req('198.51.100.25', 200, '/', i / 10)));
  assert.equal((await byRule('http_flood')).length, 0);
  await send([req('198.51.100.25', 200, '/', 30)]);
  assert.equal((await byRule('http_flood'))[0]?.count, 300);
  await send([req('198.51.100.25', 200, '/', 31)]); // open alert: joins it without re-reading the window
  assert.equal((await byRule('http_flood'))[0]?.count, 301);

  // HTTP events never feed the SSH rules.
  assert.equal((await byRule('brute_force')).length, 0);
});

test('http: exploit paths are matched after decoding and normalization', () => {
  for (const p of ['/.env', '/%2E%65nv', '/%252e%252e/etc/passwd', '/static/..\\..\\win.ini', '//.GIT//config', '/WP-LOGIN.PHP',
    '/index.php?s=/Index/\\think\\app/invokefunction', '/%zz/.env'])
    assert.ok(isExploitPath(p), p);
  for (const p of ['/', '/environment', '/blog/git-tips', '/a%2Fb', '/%E2%9C%93'])
    assert.ok(!isExploitPath(p), p);
});
