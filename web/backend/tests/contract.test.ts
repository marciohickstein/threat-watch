// Contract tests for the agent API (spec §4–5) against a real Postgres (threatwatch_test).
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, test } from 'node:test';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { hashSecret, migrator, select, sequelize } from '../src/db.js';

const app = createApp();
const api = () => request(app);
let machineId = '';

async function newToken(expiresIn = '15 minutes') {
  const token = 'tok-' + randomUUID();
  await sequelize.query(`INSERT INTO enrollment_tokens (machine_id, token_hash, expires_at) VALUES ($1, $2, now() + $3::interval)`,
    { bind: [machineId, hashSecret(token), expiresIn] });
  return token;
}
const ev = (over: Record<string, unknown> = {}) => ({
  schemaVersion: 1, eventId: randomUUID(), service: 'ssh', eventType: 'authentication_failed',
  timestamp: '2026-11-29T16:00:00.123Z', sourceIp: '203.0.113.42', sourcePort: 52341, username: 'admin', method: 'password', ...over,
});

before(async () => {
  assert.match(process.env.DATABASE_URL ?? '', /_test$/, 'run via npm test (uses the threatwatch_test database)');
  await migrator.up();
  await sequelize.query('TRUNCATE events, enrollment_tokens, agents, machines, clients CASCADE');
  const [c] = await select<{ id: string }>(`INSERT INTO clients (name) VALUES ('acme') RETURNING id`);
  const [m] = await select<{ id: string }>(
    `INSERT INTO machines (client_id, name, hostname) VALUES ($1, 'web-01', 'srv-web-01') RETURNING id`, [c!.id]);
  machineId = m!.id;
});
after(() => sequelize.close());

let credential = '';

test('register: token is single use, expired tokens fail, one active agent per machine', async () => {
  const expired = await newToken('-1 minute');
  await api().post('/api/v1/agents/register').set('Authorization', `Bearer ${expired}`).send({}).expect(401);

  const token = await newToken();
  const r = await api().post('/api/v1/agents/register').set('Authorization', `Bearer ${token}`)
    .send({ hostname: 'srv-web-01', os: 'Ubuntu 24.04.1 LTS', version: '0.1.0' }).expect(201);
  assert.equal(typeof r.body.agentId, 'string');
  assert.equal(typeof r.body.credential, 'string');
  credential = r.body.credential;

  await api().post('/api/v1/agents/register').set('Authorization', `Bearer ${token}`).send({}).expect(401);
  const second = await newToken();
  await api().post('/api/v1/agents/register').set('Authorization', `Bearer ${second}`).send({}).expect(409);
  const [t] = await select<{ used_at: Date | null }>('SELECT used_at FROM enrollment_tokens WHERE token_hash = $1', [hashSecret(second)]);
  assert.equal(t!.used_at, null, '409 must not consume the token');
});

test('batch: mixed valid/invalid, resend does not duplicate (AC02)', async () => {
  const good = [ev(), ev({ eventType: 'unknown', reason: 'kex_negotiation_failed', username: null, method: undefined }),
    ev({ username: 'a\u0000b', truncated: true, futureField: 'ignored' }), ev({ username: 'x'.repeat(600) })];
  const bad = [ev({ sourceIp: 'fe80::1%eth0' }), ev({ eventType: 'bogus' }), ev({ timestamp: '29/11/2026' }), ev({ sourcePort: 70000 })];
  const body = { events: [...good, ...bad] };
  const auth = `Bearer ${credential}`;

  const r1 = await api().post('/api/v1/events/batch').set('Authorization', auth).send(body).expect(200);
  assert.deepEqual(r1.body.acceptedIds, good.map((e) => e.eventId));
  assert.deepEqual(r1.body.rejectedIds, bad.map((e) => ({ eventId: e.eventId, reason: 'invalid_field' })));

  const r2 = await api().post('/api/v1/events/batch').set('Authorization', auth).send(body).expect(200);
  assert.deepEqual(r2.body.acceptedIds, r1.body.acceptedIds, 'already stored ids are acknowledged again');
  const [count] = await select<{ n: number }>('SELECT count(*)::int n FROM events');
  assert.equal(count!.n, 4);
  const row = (id: string) => select<{ username: string; truncated: boolean }>('SELECT username, truncated FROM events WHERE event_id = $1', [id]);
  assert.deepEqual((await row(good[2]!.eventId))[0], { username: 'a�b', truncated: true });
  assert.deepEqual((await row(good[3]!.eventId))[0], { username: 'x'.repeat(512), truncated: true }, 'long username is cut, not rejected');
});

test('batch: http events are validated, stored, and kept out of the events list and dashboard', async () => {
  const http = (over: Record<string, unknown> = {}) => ev({ service: 'http', eventType: 'http_request', sourcePort: undefined,
    username: undefined, method: 'GET', httpStatus: 404, path: '/.env?x=1', ...over });
  const good = [http(), http({ path: '/' + 'a'.repeat(2047) })];
  const bad = [http({ service: 'ssh' }), ev({ service: 'http' }), http({ service: 'smtp' }), http({ httpStatus: undefined }),
    http({ httpStatus: 999 }), http({ path: '/' + 'a'.repeat(2048) })];
  const r = await api().post('/api/v1/events/batch').set('Authorization', `Bearer ${credential}`)
    .send({ events: [...good, ...bad] }).expect(200);
  assert.deepEqual(r.body.acceptedIds, good.map((e) => e.eventId));
  assert.equal(r.body.rejectedIds.length, bad.length);
  const [row] = await select('SELECT service, http_status, path, method FROM events WHERE event_id = $1', [good[0]!.eventId]);
  assert.deepEqual(row, { service: 'http', http_status: 404, path: '/.env?x=1', method: 'GET' });

  const listed = (await api().get('/api/events?limit=200').expect(200)).body.events as { eventId: string }[];
  assert.ok(!listed.some((e) => e.eventId === good[0]!.eventId), 'http requests are not listed as events');
  await api().get('/api/events?type=http_request').expect(400);
  const d = (await api().get('/api/dashboard?hours=2160').expect(200)).body;
  assert.ok(!d.byType.some((t: { type: string }) => t.type === 'http_request'));
});

test('batch: envelope limits and credentials', async () => {
  const auth = `Bearer ${credential}`;
  await api().post('/api/v1/events/batch').set('Authorization', auth).send({ events: [] }).expect(400);
  await api().post('/api/v1/events/batch').set('Authorization', auth).send({ events: Array.from({ length: 101 }, () => ev()) }).expect(413);
  await api().post('/api/v1/events/batch').set('Authorization', auth).set('Content-Type', 'application/json').send('{"events":[').expect(400);
  await api().post('/api/v1/events/batch').set('Authorization', 'Bearer wrong-credential-123456').send({ events: [ev()] }).expect(401);
  await api().post('/api/v1/events/batch').send({ events: [ev()] }).expect(401);
});

test('heartbeat updates last_seen and machine status; revocation returns 401', async () => {
  const auth = `Bearer ${credential}`;
  await api().post('/api/v1/agents/heartbeat').set('Authorization', auth)
    .send({ version: '0.1.0', uptime: 5, pendingEvents: 0, lastSend: null, lastEvent: null, errors: 0, collectorStatus: 'starting' }).expect(200);
  let m = (await api().get('/api/machines').expect(200)).body[0];
  assert.equal(m.status, 'online');
  await api().post('/api/v1/agents/heartbeat').set('Authorization', auth).send({ collectorStatus: 'degraded' }).expect(200);
  m = (await api().get('/api/machines').expect(200)).body[0];
  assert.equal(m.status, 'degraded');

  await sequelize.query('UPDATE agents SET revoked_at = now()');
  await api().post('/api/v1/agents/heartbeat').set('Authorization', auth).send({}).expect(401);
  await api().post('/api/v1/events/batch').set('Authorization', auth).send({ events: [ev()] }).expect(401);
});

test('events: filters and cursor pagination', async () => {
  const p1 = (await api().get('/api/events?limit=2').expect(200)).body;
  assert.equal(p1.events.length, 2);
  assert.ok(p1.next);
  const p2 = (await api().get(`/api/events?limit=2&before=${encodeURIComponent(p1.next)}`).expect(200)).body;
  assert.equal(p2.events.length, 2);
  assert.equal(p2.next, null);
  const unknown = (await api().get('/api/events?type=unknown').expect(200)).body.events;
  assert.equal(unknown.length, 1);
  assert.equal(unknown[0].reason, 'kex_negotiation_failed');
  await api().get('/api/events?type=bogus').expect(400);
});

test('dashboard aggregates', async () => {
  const d = (await api().get('/api/dashboard?hours=2160').expect(200)).body;
  assert.equal(d.byType.find((t: { type: string }) => t.type === 'authentication_failed')?.n, 3);
  assert.deepEqual(d.topIps, [{ ip: '203.0.113.42', n: 3 }]);
  assert.equal(d.perHour.length, 1);
  assert.deepEqual(d.geo, [], '203.0.113.0/24 is documentation space: no location');
});

test('dashboard geo: public IPs get a location; private ones and [0, 0] are left out', async () => {
  // Direct insert: the agent credential is revoked by an earlier test.
  await sequelize.query(
    `INSERT INTO events (agent_id, event_id, type, occurred_at, source_ip, schema_version)
     SELECT (SELECT id FROM agents LIMIT 1), gen_random_uuid(), t, now(), ip::inet, 1
       FROM (VALUES ('authentication_failed', '8.8.8.8'), ('authentication_accepted', '8.8.8.8'), ('authentication_failed', '10.0.0.5'), ('authentication_failed', '91.240.118.1')) v(t, ip)`);
  const { geo } = (await api().get('/api/dashboard?hours=2160').expect(200)).body;
  assert.equal(geo.length, 1);
  assert.equal(geo[0].ip, '8.8.8.8');
  assert.equal(geo[0].failures, 1);
  assert.equal(geo[0].accepted, 1);
  assert.equal(geo[0].ll.length, 2);
});
