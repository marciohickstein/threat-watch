import { readFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { Server } from 'socket.io';
import { createApp } from './app.js';
import { DATABASE_URL, migrator, sequelize } from './db.js';
import { notify, setIo } from './realtime.js';
import pg from 'pg';

const host = process.env.HOST ?? '127.0.0.1';
const port = Number(process.env.PORT ?? 8443);
const certDir = process.env.TLS_DIR ?? new URL('../../certs/', import.meta.url).pathname;

await sequelize.authenticate();
await migrator.up();

// Dev terminates TLS here (the agent verifies the cert). Behind nginx, set TLS=off and let nginx do TLS.
const app = createApp();
const server = process.env.TLS === 'off'
  ? createHttpServer(app)
  : createHttpsServer({ cert: readFileSync(certDir + 'cert.pem'), key: readFileSync(certDir + 'key.pem') }, app);
setIo(new Server(server));

// The worker is another process: it signals alert changes with NOTIFY (sent on commit) and we relay them to dashboards.
async function listenAlerts() {
  const client = new pg.Client({ connectionString: DATABASE_URL });
  let retrying = false;
  const retry = (err: Error) => {
    if (retrying) return;
    retrying = true;
    console.error(JSON.stringify({ level: 'error', msg: 'alert listener lost, retrying', error: err.message }));
    client.end().catch(() => {});
    setTimeout(listenAlerts, 5000);
  };
  client.on('notification', () => notify('alerts', null));
  client.on('error', retry);
  try {
    await client.connect();
    await client.query('LISTEN alerts');
    notify('alerts', null); // changes made while disconnected: dashboards refetch
  } catch (err) {
    retry(err as Error);
  }
}
await listenAlerts();
const scheme = process.env.TLS === 'off' ? 'http' : 'https';
server.listen(port, host, () => console.log(`ThreatWatch API on ${scheme}://${host === '127.0.0.1' ? 'localhost' : host}:${port}`));
