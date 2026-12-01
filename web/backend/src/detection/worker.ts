// Detection worker (spec §7): drains the outbox and checks agent health. Run it as its own process: npm run worker
import { migrator, sequelize } from '../db.js';
import { checkAgents, processOutbox } from './engine.js';

const log = (level: string, msg: string, extra: object = {}) => console.log(JSON.stringify({ level, msg, ...extra }));

// Migrations belong to the API (or `npm run migrate`); two processes migrating at once would race.
const pending = await migrator.pending();
if (pending.length) {
  log('error', 'database not migrated: start the API or run `npm run migrate` first', { pending: pending.map((m) => m.name) });
  process.exit(1);
}

let stopping = false;
const stop = () => { stopping = true; };
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

log('info', 'detection worker started');
let lastAgentCheck = 0;
let failuresInRow = 0;
while (!stopping) {
  try {
    let n: number;
    do n = await processOutbox(); while (n > 0 && !stopping);
    if (Date.now() - lastAgentCheck > 30_000) {
      await checkAgents();
      lastAgentCheck = Date.now();
    }
    failuresInRow = 0;
    await sleep(1000);
  } catch (err) {
    // Nothing is lost: the failed transaction rolled back and the events stay in the outbox.
    log('error', 'detection cycle failed', { error: (err as Error).message });
    await sleep(Math.min(60_000, 1000 * 2 ** failuresInRow++));
  }
}
await sequelize.close();
log('info', 'detection worker stopped');
