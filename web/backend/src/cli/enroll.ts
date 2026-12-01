// Issues a one-time install token (15 min) for a machine, creating the client/machine if needed.
// usage: npm run enroll -- <client> <machine> <expected-hostname>
import { QueryTypes } from 'sequelize';
import { hashSecret, migrator, newSecret, sequelize } from '../db.js';

const [client, machine, hostname] = process.argv.slice(2);
if (!client || !machine || !hostname) {
  console.error('usage: npm run enroll -- <client> <machine> <expected-hostname>');
  process.exit(2);
}
await migrator.up();
const token = newSecret();
await sequelize.transaction(async (transaction) => {
  const q = <T extends object>(sql: string, bind: unknown[]) => sequelize.query<T>(sql, { bind, type: QueryTypes.SELECT, transaction });
  const [c] = await q<{ id: string }>(
    `INSERT INTO clients (name) VALUES ($1) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id`, [client]);
  if (!c) throw new Error('client upsert returned nothing');
  const [m] = await q<{ id: string }>(
    `INSERT INTO machines (client_id, name, hostname) VALUES ($1, $2, $3)
     ON CONFLICT (client_id, name) DO UPDATE SET hostname = EXCLUDED.hostname RETURNING id`, [c.id, machine, hostname]);
  if (!m) throw new Error('machine upsert returned nothing');
  await q(`UPDATE enrollment_tokens SET revoked_at = now() WHERE machine_id = $1 AND used_at IS NULL AND revoked_at IS NULL`, [m.id]);
  await q(`INSERT INTO enrollment_tokens (machine_id, token_hash, expires_at) VALUES ($1, $2, now() + interval '15 minutes')`,
    [m.id, hashSecret(token)]);
});
// Only the hash is stored: this is the one time the token is shown.
console.log(`Install token for ${client}/${machine} (valid 15 min, single use):\n${token}`);
await sequelize.close();
