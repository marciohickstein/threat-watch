// Revokes the active agent of a machine; the agent gets 401 from then on and the machine can be enrolled again.
// usage: npm run revoke -- <client> <machine>
import { QueryTypes } from 'sequelize';
import { sequelize } from '../db.js';

const [client, machine] = process.argv.slice(2);
if (!client || !machine) {
  console.error('usage: npm run revoke -- <client> <machine>');
  process.exit(2);
}
const rows = await sequelize.query(
  `UPDATE agents a SET revoked_at = now() FROM machines m, clients c
    WHERE a.machine_id = m.id AND m.client_id = c.id AND c.name = $1 AND m.name = $2 AND a.revoked_at IS NULL
   RETURNING a.id`, { bind: [client, machine], type: QueryTypes.SELECT });
console.log(rows.length ? `revoked agent ${(rows[0] as { id: string }).id}` : 'no active agent for that machine');
await sequelize.close();
