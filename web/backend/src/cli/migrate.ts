import { migrator, sequelize } from '../db.js';

const done = await migrator.up();
console.log(done.length ? `applied: ${done.map((m) => m.name).join(', ')}` : 'up to date');
await sequelize.close();
