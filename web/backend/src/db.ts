import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { QueryTypes, Sequelize } from 'sequelize';
import { SequelizeStorage, Umzug } from 'umzug';

export const DATABASE_URL = process.env.DATABASE_URL ?? 'postgres://threatwatch:threatwatch@127.0.0.1:5433/threatwatch';
export const sequelize = new Sequelize(DATABASE_URL, { logging: false });

export const migrator = new Umzug({
  migrations: { glob: path.join(import.meta.dirname, '../migrations/*.ts') },
  context: sequelize.getQueryInterface(),
  storage: new SequelizeStorage({ sequelize }),
  logger: undefined,
});

// shortcut: raw SQL through Sequelize instead of models; add models when the admin CRUD (stage 1) lands.
export function select<T extends object>(sql: string, bind: unknown[] = []) {
  return sequelize.query<T>(sql, { bind, type: QueryTypes.SELECT });
}

// Tokens and credentials are 256-bit random, so a fast hash is enough (no password stretching needed).
export const newSecret = () => randomBytes(32).toString('base64url');
export const hashSecret = (s: string) => createHash('sha256').update(s).digest('hex');

export function bearer(header: string | undefined): string | null {
  const m = /^Bearer (\S{16,512})$/.exec(header ?? '');
  return m ? m[1] : null;
}
