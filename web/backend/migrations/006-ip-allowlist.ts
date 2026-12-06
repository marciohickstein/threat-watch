import type { QueryInterface } from 'sequelize';

type M = { context: QueryInterface };

// IPs/networks that never raise security alerts (their events are still stored).
export async function up({ context }: M) {
  await context.sequelize.query(`
    CREATE TABLE ip_allowlist (
      cidr cidr PRIMARY KEY,
      note text NOT NULL DEFAULT '',
      created_at timestamptz NOT NULL DEFAULT now()
    );
  `);
}

export async function down({ context }: M) {
  await context.sequelize.query('DROP TABLE ip_allowlist');
}
