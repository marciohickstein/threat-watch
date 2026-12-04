import type { QueryInterface } from 'sequelize';

type M = { context: QueryInterface };

// Last email delivery outcome per machine, shown in the dashboard's notification settings.
export async function up({ context }: M) {
  await context.sequelize.query(`
    ALTER TABLE machines
      ADD COLUMN notify_last_sent_at timestamptz,
      ADD COLUMN notify_last_error text,
      ADD COLUMN notify_last_error_at timestamptz;
  `);
}

export async function down({ context }: M) {
  await context.sequelize.query(
    'ALTER TABLE machines DROP COLUMN notify_last_sent_at, DROP COLUMN notify_last_error, DROP COLUMN notify_last_error_at');
}
