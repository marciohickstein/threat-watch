import type { QueryInterface } from 'sequelize';

type M = { context: QueryInterface };

export async function up({ context }: M) {
  await context.sequelize.query(`
    -- Per-machine email notification settings.
    ALTER TABLE machines
      ADD COLUMN notify_emails text[] NOT NULL DEFAULT '{}',
      ADD COLUMN notify_security boolean NOT NULL DEFAULT true,
      ADD COLUMN notify_operational boolean NOT NULL DEFAULT true;
    -- NULL = new alert not yet handled by the notifier; aggregation (ON CONFLICT DO UPDATE) never resets it.
    ALTER TABLE alerts ADD COLUMN notified_at timestamptz;
    UPDATE alerts SET notified_at = created_at; -- never email the history on first deploy
    CREATE INDEX alerts_unnotified ON alerts (created_at) WHERE notified_at IS NULL;
  `);
}

export async function down({ context }: M) {
  await context.sequelize.query(`
    DROP INDEX alerts_unnotified;
    ALTER TABLE alerts DROP COLUMN notified_at;
    ALTER TABLE machines DROP COLUMN notify_emails, DROP COLUMN notify_security, DROP COLUMN notify_operational;
  `);
}
