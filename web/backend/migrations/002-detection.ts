import type { QueryInterface } from 'sequelize';

type M = { context: QueryInterface };

export async function up({ context }: M) {
  await context.sequelize.query(`
    -- Written in the same statement as the event (spec §7): an event can't be stored without being queued for detection.
    CREATE TABLE outbox (
      event_id bigint PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    INSERT INTO outbox (event_id) SELECT id FROM events;

    CREATE TABLE detection_rules (
      id text PRIMARY KEY,
      category text NOT NULL CHECK (category IN ('security', 'operational')),
      severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
      enabled boolean NOT NULL DEFAULT true,
      threshold integer NOT NULL CHECK (threshold >= 1),
      window_sec integer NOT NULL CHECK (window_sec >= 1),
      description text NOT NULL
    );
    INSERT INTO detection_rules (id, category, severity, threshold, window_sec, description) VALUES
      ('brute_force', 'security', 'high', 10, 60, 'Força bruta: falhas de autenticação do mesmo IP'),
      ('password_spraying', 'security', 'high', 5, 300, 'Password spraying: falhas para usuários distintos a partir do mesmo IP (hipótese, não prova)'),
      ('login_after_failures', 'security', 'high', 5, 600, 'Login aceito após falhas do mesmo IP e usuário'),
      ('agent_offline', 'operational', 'medium', 1, 300, 'Agente sem heartbeat'),
      ('agent_degraded', 'operational', 'medium', 1, 1, 'Coletor do agente com erro ou fila cheia');

    CREATE TABLE alerts (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      client_id uuid NOT NULL REFERENCES clients(id),
      machine_id uuid NOT NULL REFERENCES machines(id),
      rule_id text NOT NULL REFERENCES detection_rules(id),
      category text NOT NULL,
      severity text NOT NULL,
      status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
      fingerprint text NOT NULL,
      source_ip inet, username text,
      first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL,
      count integer NOT NULL DEFAULT 0,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      acknowledged_at timestamptz, resolved_at timestamptz
    );
    -- One unresolved alert per rule/machine/IP(/user): new evidence aggregates into it instead of repeating alerts.
    CREATE UNIQUE INDEX alerts_one_active ON alerts (fingerprint) WHERE status <> 'resolved';
    CREATE INDEX alerts_status_time ON alerts (status, last_seen DESC);
    CREATE INDEX alerts_machine ON alerts (machine_id, last_seen DESC);

    CREATE TABLE alert_events (
      alert_id uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
      event_id bigint NOT NULL REFERENCES events(id) ON DELETE CASCADE,
      PRIMARY KEY (alert_id, event_id)
    );
    CREATE INDEX alert_events_event ON alert_events (event_id);

    CREATE TABLE audit_logs (
      id bigserial PRIMARY KEY,
      at timestamptz NOT NULL DEFAULT now(),
      actor text NOT NULL,
      action text NOT NULL,
      target_type text NOT NULL,
      target_id text NOT NULL,
      details jsonb
    );
    CREATE INDEX audit_logs_target ON audit_logs (target_type, target_id, at);

    -- Detection windows look up failures per IP and time.
    CREATE INDEX events_ip_time ON events (source_ip, occurred_at) WHERE source_ip IS NOT NULL;
  `);
}

export async function down({ context }: M) {
  await context.sequelize.query(
    'DROP INDEX events_ip_time; DROP TABLE audit_logs, alert_events, alerts, detection_rules, outbox');
}
