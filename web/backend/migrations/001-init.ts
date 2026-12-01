import type { QueryInterface } from 'sequelize';

type M = { context: QueryInterface };

export async function up({ context }: M) {
  await context.sequelize.query(`
    CREATE TABLE clients (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      name text NOT NULL UNIQUE,
      active boolean NOT NULL DEFAULT true,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE machines (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      client_id uuid NOT NULL REFERENCES clients(id),
      name text NOT NULL,
      hostname text NOT NULL,
      os text, architecture text, environment text,
      active boolean NOT NULL DEFAULT true,
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (client_id, name)
    );
    CREATE TABLE agents (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      machine_id uuid NOT NULL REFERENCES machines(id),
      credential_hash text NOT NULL UNIQUE,
      version text, reported_hostname text, reported_os text,
      last_seen timestamptz,
      health jsonb,
      created_at timestamptz NOT NULL DEFAULT now(),
      revoked_at timestamptz
    );
    CREATE UNIQUE INDEX agents_one_active ON agents (machine_id) WHERE revoked_at IS NULL;
    CREATE TABLE enrollment_tokens (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      machine_id uuid NOT NULL REFERENCES machines(id),
      token_hash text NOT NULL UNIQUE,
      expires_at timestamptz NOT NULL,
      used_at timestamptz, revoked_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE events (
      id bigserial PRIMARY KEY,
      agent_id uuid NOT NULL REFERENCES agents(id),
      event_id uuid NOT NULL,
      type text NOT NULL,
      occurred_at timestamptz NOT NULL,
      received_at timestamptz NOT NULL DEFAULT now(),
      source_ip inet, source_port integer,
      username text, method text, reason text,
      truncated boolean NOT NULL DEFAULT false,
      schema_version integer NOT NULL,
      UNIQUE (agent_id, event_id)
    );
    CREATE INDEX events_time ON events (occurred_at DESC, id DESC);
    CREATE INDEX events_agent_time ON events (agent_id, occurred_at DESC);
    CREATE INDEX events_type_time ON events (type, occurred_at DESC);
    CREATE INDEX events_ip ON events (source_ip);
  `);
}

export async function down({ context }: M) {
  await context.sequelize.query('DROP TABLE events, enrollment_tokens, agents, machines, clients');
}
