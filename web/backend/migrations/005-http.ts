import type { QueryInterface } from 'sequelize';

type M = { context: QueryInterface };

// nginx access logs (service 'http'): one http_request event per request, plus its detection rules.
export async function up({ context }: M) {
  await context.sequelize.query(`
    ALTER TABLE events
      ADD COLUMN service text NOT NULL DEFAULT 'ssh',
      ADD COLUMN http_status integer,
      ADD COLUMN path text;
    INSERT INTO detection_rules (id, category, severity, threshold, window_sec, description) VALUES
      ('http_scanner', 'security', 'medium', 20, 60, 'Scanner HTTP: respostas 404 para o mesmo IP'),
      ('http_exploit_path', 'security', 'high', 1, 3600, 'Requisição HTTP a caminho conhecido de exploit (.env, .git, wp-login, phpmyadmin...)'),
      ('http_auth_bruteforce', 'security', 'high', 10, 60, 'Força bruta HTTP: respostas 401/403 para o mesmo IP'),
      ('http_flood', 'security', 'medium', 300, 60, 'Flood HTTP: volume de requisições do mesmo IP');
  `);
}

export async function down({ context }: M) {
  await context.sequelize.query(`
    DELETE FROM alerts WHERE rule_id LIKE 'http\\_%';
    DELETE FROM detection_rules WHERE id LIKE 'http\\_%';
    DELETE FROM events WHERE service = 'http';
    ALTER TABLE events DROP COLUMN service, DROP COLUMN http_status, DROP COLUMN path;
  `);
}
