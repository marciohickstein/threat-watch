// Emails new alerts to the recipients configured on their machine. Runs in the worker, after detection has committed.
import nodemailer, { type Transporter } from 'nodemailer';
import { select, sequelize } from '../db.js';

type Pending = {
  id: string; category: 'security' | 'operational'; severity: string; ruleId: string; description: string;
  sourceIp: string | null; username: string | null; firstSeen: Date; machineId: string; machine: string; hostname: string; client: string; emails: string[]; isTest: boolean;
};

const LABEL = { security: 'Alerta de segurança', operational: 'Aviso operacional' };
const SEVERITY: Record<string, string> = { high: 'alta', medium: 'média', low: 'baixa' };

// SMTP_URL is a nodemailer connection URL, e.g. smtps://user:pass@smtp.example.com:465. Unset = email disabled.
// Short timeouts: the worker awaits sends, so a blackholed SMTP host must not hold up detection for minutes.
export const mailer = () => (process.env.SMTP_URL
  ? nodemailer.createTransport({ url: process.env.SMTP_URL, connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 20_000 })
  : null);
export const MAIL_FROM = process.env.MAIL_FROM ?? 'ThreatWatch <threatwatch@localhost>';

export function compose(a: Pending) {
  if (a.isTest) return {
    subject: `[ThreatWatch] E-mail de teste (${a.client}/${a.machine})`,
    text: `Este é um e-mail de teste do ThreatWatch.\nAs notificações da máquina ${a.machine} (${a.client}) estão funcionando.`,
  };
  // username/IP are attacker-controlled: plain text body only, and kept out of the subject.
  const subject = `[ThreatWatch] ${LABEL[a.category]}: ${a.description} (${a.client}/${a.machine})`;
  const lines = [
    `${LABEL[a.category]} — severidade ${SEVERITY[a.severity] ?? a.severity}`,
    '',
    `Regra: ${a.ruleId} — ${a.description}`,
    `Cliente: ${a.client}`,
    `Máquina: ${a.machine} (${a.hostname})`,
    a.sourceIp && `IP de origem: ${a.sourceIp}`,
    a.username && `Usuário: ${a.username}`,
    `Detectado em: ${new Date(a.firstSeen).toISOString()}`,
  ];
  return { subject, text: lines.filter((l) => l !== null).join('\n') };
}

// Claims new alerts (notified_at set before sending, so several workers never double-send), then mails those whose
// machine wants that category. Alerts with no recipients are claimed too, so they never pile up.
// The first failed send stops the batch: it and the untried alerts are released for a later retry, and the error rethrown.
// shortcut: a permanently rejected recipient blocks the queue behind it; add an attempts counter if that shows up in logs.
// shortcut: a crash between claim and send loses that email (at-most-once); add a delivery table if that matters.
export async function sendNotifications(transport: Pick<Transporter, 'sendMail'>, from = MAIL_FROM): Promise<number> {
  const rows = await select<Pending>(
    `WITH claimed AS (
       UPDATE alerts SET notified_at = now() WHERE id IN (
         SELECT id FROM alerts WHERE notified_at IS NULL ORDER BY created_at LIMIT 50 FOR UPDATE SKIP LOCKED)
       RETURNING *)
     SELECT al.id, al.category, al.severity, al.rule_id "ruleId", r.description, host(al.source_ip) "sourceIp", al.username,
            al.first_seen "firstSeen", m.id "machineId", m.name machine, m.hostname, c.name client, m.notify_emails emails,
            al.fingerprint LIKE 'test:%' "isTest"
       FROM claimed al JOIN detection_rules r ON r.id = al.rule_id JOIN machines m ON m.id = al.machine_id
       JOIN clients c ON c.id = al.client_id
      WHERE cardinality(m.notify_emails) > 0
        AND CASE al.category WHEN 'security' THEN m.notify_security ELSE m.notify_operational END
      ORDER BY al.created_at, al.id`);
  for (const [i, a] of rows.entries()) {
    try {
      const info = await transport.sendMail({ from, to: a.emails, ...compose(a) });
      // Recipients stay out of the logs; messageId finds the message (and its recipients) in the provider log (Resend → Emails).
      await sequelize.query('UPDATE machines SET notify_last_sent_at = now() WHERE id = $1', { bind: [a.machineId] });
      console.log(JSON.stringify({ level: 'info', msg: 'email sent', alertId: a.id, rule: a.ruleId, machine: a.machine, recipients: a.emails.length, messageId: info?.messageId }));
    } catch (err) {
      await sequelize.query('UPDATE machines SET notify_last_error = left($2, 500), notify_last_error_at = now() WHERE id = $1',
        { bind: [a.machineId, (err as Error).message] });
      await sequelize.query('UPDATE alerts SET notified_at = NULL WHERE id = ANY($1::uuid[])', { bind: [rows.slice(i).map((r) => r.id)] });
      throw err;
    }
  }
  return rows.length;
}
