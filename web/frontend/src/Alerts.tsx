import { useState } from 'react';

export type Alert = {
  id: string; ruleId: string; ruleDescription: string; category: 'security' | 'operational'; severity: string;
  status: 'open' | 'acknowledged' | 'resolved'; sourceIp: string | null; username: string | null;
  firstSeen: string; lastSeen: string; count: number; machineName: string; client: string;
};
type Detail = Alert & {
  distinctUsers: number;
  evidence: { id: string; type: string; occurredAt: string; sourceIp: string | null; sourcePort: number | null; username: string | null;
    method: string | null; httpStatus: number | null; path: string | null }[];
  history: { at: string; actor: string; action: string; details: { comment?: string | null } | null }[];
};

const STATUS = { open: 'Aberto', acknowledged: 'Reconhecido', resolved: 'Resolvido' };
const SEVERITY: Record<string, string> = { high: 'Alta', medium: 'Média', low: 'Baixa' };
const ACTION: Record<string, string> = { 'alert.acknowledge': 'Reconhecido', 'alert.resolve': 'Resolvido' };
const TIME: Intl.DateTimeFormatOptions = { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false };
const fmt = (iso: string) => new Date(iso).toLocaleString(undefined, TIME);

export function AlertsTable({ title, alerts, onChanged, empty, action }: {
  title: string; alerts: Alert[]; onChanged: () => void; empty?: string; action?: React.ReactNode;
}) {
  const [open, setOpen] = useState<Detail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const show = async (id: string) => {
    if (open?.id === id) return setOpen(null);
    const r = await fetch(`/api/alerts/${id}`);
    if (r.ok) setOpen(await r.json());
  };
  const change = async (a: Alert, status: 'acknowledged' | 'resolved') => {
    const comment = window.prompt(status === 'resolved' ? 'Comentário da resolução:' : 'Comentário (opcional):');
    if (comment === null) return; // cancelled
    const r = await fetch(`/api/alerts/${a.id}`, {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status, comment: comment || undefined }),
    });
    setError(r.ok ? null : `Não foi possível atualizar o alerta (HTTP ${r.status})`);
    if (open?.id === a.id) setOpen(null);
    onChanged();
  };

  return (
    <section className="section">
      <div className="section-head"><h2>{title}</h2>{action}</div>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="sheet">
        <table className="alerts">
          <thead><tr><th>Severidade</th><th>Regra</th><th>Máquina</th><th>IP</th><th>Usuário</th><th>Qtd.</th><th>Visto por último</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {alerts.map((a) => (
              <AlertRow key={a.id} a={a} expanded={open?.id === a.id ? open : null} onShow={() => show(a.id)} onChange={(s) => change(a, s)} />
            ))}
            {!alerts.length && <tr className="empty"><td colSpan={9}>{empty ?? 'Nenhum alerta.'}</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function AlertRow({ a, expanded, onShow, onChange }: {
  a: Alert; expanded: Detail | null; onShow: () => void; onChange: (s: 'acknowledged' | 'resolved') => void;
}) {
  return (
    <>
      <tr className={`arow sev-${a.severity}`}>
        <td><span className={`sev ${a.severity}`}>{SEVERITY[a.severity] ?? a.severity}</span></td>
        <td><button className="link rule" onClick={onShow} aria-expanded={!!expanded} title={a.ruleDescription}>{a.ruleId}</button></td>
        <td>{a.client} / {a.machineName}</td>
        <td className="ip">{a.sourceIp ?? '—'}</td>
        <td className="mono">{a.username ?? '—'}</td>
        <td className="num">{a.count}</td>
        <td className="mono">{fmt(a.lastSeen)}</td>
        <td><span className={`badge st-${a.status}`}>{STATUS[a.status]}</span></td>
        <td className="actions">
          {a.status === 'open' && <button onClick={() => onChange('acknowledged')}>Reconhecer</button>}
          {a.status !== 'resolved' && <button onClick={() => onChange('resolved')}>Resolver</button>}
        </td>
      </tr>
      {expanded && (
        <tr className="detail">
          <td colSpan={9}>
            <p>{expanded.ruleDescription} — {expanded.count} tentativa(s), {expanded.distinctUsers} usuário(s) distinto(s).</p>
            {expanded.history.length > 0 && (
              <ul className="history">
                {expanded.history.map((h, i) => (
                  <li key={i}>{fmt(h.at)} — {ACTION[h.action] ?? h.action} por {h.actor}{h.details?.comment ? `: “${h.details.comment}”` : ''}</li>
                ))}
              </ul>
            )}
            {expanded.evidence.length > 0 && (
              <table>
                <thead><tr><th>Evidência</th><th>Tipo</th><th>IP:porta</th><th>Usuário / requisição</th></tr></thead>
                <tbody>
                  {expanded.evidence.map((e) => (
                    <tr key={e.id}><td className="mono">{fmt(e.occurredAt)}</td><td><span className={`type ${e.type}`}>{e.type}</span></td><td className="ip">{e.sourceIp}:{e.sourcePort ?? '—'}</td><td className="mono">{e.httpStatus !== null ? `${e.httpStatus} ${e.method ?? ''} ${e.path ?? ''}` : (e.username ?? '—')}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </td>
        </tr>
      )}
    </>
  );
}
