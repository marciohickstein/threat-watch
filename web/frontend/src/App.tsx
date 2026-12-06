import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import { type Alert, AlertsTable } from './Alerts';
import { type GeoPoint, IpMap } from './IpMap';

type Machine = {
  id: string; name: string; hostname: string; client: string; status: 'online' | 'offline' | 'degraded' | 'pending';
  version: string | null; reportedHostname: string | null; lastSeen: string | null; lastEvent: string | null;
  health: { pendingEvents?: number; collectorStatus?: string; errors?: number } | null;
  notifyEmails: string[]; notifySecurity: boolean; notifyOperational: boolean;
  notifyLastSentAt: string | null; notifyLastError: string | null; notifyLastErrorAt: string | null;
};
type Ev = {
  id: string; eventId: string; type: string; occurredAt: string; sourceIp: string | null; sourcePort: number | null;
  username: string | null; method: string | null; reason: string | null; truncated: boolean; machineId: string; machineName: string;
};
type Dashboard = { byType: { type: string; n: number }[]; topIps: { ip: string; n: number }[]; topUsers: { username: string; n: number }[]; geo: GeoPoint[] };
type Filters = { machineId: string; type: string; ip: string };

const TYPES: Record<string, string> = {
  authentication_failed: 'Falha de autenticação', invalid_user: 'Usuário inválido',
  authentication_accepted: 'Autenticação aceita', connection_closed: 'Conexão encerrada', unknown: 'Desconhecido',
};
const STATUS: Record<Machine['status'], string> = { online: 'Online', offline: 'Offline', degraded: 'Degradado', pending: 'Pendente' };
const TIME: Intl.DateTimeFormatOptions = { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false };
const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString(undefined, TIME) : '—');

async function get<T>(url: string): Promise<T> {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}
const eventsUrl = (f: Filters, before?: string) =>
  '/api/events?' + new URLSearchParams(Object.entries({ ...f, before: before ?? '' }).filter(([, v]) => v)).toString();
const matches = (e: Ev, f: Filters) =>
  (!f.machineId || e.machineId === f.machineId) && (!f.type || e.type === f.type) && (!f.ip || e.sourceIp === f.ip);

export function App() {
  const [machines, setMachines] = useState<Machine[]>([]);
  const [dash, setDash] = useState<Dashboard | null>(null);
  const [events, setEvents] = useState<Ev[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [filters, setFilters] = useState<Filters>({ machineId: '', type: '', ip: '' });
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [showResolved, setShowResolved] = useState(false);
  const [connected, setConnected] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const filtersRef = useRef(filters);
  filtersRef.current = filters;

  const loadSummary = useCallback(async () => {
    try {
      const [m, d] = await Promise.all([get<Machine[]>('/api/machines'), get<Dashboard>('/api/dashboard')]);
      setMachines(m); setDash(d); setUpdatedAt(new Date()); setError(null);
    } catch (e) { setError(String(e)); }
  }, []);
  const showResolvedRef = useRef(showResolved);
  showResolvedRef.current = showResolved;
  const loadAlerts = useCallback(async () => {
    try {
      setAlerts(await get<Alert[]>(`/api/alerts?status=${showResolvedRef.current ? 'all' : 'active'}`));
    } catch (e) { setError(String(e)); }
  }, []);
  useEffect(() => { loadAlerts(); }, [showResolved, loadAlerts]);

  const loadEvents = useCallback(async (f: Filters) => {
    try {
      const r = await get<{ events: Ev[]; next: string | null }>(eventsUrl(f));
      setEvents(r.events); setNext(r.next); setError(null);
    } catch (e) { setError(String(e)); }
  }, []);

  useEffect(() => { loadEvents(filters); }, [filters, loadEvents]);

  useEffect(() => {
    loadSummary();
    const timer = setInterval(loadSummary, 30_000); // offline status depends on time passing, not only on pushes
    const socket = io();
    socket.on('connect', () => {
      setConnected(true);
      // Pushes missed while disconnected are not replayed: reload through REST (spec §6).
      loadSummary(); loadEvents(filtersRef.current); loadAlerts();
    });
    socket.on('disconnect', () => setConnected(false));
    socket.on('machines', loadSummary);
    socket.on('alerts', loadAlerts);
    socket.on('events', (batch: Ev[]) => {
      const fresh = batch.filter((e) => matches(e, filtersRef.current));
      if (fresh.length) setEvents((cur) => [...fresh.reverse(), ...cur].slice(0, 500));
      setUpdatedAt(new Date());
      loadSummary();
    });
    return () => { clearInterval(timer); socket.close(); };
  }, [loadSummary, loadEvents, loadAlerts]);

  const more = async () => {
    if (!next) return;
    const r = await get<{ events: Ev[]; next: string | null }>(eventsUrl(filters, next));
    setEvents((cur) => [...cur, ...r.events]); setNext(r.next);
  };

  const count = (s: Machine['status']) => machines.filter((m) => m.status === s).length;
  const byType = (t: string) => dash?.byType.find((x) => x.type === t)?.n ?? 0;
  const security = alerts.filter((a) => a.category === 'security');
  const operational = alerts.filter((a) => a.category === 'operational');
  const activeSecurity = security.filter((a) => a.status !== 'resolved').length;

  const topThreat = security.find((a) => a.status === 'open') ?? security.find((a) => a.status !== 'resolved');

  return (
    <div className="app">
      <div className="topbar">
        <span className="brand">ThreatWatch</span>
        <span className={`pulse ${connected ? 'live' : 'down'}`} role="status">
          {connected ? 'ao vivo' : 'reconectando'}
        </span>
        <span className="meta">atualizado {updatedAt ? updatedAt.toLocaleTimeString() : '—'}</span>
      </div>
      {error && <p className="error" role="alert">{error}</p>}

      <StatusBand active={activeSecurity} threat={topThreat} machines={machines.length}
        degraded={count('degraded')} offline={count('offline')} />

      <div className="statstrip">
        <Stat num={count('online')} lbl="online" />
        <Stat num={count('offline')} lbl="offline" tone={count('offline') ? 'crit' : undefined} />
        <Stat num={count('degraded')} lbl="degradadas" tone={count('degraded') ? 'warn' : undefined} />
        <Stat num={count('pending')} lbl="pendentes" />
        <Stat num={byType('authentication_failed') + byType('invalid_user')} lbl="falhas 24h" />
        <Stat num={byType('authentication_accepted')} lbl="aceitas 24h" />
      </div>

      <AlertsTable title="Alertas de segurança" alerts={security} onChanged={loadAlerts}
        empty="Nenhuma ameaça ativa. Tudo tranquilo."
        action={
          <label className="toggle">
            <input type="checkbox" checked={showResolved} onChange={(e) => setShowResolved(e.target.checked)} /> mostrar resolvidos
          </label>
        } />
      <AlertsTable title="Avisos operacionais" alerts={operational} onChanged={loadAlerts} empty="Agentes saudáveis." />

      <section className="section">
        <h2>Frota</h2>
        <div className="sheet">
          <table>
            <thead><tr><th>Cliente</th><th>Máquina</th><th>Status</th><th>Versão</th><th>Fila</th><th>Último heartbeat</th><th>Último evento</th><th>E-mail</th></tr></thead>
            <tbody>
              {machines.map((m) => (
                <Fragment key={m.id}>
                <tr>
                  <td>{m.client}</td>
                  <td>
                    <span className="mono">{m.name}</span>{m.name !== m.hostname && <span className="muted mono"> {m.hostname}</span>}
                    {m.reportedHostname && m.reportedHostname !== m.hostname &&
                      <div className="mismatch" title="Hostname informado pelo agente difere do esperado">⚠ reporta {m.reportedHostname}</div>}
                  </td>
                  <td><span className={`dot ${m.status}`}>{STATUS[m.status]}</span></td>
                  <td className="mono">{m.version ?? '—'}</td>
                  <td className="num">{m.health?.pendingEvents ?? '—'}</td>
                  <td className="mono">{fmt(m.lastSeen)}</td>
                  <td className="mono">{fmt(m.lastEvent)}</td>
                  <td>
                    <button className="link" aria-expanded={editing === m.id} onClick={() => setEditing(editing === m.id ? null : m.id)}>
                      {m.notifyEmails.length ? `${m.notifyEmails.length} destinatário(s)` : 'configurar'}
                    </button>
                  </td>
                </tr>
                {editing === m.id && (
                  <tr className="detail"><td colSpan={8}>
                    <NotifyForm m={m} onSaved={() => { setEditing(null); loadSummary(); }} onCancel={() => setEditing(null)} />
                  </td></tr>
                )}
                </Fragment>
              ))}
              {!machines.length && <tr className="empty"><td colSpan={8}>Nenhuma máquina ainda. Registre uma com <code>npm run enroll</code> no backend.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      <Allowlist />

      <section className="section intel">
        <RankPanel title="IPs ofensivos · 24h" rows={dash?.topIps.map((r) => [r.ip, r.n]) ?? []}
          onPick={(ip) => setFilters({ ...filters, ip })} />
        <RankPanel title="Usuários visados · 24h" rows={dash?.topUsers.map((r) => [r.username, r.n]) ?? []} />
      </section>

      <section className="section">
        <h2>Origem dos acessos · 24h</h2>
        <IpMap points={dash?.geo ?? []} focus={filters.ip} onPick={(ip) => setFilters((f) => ({ ...f, ip }))} />
      </section>

      <section className="section">
        <h2>Fluxo de eventos</h2>
        <form className="filters" onSubmit={(e) => e.preventDefault()}>
          <label>Máquina
            <select value={filters.machineId} onChange={(e) => setFilters({ ...filters, machineId: e.target.value })}>
              <option value="">Todas</option>
              {machines.map((m) => <option key={m.id} value={m.id}>{m.client} / {m.name}</option>)}
            </select>
          </label>
          <label>Tipo
            <select value={filters.type} onChange={(e) => setFilters({ ...filters, type: e.target.value })}>
              <option value="">Todos</option>
              {Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </label>
          <label>IP de origem
            <input type="text" value={filters.ip} placeholder="203.0.113.42" onChange={(e) => setFilters({ ...filters, ip: e.target.value.trim() })} />
          </label>
          {(filters.machineId || filters.type || filters.ip) &&
            <button type="button" onClick={() => setFilters({ machineId: '', type: '', ip: '' })}>Limpar filtros</button>}
        </form>
        <div className="sheet tall">
          <table>
            <thead><tr><th>Horário</th><th>Máquina</th><th>Tipo</th><th>IP</th><th>Porta</th><th>Usuário</th><th>Método</th></tr></thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.id}>
                  <td className="mono">{fmt(e.occurredAt)}</td>
                  <td>{e.machineName}</td>
                  <td><span className={`type ${e.type}`}>{TYPES[e.type] ?? e.type}</span>
                    {e.reason && <span className="muted"> ({e.reason})</span>}
                    {e.truncated && <span className="warn-mark" title="Linha original excedeu 16 KiB e foi cortada"> ✂</span>}</td>
                  <td className="ip">{e.sourceIp ?? '—'}</td>
                  <td className="num">{e.sourcePort ?? '—'}</td>
                  {/* username is attacker-controlled: rendered as text by React, never as HTML */}
                  <td className="mono">{e.username ?? '—'}</td>
                  <td className="mono">{e.method ?? '—'}</td>
                </tr>
              ))}
              {!events.length && <tr className="empty"><td colSpan={7}>Nenhum evento.</td></tr>}
            </tbody>
          </table>
        </div>
        {next && <button className="more" onClick={more}>Carregar mais</button>}
      </section>
    </div>
  );
}

function StatusBand({ active, threat, machines, degraded, offline }: {
  active: number; threat: Alert | undefined; machines: number; degraded: number; offline: number;
}) {
  if (active > 0 && threat) {
    return (
      <div className="band alarm" role="status">
        <div className="band-main">
          <span className="band-count">{active}</span>
          <span className="band-verdict">{active === 1 ? 'ameaça ativa' : 'ameaças ativas'}</span>
        </div>
        <div className="band-offender">
          <span className="ip">{threat.sourceIp ?? threat.machineName}</span>
          <span className="band-sub">{threat.ruleId} em {threat.machineName}</span>
        </div>
      </div>
    );
  }
  const parts = [`${machines} ${machines === 1 ? 'máquina monitorada' : 'máquinas monitoradas'}`];
  if (degraded) parts.push(`${degraded} degradada${degraded > 1 ? 's' : ''}`);
  if (offline) parts.push(`${offline} offline`);
  return (
    <div className="band clear" role="status">
      <div className="band-main"><span className="band-verdict">Sem ameaças ativas</span></div>
      <span className="band-sub">{parts.join(', ')}</span>
    </div>
  );
}

// Email recipients for one machine's alerts, per category.
function NotifyForm({ m, onSaved, onCancel }: { m: Machine; onSaved: () => void; onCancel: () => void }) {
  const [emails, setEmails] = useState(m.notifyEmails.join(', '));
  const [security, setSecurity] = useState(m.notifySecurity);
  const [operational, setOperational] = useState(m.notifyOperational);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const sendTest = async () => {
    const r = await fetch(`/api/machines/${m.id}/notifications/test`, { method: 'POST' });
    setInfo(r.ok ? 'Teste enviado para a fila; o resultado aparece abaixo em alguns segundos.' : null);
    setError(r.ok ? null : r.status === 409 ? 'Salve ao menos um destinatário e uma categoria antes de testar.' : `Não foi possível enviar o teste (HTTP ${r.status})`);
  };
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = await fetch(`/api/machines/${m.id}/notifications`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ emails: emails.split(/[\s,;]+/).filter(Boolean), security, operational }),
    });
    if (r.ok) onSaved();
    else setError(r.status === 400 ? 'Verifique os endereços de e-mail (máx. 20).' : `Não foi possível salvar (HTTP ${r.status})`);
  };
  return (
    <form className="filters" onSubmit={save}>
      <label>Destinatários (separados por vírgula)
        <input type="text" size={50} value={emails} placeholder="ops@exemplo.com, seg@exemplo.com" onChange={(e) => setEmails(e.target.value)} />
      </label>
      <label className="toggle"><input type="checkbox" checked={security} onChange={(e) => setSecurity(e.target.checked)} /> Alertas de segurança</label>
      <label className="toggle"><input type="checkbox" checked={operational} onChange={(e) => setOperational(e.target.checked)} /> Avisos operacionais</label>
      <button type="submit">Salvar</button>
      <button type="button" onClick={onCancel}>Cancelar</button>
      <button type="button" onClick={sendTest} disabled={!m.notifyEmails.length}
        title={m.notifyEmails.length ? 'Envia um e-mail de teste aos destinatários salvos' : 'Salve um destinatário primeiro'}>Enviar teste</button>
      {info && <p className="muted notify-status" role="status">{info}</p>}
      {error && <p className="error" role="alert">{error}</p>}
      <p className="muted notify-status">
        Último envio: {m.notifyLastSentAt ? fmt(m.notifyLastSentAt) : 'nenhum ainda'}
        {m.notifyLastError && m.notifyLastErrorAt && (
          // Red only while the error is newer than the last success; older ones stay as history.
          <span className={!m.notifyLastSentAt || m.notifyLastErrorAt > m.notifyLastSentAt ? 'error' : undefined}>
            {' · '}Último erro ({fmt(m.notifyLastErrorAt)}): {m.notifyLastError}
          </span>
        )}
      </p>
    </form>
  );
}

type AllowEntry = { cidr: string; note: string; createdAt: string };

// IPs/networks that never raise security alerts. Their events still show in the stream, dashboard and map.
function Allowlist() {
  const [rows, setRows] = useState<AllowEntry[]>([]);
  const [cidr, setCidr] = useState('');
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try { setRows(await get<AllowEntry[]>('/api/allowlist')); } catch (e) { setError(String(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = await fetch('/api/allowlist', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ cidr, note }),
    });
    if (r.ok) { setCidr(''); setNote(''); setError(null); load(); return; }
    setError(r.status === 409 ? 'Esse IP/rede já está na lista.'
      : r.status === 400 ? 'IP ou rede inválida. Use 203.0.113.7 ou 203.0.113.0/24 (sem bits de host depois da máscara).'
      : `Não foi possível adicionar (HTTP ${r.status})`);
  };
  const remove = async (c: string) => {
    const r = await fetch(`/api/allowlist/${encodeURIComponent(c)}`, { method: 'DELETE' });
    if (r.ok || r.status === 404) { setError(null); load(); } else setError(`Não foi possível remover (HTTP ${r.status})`);
  };
  return (
    <section className="section">
      <h2>IPs ignorados</h2>
      <p className="muted">Não geram alertas de segurança nem e-mails. Os eventos continuam registrados. Alertas já abertos para esses IPs não são fechados sozinhos.</p>
      <form className="filters" onSubmit={add}>
        <label>IP ou rede (CIDR)
          <input type="text" value={cidr} placeholder="203.0.113.0/24" maxLength={64} required onChange={(e) => setCidr(e.target.value)} />
        </label>
        <label>Descrição
          <input type="text" size={30} value={note} placeholder="VPN do escritório" maxLength={200} onChange={(e) => setNote(e.target.value)} />
        </label>
        <button type="submit">Adicionar</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="sheet">
        <table>
          <thead><tr><th>IP / rede</th><th>Descrição</th><th>Adicionado</th><th /></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.cidr}>
                <td className="ip">{r.cidr}</td>
                <td>{r.note || '—'}</td>
                <td className="mono">{fmt(r.createdAt)}</td>
                <td><button className="link" onClick={() => remove(r.cidr)} aria-label={`Remover ${r.cidr}`}>remover</button></td>
              </tr>
            ))}
            {!rows.length && <tr className="empty"><td colSpan={4}>Nenhum IP ignorado.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Stat({ num, lbl, tone }: { num: number; lbl: string; tone?: 'warn' | 'crit' }) {
  return <div className={`stat ${tone ?? ''}`}><span className="num">{num}</span><span className="lbl">{lbl}</span></div>;
}

function RankPanel({ title, rows, onPick }: { title: string; rows: [string, number][]; onPick?: (v: string) => void }) {
  const max = Math.max(1, ...rows.map(([, n]) => n));
  return (
    <div className="panel">
      <h2>{title}</h2>
      {rows.length ? (
        <ul className="rank">
          {rows.map(([k, n]) => (
            <li key={k}>
              {onPick ? <button className="link k" onClick={() => onPick(k)}>{k}</button> : <span className="k">{k}</span>}
              <span className="n">{n}</span>
              <span className="bar" style={{ flex: `0 0 ${Math.round((n / max) * 80) + 8}px` }} aria-hidden />
            </li>
          ))}
        </ul>
      ) : <p className="muted">Sem dados nas últimas 24 h.</p>}
    </div>
  );
}
