import { isIP } from 'node:net';

export const EVENT_TYPES = ['authentication_failed', 'invalid_user', 'authentication_accepted', 'connection_closed', 'unknown'];
const SERVICE_TYPES: Record<string, string[]> = { ssh: EVENT_TYPES, http: ['http_request'] };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

export type ValidEvent = {
  eventId: string; service: string; type: string; occurredAt: string; sourceIp: string | null; sourcePort: number | null;
  username: string | null; method: string | null; reason: string | null; truncated: boolean; schemaVersion: number;
  httpStatus: number | null; path: string | null;
};

class Invalid extends Error {}

// Optional string: null/undefined -> null. Attacker-controlled (usernames), so NUL, which Postgres TEXT rejects, becomes U+FFFD.
function str(v: unknown, max: number): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string' || v.length > max) throw new Invalid();
  return v.replaceAll('\0', '�');
}

// Returns the normalized event, or null when it must go to rejectedIds. Unknown fields are ignored (spec v1.1).
export function validateEvent(e: unknown): ValidEvent | null {
  if (typeof e !== 'object' || e === null) return null;
  const o = e as Record<string, unknown>;
  try {
    if (o.schemaVersion !== 1 || typeof o.service !== 'string' || !Object.hasOwn(SERVICE_TYPES, o.service)) throw new Invalid();
    if (typeof o.eventId !== 'string' || !UUID.test(o.eventId)) throw new Invalid();
    if (typeof o.eventType !== 'string' || !SERVICE_TYPES[o.service]!.includes(o.eventType)) throw new Invalid();
    let httpStatus: number | null = null;
    if (o.service === 'http') {
      if (!Number.isInteger(o.httpStatus) || (o.httpStatus as number) < 100 || (o.httpStatus as number) > 599) throw new Invalid();
      httpStatus = o.httpStatus as number;
    }
    if (typeof o.timestamp !== 'string' || !ISO.test(o.timestamp)) throw new Invalid();
    const t = new Date(o.timestamp);
    if (Number.isNaN(t.getTime()) || t.getUTCFullYear() < 1970 || t.getUTCFullYear() > 9999) throw new Invalid();
    const sourceIp = str(o.sourceIp, 45);
    // isIP accepts zone ids (fe80::1%eth0) but INET doesn't: one would 500 the whole batch and stall the agent.
    if (sourceIp !== null && (!isIP(sourceIp) || sourceIp.includes('%'))) throw new Invalid();
    let sourcePort: number | null = null;
    if (o.sourcePort !== undefined && o.sourcePort !== null) {
      if (!Number.isInteger(o.sourcePort) || (o.sourcePort as number) < 0 || (o.sourcePort as number) > 65535) throw new Invalid();
      sourcePort = o.sourcePort as number;
    }
    if (o.truncated !== undefined && o.truncated !== null && typeof o.truncated !== 'boolean') throw new Invalid();
    // Username is attacker-chosen: cut it instead of rejecting, or oversized names would hide the attempt from the monitor.
    const longUser = typeof o.username === 'string' && o.username.length > 512;
    if (longUser) o.username = (o.username as string).slice(0, 512);
    return {
      eventId: o.eventId, // echoed verbatim in acceptedIds: the agent matches ids by exact string
      service: o.service, type: o.eventType, httpStatus, path: o.service === 'http' ? str(o.path, 2048) : null, occurredAt: t.toISOString(), sourceIp, sourcePort,
      username: str(o.username, 512), method: str(o.method, 64), reason: str(o.reason, 64),
      truncated: o.truncated === true || longUser, schemaVersion: 1,
    };
  } catch (err) {
    if (err instanceof Invalid) return null;
    throw err;
  }
}
