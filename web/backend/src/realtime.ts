import type { Server } from 'socket.io';

let io: Server | undefined;
export const setIo = (s: Server) => { io = s; };

// shortcut: broadcasts to every dashboard; needs per-client rooms once users/RBAC exist (spec RF08).
// Callers emit only after the DB commit, so clients never see rows that were rolled back.
export function notify(event: 'events' | 'machines' | 'alerts', payload: unknown) {
  io?.emit(event, payload);
}
