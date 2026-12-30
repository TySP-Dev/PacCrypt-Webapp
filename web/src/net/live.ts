/**
 * One WebSocket to PacCrypt's server while chat is open: new messages, friends, and the relay rooms
 * for live transfers. It reconnects by itself; `open` tells listeners to catch up on what they missed.
 */
import { api, ApiError } from './api';

export type LiveEvent = { t: string } & Record<string, unknown>;
type Listener = (e: LiveEvent) => void;

const listeners = new Set<Listener>();
const waits = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>();
let ws: WebSocket | null = null;
let nextId = 1;
let tries = 0;
let retry: ReturnType<typeof setTimeout> | undefined;
let connecting = false;

const DOWN = 'The connection to PacCrypt was lost. It reconnects by itself, so try again in a moment.';
const emit = (e: LiveEvent) => {
  for (const l of [...listeners]) l(e);
};

function again() {
  clearTimeout(retry);
  if (!listeners.size) return;
  const wait = Math.min(30_000, 1000 * 2 ** tries++) * (0.75 + Math.random() / 2);
  retry = setTimeout(() => void connect(), wait);
}

async function connect() {
  if (ws || connecting || !listeners.size) return;
  connecting = true;
  let ticket: string;
  try {
    ({ ticket } = await api<{ ticket: string }>('POST', '/chat/ticket', {}));
  } catch (e) {
    // Signed out: the profile notices that and locks. Anything else may pass.
    if (!(e instanceof ApiError && e.code === 'not_signed_in')) again();
    return;
  } finally {
    connecting = false;
  }
  if (!listeners.size) return;
  const s = new WebSocket(`${location.origin.replace(/^http/, 'ws')}/api/v1/chat/ws?ticket=${ticket}`);
  ws = s;
  s.onopen = () => {
    tries = 0;
    emit({ t: 'open' });
  };
  s.onmessage = (m) => {
    let e: LiveEvent;
    try {
      e = JSON.parse(String(m.data)) as LiveEvent;
    } catch {
      return;
    }
    if (e.t !== 're') return emit(e);
    const w = waits.get(Number(e.id));
    waits.delete(Number(e.id));
    if (typeof e.error === 'string') w?.reject(new ApiError(e.error, DOWN));
    else w?.resolve(e.result);
  };
  s.onclose = () => {
    if (ws !== s) return;
    ws = null;
    for (const w of waits.values()) w.reject(new ApiError('unavailable', DOWN));
    waits.clear();
    emit({ t: 'closed' });
    again();
  };
}

export function listenLive(fn: Listener): () => void {
  listeners.add(fn);
  if (ws?.readyState === WebSocket.OPEN) fn({ t: 'open' });
  else void connect();
  return () => {
    listeners.delete(fn);
    if (listeners.size) return;
    clearTimeout(retry);
    const s = ws;
    ws = null;
    for (const w of waits.values()) w.reject(new ApiError('unavailable', DOWN));
    waits.clear();
    s?.close();
  };
}

/** Asks the server for something over the socket and waits for its answer. */
export function liveOp<T>(t: string, extra: Record<string, unknown> = {}): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    if (ws?.readyState !== WebSocket.OPEN) return reject(new ApiError('unavailable', DOWN));
    const id = nextId++;
    waits.set(id, { resolve: resolve as (v: unknown) => void, reject });
    ws.send(JSON.stringify({ ...extra, t, id }));
  });
}
