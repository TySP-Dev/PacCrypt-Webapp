import { create } from 'zustand';

export interface Toast {
  id: number;
  title: string;
  body: string;
  kind: 'info' | 'ok' | 'warn' | 'error';
}

interface ToastState {
  toasts: Toast[];
  push(body: string, opts?: { title?: string; kind?: Toast['kind'] }): void;
  dismiss(id: number): void;
}

let nextId = 1;

export const useToasts = create<ToastState>((set, get) => ({
  toasts: [],
  push: (body, opts) => {
    const t: Toast = { id: nextId++, body, title: opts?.title ?? 'PacCrypt', kind: opts?.kind ?? 'info' };
    set({ toasts: [t, ...get().toasts].slice(0, 3) });
    setTimeout(() => get().dismiss(t.id), t.kind === 'error' ? 6000 : 3400);
  },
  dismiss: (id) => set({ toasts: get().toasts.filter((x) => x.id !== id) }),
}));

export const toast = (body: string, opts?: { title?: string; kind?: Toast['kind'] }) =>
  useToasts.getState().push(body, opts);
