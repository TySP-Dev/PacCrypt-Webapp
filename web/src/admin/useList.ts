import { useCallback, useEffect, useState } from 'react';
import { describeError } from '../crypto/rpc';
import { api } from '../net/api';

/** Loads one admin list and keeps it fresh after changes. */
export function useList<T>(path: string) {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      setData(await api<T>('GET', path));
      setErr(null);
    } catch (e) {
      setErr(describeError(e));
    }
  }, [path]);
  useEffect(() => {
    // A pause, so typing in a search box doesn't ask for every letter.
    const t = setTimeout(() => void load(), 150);
    return () => clearTimeout(t);
  }, [load]);
  return { data, err, load };
}
