/** PacShares kept on PacCrypt's server. It only ever gets the encrypted file (PLAN §7). */
import { api, request } from '../../net/api';
import { useAccount } from '../../account/native';
import { getMe } from '../../account/who';

export interface Hosted {
  id: string;
  url: string;
  bytes: number;
  expiresAt: string;
  maxDownloads: number | null;
}

/** Big files over a slow line. */
const LONG = 30 * 60_000;
const HOUR = 3_600_000;

export const canHost = () => getMe().kind === 'account' && !!useAccount.getState().config;

/** Uploads a finished share. `expires` is when the share itself stops opening (0 = never). */
export async function upload(blob: Blob, expires: number, maxDownloads: number): Promise<Hosted> {
  const limits = useAccount.getState().config!.share;
  if (blob.size > limits.maxMb * 1024 * 1024)
    throw new Error(`This server keeps shares of up to ${limits.maxMb} MB.`);
  const hours = expires ? Math.ceil((expires - Date.now()) / HOUR) : limits.maxHours;
  const q = new URLSearchParams({ hours: String(Math.min(Math.max(1, hours), limits.maxHours)) });
  if (maxDownloads) q.set('maxDownloads', String(maxDownloads));
  const r = await request('POST', `/shares?${q}`, blob, LONG);
  return (await r.json()) as Hosted;
}

const idOf = (fragment: string) => fragment.slice('ps2.'.length);

export const hostedInfo = (fragment: string) =>
  api<{ bytes: number; expiresAt: string }>('GET', `/shares/${idOf(fragment)}`);

/** Counts as one download, so call it once per visit. */
export async function download(fragment: string): Promise<File> {
  const r = await request('GET', `/shares/${idOf(fragment)}/data`, undefined, LONG);
  return new File([await r.blob()], 'share.pacshare');
}

export const endHosted = (id: string) => api('DELETE', `/shares/${id}`);

export const emailLink = (id: string, to: string[]) =>
  api<{ sent: number; failed: string[] }>('POST', `/shares/${id}/email`, { to }, 60_000);
