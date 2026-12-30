import type { Item } from '../../account/profile';

/** WPA, WPA2 and WPA3 share one name in a Wi-Fi QR code, so there is one choice for them. */
export const SECURITIES = [
  ['wpa', 'WPA/WPA2/WPA3'],
  ['wep', 'WEP'],
  ['none', 'No password'],
] as const;
export type Security = (typeof SECURITIES)[number][0];

export const securityName = (id: unknown) => SECURITIES.find(([s]) => s === id)?.[1] ?? 'Unknown';
export const wifiItems = (vault: Item[]) => vault.filter((i) => i.type === 'wifi');

/** Network names are at most 32 bytes, which is fewer characters outside plain Latin letters. */
export const nameFits = (name: string) => new TextEncoder().encode(name).length <= 32;
