/**
 * Every method the UI can call in the crypto worker. Runs inside the worker only.
 * Keep return values to display data: strings, numbers, small records and output bytes.
 */
import * as wasm from './pkg/paccrypt_wasm';

export const handlers = {
  hello: (name: string) => wasm.hello(name),
  version: () => wasm.version(),
};

export type Handlers = typeof handlers;
