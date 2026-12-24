/**
 * Every method the UI can call in the crypto worker. Runs inside the worker only.
 * Each handler gets a Ctx first; the client hides it. Return display data only:
 * strings, small records, output Blobs and opaque key handles (numbers).
 */
import * as wasm from './pkg/paccrypt_wasm';
import type { Ctx } from './ctx';
import { decryptFile, encryptFile } from './files';
import type { AlgId, Decrypted, PasswordOptions, RsaInfo, Strength } from './types';

export const handlers = {
  hello: (_: Ctx, name: string) => wasm.hello(name),
  version: (_: Ctx) => wasm.version(),

  encryptText: (_: Ctx, alg: AlgId, plaintext: string, password: string, iterations: number) =>
    wasm.encrypt_text(alg, plaintext, password, iterations),
  decryptText: (_: Ctx, alg: AlgId | 'auto', ciphertext: string, password: string, iterations: number) =>
    wasm.decrypt_text(alg, ciphertext, password, iterations) as Decrypted,

  rsaGenerate: (_: Ctx, bits = 4096) => wasm.rsa_generate(bits),
  rsaImport: (_: Ctx, pem: string) => wasm.rsa_import(pem),
  rsaInfo: (_: Ctx, handle: number) => wasm.rsa_info(handle) as RsaInfo,
  rsaPrivatePem: (_: Ctx, handle: number) => wasm.rsa_private_pem(handle),
  rsaEncryptText: (_: Ctx, handle: number, plaintext: string, inner: AlgId) =>
    wasm.rsa_encrypt_text(handle, plaintext, inner),
  rsaDecryptText: (_: Ctx, handle: number, ciphertext: string) =>
    wasm.rsa_decrypt_text(handle, ciphertext) as Decrypted,
  keyDrop: (_: Ctx, handle: number) => wasm.key_drop(handle),
  keysClear: (_: Ctx) => wasm.keys_clear(),
  handleCount: (_: Ctx) => wasm.handle_count(),

  passwordGenerate: (_: Ctx, o: PasswordOptions) => wasm.password_generate(o),
  passwordEntropy: (_: Ctx, o: PasswordOptions) => wasm.password_entropy(o),
  passwordStrength: (_: Ctx, pw: string) => wasm.password_strength(pw) as Strength,

  encryptFile,
  decryptFile,
};

export type Handlers = typeof handlers;
