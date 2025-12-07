/// <reference types="node" />

import { randomBytes } from 'crypto';
import { encryptAES, decryptAES, type AESEncryptedPayload } from './aes.js';
import { encryptKeyWithRSA, decryptKeyWithRSA } from './rsa.js';

export type HybridEncryptedPayload = {
  encryptedKey: string; // base64 RSA-encrypted AES key
  aes: AESEncryptedPayload; // AES-256-GCM payload
};

export function hybridEncrypt(
  publicKey: string,
  plaintext: Buffer | string
): HybridEncryptedPayload {
  const aesKey = randomBytes(32); // 256-bit key for AES-GCM
  const aesPayload = encryptAES(aesKey, plaintext);
  const encryptedKey = encryptKeyWithRSA(publicKey, aesKey);

  return { encryptedKey, aes: aesPayload };
}

export function hybridDecrypt(
  privateKey: string,
  payload: HybridEncryptedPayload
): Buffer {
  const aesKey = decryptKeyWithRSA(privateKey, payload.encryptedKey);
  return decryptAES(aesKey, payload.aes);
}
