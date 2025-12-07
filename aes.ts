/// <reference types="node" />

import { createCipheriv, createDecipheriv, randomBytes } from 'crypto';

export type AESEncryptedPayload = {
  iv: string; // base64-encoded 12-byte IV
  authTag: string; // base64-encoded 16-byte GCM tag
  ciphertext: string; // base64-encoded ciphertext
};

function normalizeKey(key: Buffer | string): Buffer {
  const keyBuf = typeof key === 'string' ? Buffer.from(key, 'base64') : key;
  if (keyBuf.length !== 32) {
    throw new Error('AES-256-GCM key must be 32 bytes (base64-encoded when passed as string).');
  }
  return keyBuf;
}

function toBuffer(data: Buffer | string): Buffer {
  return Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
}

export function encryptAES(key: Buffer | string, plaintext: Buffer | string): AESEncryptedPayload {
  const keyBuf = normalizeKey(key);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', keyBuf, iv);

  const ciphertext = Buffer.concat([cipher.update(toBuffer(plaintext)), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

export function decryptAES(key: Buffer | string, payload: AESEncryptedPayload): Buffer {
  const keyBuf = normalizeKey(key);
  const decipher = createDecipheriv(
    'aes-256-gcm',
    keyBuf,
    Buffer.from(payload.iv, 'base64')
  );

  decipher.setAuthTag(Buffer.from(payload.authTag, 'base64'));

  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(payload.ciphertext, 'base64')),
    decipher.final(),
  ]);

  return plaintext;
}
