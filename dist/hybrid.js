/// <reference types="node" />
import { randomBytes } from 'crypto';
import { encryptAES, decryptAES } from './aes.js';
import { encryptKeyWithRSA, decryptKeyWithRSA } from './rsa.js';
export function hybridEncrypt(publicKey, plaintext) {
    const aesKey = randomBytes(32); // 256-bit key for AES-GCM
    const aesPayload = encryptAES(aesKey, plaintext);
    const encryptedKey = encryptKeyWithRSA(publicKey, aesKey);
    return { encryptedKey, aes: aesPayload };
}
export function hybridDecrypt(privateKey, payload) {
    const aesKey = decryptKeyWithRSA(privateKey, payload.encryptedKey);
    return decryptAES(aesKey, payload.aes);
}
