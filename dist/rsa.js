/// <reference types="node" />
import { constants, generateKeyPairSync, privateDecrypt, publicEncrypt } from 'crypto';
export function generateRSAKeyPair(modulusLength = 2048) {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', {
        modulusLength,
        publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
    return { publicKey, privateKey };
}
export function encryptKeyWithRSA(publicKey, data) {
    const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const encrypted = publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, buffer);
    return encrypted.toString('base64');
}
export function decryptKeyWithRSA(privateKey, encryptedBase64) {
    const decrypted = privateDecrypt({ key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(encryptedBase64, 'base64'));
    return decrypted;
}
