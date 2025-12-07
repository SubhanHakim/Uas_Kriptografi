/// <reference types="node" />
import { generateRSAKeyPair } from './rsa.js';
import { hybridEncrypt, hybridDecrypt } from './hybrid.js';
// Dummy transaction payload (deterministic string for easy comparison)
const transaction = {
    id: 'trx-12345',
    amount: 125000,
    currency: 'IDR',
    sender: 'alice',
    receiver: 'bob',
    note: 'transfer dummy POC',
    timestamp: '2025-12-07T10:00:00.000Z',
};
const plaintext = JSON.stringify(transaction, null, 2);
const { publicKey, privateKey } = generateRSAKeyPair();
const encrypted = hybridEncrypt(publicKey, plaintext);
const decrypted = hybridDecrypt(privateKey, encrypted).toString('utf8');
const ok = decrypted === plaintext;
console.log('Encryption/decryption OK?', ok);
if (!ok) {
    console.error('Decrypted text did not match original');
    console.error({ plaintext, decrypted, encrypted });
    process.exitCode = 1;
}
else {
    console.log('Encrypted payload (hybrid):', encrypted);
}
