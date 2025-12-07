/// <reference types="node" />

import { randomBytes } from 'crypto';
import { writeFileSync } from 'fs';
import { encryptAES, decryptAES } from './aes.js';
import { encryptKeyWithRSA, decryptKeyWithRSA, generateRSAKeyPair } from './rsa.js';
import { hybridEncrypt, hybridDecrypt } from './hybrid.js';

const ITERATIONS = 1000;

const scenarios = [
  {
    name: 'login',
    plaintext: JSON.stringify({ user: 'alice', otp: '123456', ts: '2025-12-07T10:00:00Z' }),
    rsaPayload: 'login-token:alice:123456',
  },
  {
    name: 'transfer',
    plaintext: JSON.stringify({ from: 'alice', to: 'bob', amount: 150_000, note: 'dummy transfer', ts: '2025-12-07T10:05:00Z' }),
    rsaPayload: 'transfer:alice->bob:150000:2025-12-07',
  },
  {
    name: 'statement',
    plaintext: JSON.stringify({
      account: 'alice',
      month: '2025-12',
      // Simulate a heavier payload for AES/Hybrid
      entries: Array.from({ length: 50 }, (_, i) => ({
        id: `txn-${i + 1}`,
        amount: 10_000 + i,
        desc: 'dummy statement entry',
        ts: `2025-12-${String((i % 28) + 1).padStart(2, '0')}T09:00:00Z`,
      })),
    }),
    rsaPayload: 'statement-request:alice:2025-12', // Keep RSA payload small to avoid size limit
  },
] as const;

type Method = 'aes' | 'rsa' | 'hybrid';

type BenchmarkRow = {
  scenario: string;
  method: Method;
  iterations: number;
  totalMs: number;
  avgMs: number;
};

function nsToMs(ns: bigint): number {
  return Number(ns) / 1_000_000;
}

function measure(fn: () => void): bigint {
  const start = process.hrtime.bigint();
  fn();
  return process.hrtime.bigint() - start;
}

function runAES(plaintext: string): BenchmarkRow {
  const key = randomBytes(32);
  let total = 0n;

  for (let i = 0; i < ITERATIONS; i++) {
    total += measure(() => {
      const enc = encryptAES(key, plaintext);
      const dec = decryptAES(key, enc);
      if (dec.toString('utf8') !== plaintext) {
        throw new Error('AES decrypt mismatch');
      }
    });
  }

  const totalMs = nsToMs(total);
  return { scenario: '', method: 'aes', iterations: ITERATIONS, totalMs, avgMs: totalMs / ITERATIONS };
}

function runRSA(payload: string): BenchmarkRow {
  const { publicKey, privateKey } = generateRSAKeyPair();
  const payloadBytes = Buffer.byteLength(payload, 'utf8');
  // 2048-bit RSA OAEP SHA-256 input limit is ~190 bytes; keep small
  if (payloadBytes > 190) {
    throw new Error(`RSA payload too large (${payloadBytes} bytes > 190). Adjust scenarios.`);
  }

  let total = 0n;
  for (let i = 0; i < ITERATIONS; i++) {
    total += measure(() => {
      const enc = encryptKeyWithRSA(publicKey, payload);
      const dec = decryptKeyWithRSA(privateKey, enc).toString('utf8');
      if (dec !== payload) {
        throw new Error('RSA decrypt mismatch');
      }
    });
  }

  const totalMs = nsToMs(total);
  return { scenario: '', method: 'rsa', iterations: ITERATIONS, totalMs, avgMs: totalMs / ITERATIONS };
}

function runHybrid(plaintext: string): BenchmarkRow {
  const { publicKey, privateKey } = generateRSAKeyPair();
  let total = 0n;

  for (let i = 0; i < ITERATIONS; i++) {
    total += measure(() => {
      const enc = hybridEncrypt(publicKey, plaintext);
      const dec = hybridDecrypt(privateKey, enc).toString('utf8');
      if (dec !== plaintext) {
        throw new Error('Hybrid decrypt mismatch');
      }
    });
  }

  const totalMs = nsToMs(total);
  return { scenario: '', method: 'hybrid', iterations: ITERATIONS, totalMs, avgMs: totalMs / ITERATIONS };
}

function benchmarkScenario(name: string, plaintext: string, rsaPayload: string): BenchmarkRow[] {
  const aesRow = runAES(plaintext);
  const rsaRow = runRSA(rsaPayload);
  const hybridRow = runHybrid(plaintext);

  aesRow.scenario = name;
  rsaRow.scenario = name;
  hybridRow.scenario = name;

  return [aesRow, rsaRow, hybridRow];
}

function toCSV(rows: BenchmarkRow[]): string {
  const header = 'scenario,method,iterations,total_ms,avg_ms';
  const body = rows
    .map((r) => `${r.scenario},${r.method},${r.iterations},${r.totalMs.toFixed(4)},${r.avgMs.toFixed(6)}`)
    .join('\n');
  return `${header}\n${body}\n`;
}

function main() {
  const results: BenchmarkRow[] = [];

  for (const s of scenarios) {
    console.log(`Running scenario: ${s.name}`);
    const rows = benchmarkScenario(s.name, s.plaintext, s.rsaPayload);
    results.push(...rows);
  }

  const jsonPath = 'benchmark_results.json';
  const csvPath = 'benchmark_results.csv';

  writeFileSync(jsonPath, JSON.stringify(results, null, 2), 'utf8');
  writeFileSync(csvPath, toCSV(results), 'utf8');

  console.log('Benchmark done. Results written to:', jsonPath, 'and', csvPath);
}

main();
