/// <reference types="node" />

import { randomBytes } from 'crypto';
import { writeFileSync } from 'fs';
import { encryptAES, decryptAES } from './aes.js';
import { encryptKeyWithRSA, decryptKeyWithRSA, generateRSAKeyPair } from './rsa.js';
import { hybridEncrypt, hybridDecrypt } from './hybrid.js';


const DEFAULT_ITERATIONS = 1000;
const iterations: number =
  parseIterations(process.argv.slice(2)) ?? envIterations() ?? DEFAULT_ITERATIONS;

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
      entries: Array.from({ length: 100 }, (_, i) => ({
        id: `txn-${i + 1}`,
        amount: 50_000 + i * 7,
        desc: 'dummy statement entry',
        ts: `2025-12-${String((i % 28) + 1).padStart(2, '0')}T09:00:00Z`,
      })),
    }),
    rsaPayload: 'statement-request:alice:2025-12',
  },
] as const;

type Method = 'aes' | 'rsa' | 'hybrid';

type Metrics = {
  scenario: string;
  method: Method;
  iterations: number;
  totalMs: number;
  avgMs: number;
  minMs: number;
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
  opsPerSec: number;
};

function parseIterations(args: string[]): number | undefined {
  const flag = args.find((a) => a.startsWith('--iterations='));
  if (flag) {
    const num = Number(flag.split('=')[1]);
    if (Number.isFinite(num) && num > 0) return Math.floor(num);
  }
  return undefined;
}

function envIterations(): number | undefined {
  const raw = process.env.ITERATIONS;
  if (!raw) return undefined;
  const num = Number(raw);
  return Number.isFinite(num) && num > 0 ? Math.floor(num) : undefined;
}

function nsToMs(ns: bigint): number {
  return Number(ns) / 1_000_000;
}

function measureOnce(fn: () => void): number {
  const start = process.hrtime.bigint();
  fn();
  const diff = process.hrtime.bigint() - start;
  return nsToMs(diff);
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  const value = sorted[idx];
  return value === undefined ? 0 : value;
}

function summarizeDurations(durations: number[], scenario: string, method: Method, iterations: number): Metrics {
  const totalMs = durations.reduce((sum, v) => sum + v, 0);
  const sorted = [...durations].sort((a, b) => a - b);
  const minMs = sorted[0] ?? 0;
  const maxMs = sorted[sorted.length - 1] ?? 0;
  const p50Ms = percentile(sorted, 50);
  const p95Ms = percentile(sorted, 95);
  const avgMs = totalMs / iterations;
  const opsPerSec = iterations / (totalMs / 1000);

  return { scenario, method, iterations, totalMs, avgMs, minMs, p50Ms, p95Ms, maxMs, opsPerSec };
}

function runAES(plaintext: string): number[] {
  const key = randomBytes(32);
  const durations: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const ms = measureOnce(() => {
      const enc = encryptAES(key, plaintext);
      const dec = decryptAES(key, enc);
      if (dec.toString('utf8') !== plaintext) {
        throw new Error('AES decrypt mismatch');
      }
    });
    durations.push(ms);
  }
  return durations;
}

function runRSA(payload: string): number[] {
  const { publicKey, privateKey } = generateRSAKeyPair();
  const payloadBytes = Buffer.byteLength(payload, 'utf8');
  if (payloadBytes > 190) {
    throw new Error(`RSA payload too large (${payloadBytes} bytes > 190). Adjust scenarios.`);
  }

  const durations: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const ms = measureOnce(() => {
      const enc = encryptKeyWithRSA(publicKey, payload);
      const dec = decryptKeyWithRSA(privateKey, enc).toString('utf8');
      if (dec !== payload) {
        throw new Error('RSA decrypt mismatch');
      }
    });
    durations.push(ms);
  }
  return durations;
}

function runHybrid(plaintext: string): number[] {
  const { publicKey, privateKey } = generateRSAKeyPair();
  const durations: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const ms = measureOnce(() => {
      const enc = hybridEncrypt(publicKey, plaintext);
      const dec = hybridDecrypt(privateKey, enc).toString('utf8');
      if (dec !== plaintext) {
        throw new Error('Hybrid decrypt mismatch');
      }
    });
    durations.push(ms);
  }
  return durations;
}

function benchmarkScenario(name: string, plaintext: string, rsaPayload: string): Metrics[] {
  console.log(`\nScenario: ${name} (iterations=${iterations})`);

  const aesDurations = runAES(plaintext);
  const rsaDurations = runRSA(rsaPayload);
  const hybridDurations = runHybrid(plaintext);

  return [
    summarizeDurations(aesDurations, name, 'aes', iterations),
    summarizeDurations(rsaDurations, name, 'rsa', iterations),
    summarizeDurations(hybridDurations, name, 'hybrid', iterations),
  ];
}

function toCSV(rows: Metrics[]): string {
  const header = 'scenario,method,iterations,total_ms,avg_ms,min_ms,p50_ms,p95_ms,max_ms,ops_per_sec';
  const body = rows
    .map((r) =>
      [
        r.scenario,
        r.method,
        r.iterations,
        r.totalMs.toFixed(4),
        r.avgMs.toFixed(6),
        r.minMs.toFixed(6),
        r.p50Ms.toFixed(6),
        r.p95Ms.toFixed(6),
        r.maxMs.toFixed(6),
        r.opsPerSec.toFixed(2),
      ].join(',')
    )
    .join('\n');
  return `${header}\n${body}\n`;
}

function main() {
  console.log(`Running serious benchmark with ${iterations} iterations per scenario/method...`);
  const results: Metrics[] = [];

  for (const s of scenarios) {
    const rows = benchmarkScenario(s.name, s.plaintext, s.rsaPayload);
    results.push(...rows);
  }

  const jsonPath = 'benchmark_serious.json';
  const csvPath = 'benchmark_serious.csv';

  writeFileSync(jsonPath, JSON.stringify(results, null, 2), 'utf8');
  writeFileSync(csvPath, toCSV(results), 'utf8');

  console.log('Done. Results written to:', jsonPath, 'and', csvPath);
}

main();
