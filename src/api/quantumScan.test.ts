/**
 * Test del escáner de exposición cuántica contra un servidor Esplora simulado.
 *
 * Escenario (zpub del vector BIP84, mainnet, solo P2WPKH):
 *   …/0/0  recibió 2 veces y gastó 1  → EN PELIGRO (la clave salió en el witness)
 *   …/0/1  recibió 1 vez              → limpia
 *   …/0/3  recibió 2 veces sin gastar → reutilizada · saldo   (hueco en la 2)
 *   …/1/0  recibió y se vació         → expuesta · vacía
 * El servidor responde 429 la primera vez que se le pregunta por …/0/0.
 *
 *   npx rolldown src/api/quantumScan.test.ts --format esm -o /tmp/t.mjs && node /tmp/t.mjs
 */

import { isLocalNetworkHost, missingApiSuffix, runQuantumAudit, reportToCsv, reportToJson, type Transport } from './quantumScan';
import { deriveAt, parseAuditInput, type TxLike, type TxoStats } from '../crypto/quantum-exposure';

let failed = false;
function check(name: string, cond: boolean, got?: string, want?: string) {
  console.log(`${cond ? '✓' : '✗'} ${name}`);
  if (!cond) {
    failed = true;
    if (got !== undefined) console.log(`    got:  ${got}`);
    if (want !== undefined) console.log(`    want: ${want}`);
  }
}

const ZPUB = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
const input = parseAuditInput(ZPUB);
const at = (chain: number, i: number) => deriveAt(input.chains[chain], i, 'p2wpkh', true);

const st = (f: number, fs: number, s: number, ss: number): TxoStats =>
  ({ funded_txo_count: f, funded_txo_sum: fs, spent_txo_count: s, spent_txo_sum: ss, tx_count: f + s });
const zero = st(0, 0, 0, 0);

const r00 = at(0, 0), r01 = at(0, 1), r03 = at(0, 3), c10 = at(1, 0);
const fakeSig = '3044' + '00'.repeat(70);
const spendTx = (d: typeof r00, txid: string): TxLike => ({
  txid, status: { confirmed: true, block_height: 900_000 },
  vin: [{ scriptsig: '', witness: [fakeSig, d.publicKey], prevout: { scriptpubkey: d.scriptPubKey } }],
  vout: [{ scriptpubkey: '0014' + '00'.repeat(20) }],
});

const server: Record<string, { stats: TxoStats; utxo?: unknown[]; txs?: TxLike[] }> = {
  [r00.scripthash]: { stats: st(2, 30_000, 1, 10_000), utxo: [{ txid: 'f'.repeat(64), vout: 0, value: 20_000, status: { confirmed: true } }], txs: [spendTx(r00, 'a'.repeat(64))] },
  [r01.scripthash]: { stats: st(1, 5_000, 0, 0), utxo: [{ txid: 'e'.repeat(64), vout: 1, value: 5_000, status: { confirmed: true } }] },
  [r03.scripthash]: { stats: st(2, 7_000, 0, 0), utxo: [] },
  [c10.scripthash]: { stats: st(1, 9_000, 1, 9_000), txs: [spendTx(c10, 'b'.repeat(64))] },
};

const seen: string[] = [];
let throttled = false;
const mock: Transport = {
  kind: 'direct',
  label: 'mock',
  async get(url) {
    seen.push(url);
    const m = url.match(/\/scripthash\/([0-9a-f]{64})(\/utxo|\/txs)?$/);
    if (!m) return { status: 404, body: 'not found' };
    if (m[1] === r00.scripthash && !m[2] && !throttled) {
      throttled = true;
      return { status: 429, body: 'Too Many Requests' };
    }
    const e = server[m[1]];
    if (m[2] === '/utxo') return { status: 200, body: JSON.stringify(e?.utxo ?? []) };
    if (m[2] === '/txs') return { status: 200, body: JSON.stringify(e?.txs ?? []) };
    return { status: 200, body: JSON.stringify({ chain_stats: e?.stats ?? zero, mempool_stats: zero }) };
  },
};

const report = await runQuantumAudit(input, 'mainnet', mock, {
  server: 'https://example.invalid/api/',
  types: ['p2wpkh'],
  gapLimit: 3,
  concurrency: 2,
});

const byPath = Object.fromEntries(report.addresses.map(a => [a.path, a]));
check('…/0/0 en peligro', byPath['…/0/0']?.classification.status === 'peligro');
check('…/0/0 evidencia: witness[1] de la tx a…a, y la clave coincide',
  byPath['…/0/0']?.evidence?.txid === 'a'.repeat(64) && byPath['…/0/0']?.evidence?.matches === true);
check('…/0/0 UTXO restante 20 000 sats', byPath['…/0/0']?.utxos[0]?.value === 20_000);
check('…/0/1 limpia (sin pedir /txs)', byPath['…/0/1']?.classification.status === 'limpia' && byPath['…/0/1']?.evidence === null);
check('…/0/3 reutilizada · saldo (el hueco en 2 no corta el escaneo)', byPath['…/0/3']?.classification.status === 'reutilizada-saldo');
check('…/1/0 expuesta · vacía', byPath['…/1/0']?.classification.status === 'expuesta-vacia');
check('ordenadas: peligro primero', report.addresses[0].classification.status === 'peligro');

// Gap 3: recepción 0..3 usadas/hueco → se consulta hasta la 6 (4,5,6 vírgenes) → 7, redondeado a lotes de 3 = 9
// cambio: 0 usada, 1..3 vírgenes → lote 0..2 y lote 3..5 = 6
check('gap limit: 9 en recepción + 6 en cambio = 15 consultadas', report.scanned === 15, String(report.scanned), '15');
check('sin-uso = consultadas − usadas', report.summary['sin-uso'].count === 11, String(report.summary['sin-uso'].count));
check('sats en peligro = 20 000', report.summary['peligro'].sats === 20_000);
check('reintentó tras el 429', throttled && seen.filter(u => u.endsWith(`/scripthash/${r00.scripthash}`)).length === 2);
check('quita la barra final del servidor', seen.every(u => u.startsWith('https://example.invalid/api/scripthash/')));
check('nunca pide /txs de una dirección cuya clave no está en la cadena',
  !seen.some(u => u.endsWith(`${r01.scripthash}/txs`) || u.endsWith(`${r03.scripthash}/txs`)));

const json = reportToJson(report);
const csv = reportToCsv(report);
check('la exportación NO contiene la xpub', !json.includes(ZPUB) && !csv.includes(ZPUB));
check('CSV: cabecera + 4 filas', csv.split('\n').length === 5, String(csv.split('\n').length));

// Cancelación
const ctrl = new AbortController();
ctrl.abort();
const cancelled = await runQuantumAudit(input, 'mainnet', mock, { server: 'x', types: ['p2wpkh'], gapLimit: 3, signal: ctrl.signal });
check('cancelado: devuelve informe parcial marcado', cancelled.aborted && cancelled.scanned === 0);

// ─── Servidor propio ───
check('sin /api en la raíz → sugiere /api',
  missingApiSuffix('http://umbrel.local:3006') === 'http://umbrel.local:3006/api' &&
  missingApiSuffix('http://umbrel.local:3006/') === 'http://umbrel.local:3006/api');
check('raíz de signet/testnet4 → sugiere …/api', missingApiSuffix('http://nodo:3006/signet') === 'http://nodo:3006/signet/api');
check('con /api o con otra ruta → no sugiere nada',
  missingApiSuffix('http://umbrel.local:3006/api') === null && missingApiSuffix('https://x.org/esplora') === null &&
  missingApiSuffix('no es url') === null);

for (const h of ['http://umbrel.local:3006/api', 'http://192.168.1.50/api', 'http://10.0.0.2', 'http://172.20.1.1',
  'http://localhost:3006', 'http://127.0.0.1', 'http://umbrel:3006', 'http://[::1]:3006', 'http://[fd00::1]', 'http://100.101.1.2'])
  check(`red local: ${h}`, isLocalNetworkHost(h));
for (const h of ['https://mempool.space/api', 'http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api',
  'http://172.32.0.1', 'http://8.8.8.8', 'no es url'])
  check(`no local: ${h}`, !isLocalNetworkHost(h));

const htmlMock: Transport = {
  kind: 'direct', label: 'html',
  async get() { return { status: 200, body: '<!DOCTYPE html><html><body>mempool</body></html>' }; },
};
try {
  await runQuantumAudit(input, 'mainnet', htmlMock, { server: 'http://umbrel.local:3006', types: ['p2wpkh'], gapLimit: 1 });
  check('HTML en vez de JSON → error claro', false, 'no lanzó');
} catch (e) {
  const msg = (e as Error).message;
  check('HTML en vez de JSON → error que sugiere /api', msg.includes('HTML') && msg.includes('http://umbrel.local:3006/api'), msg);
}

if (failed) {
  console.log('\n✗ Hay fallos');
  process.exit(1);
}
console.log('\n✓ Todo OK');
