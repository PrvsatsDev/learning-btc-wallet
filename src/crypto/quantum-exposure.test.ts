/**
 * Test del auditor de exposición cuántica (parte pura, sin red).
 *
 * 1. Direcciones contra los vectores OFICIALES de BIP44/49/84/86 (mnemónico
 *    "abandon … about"): derivando desde la xpub/ypub/zpub de cuenta, sin seed.
 * 2. El scripthash del P2PK del bloque génesis, comprobado contra mempool.space.
 * 3. Clasificación y localización de la clave dentro de tx sintéticas.
 *
 *   npx rolldown src/crypto/quantum-exposure.test.ts --format esm -o /tmp/t.mjs && node /tmp/t.mjs
 */

import {
  classify,
  defaultThreshold,
  deriveAt,
  deriveScript,
  esploraScripthash,
  findExposure,
  parseAuditInput,
  parsePushes,
  type TxLike,
  type TxoStats,
} from './quantum-exposure';
import { derivePath, deriveChildPublic, masterKeyFromSeed, mnemonicToSeed, serializeXpub } from './hdwallet';
import { p2wshMultisigAddress } from './descriptor';
import { compressPublicKey } from './secp256k1';
import { hexToBytes } from './ecdsa';

let failed = false;
function check(name: string, cond: boolean, got?: string, want?: string) {
  console.log(`${cond ? '✓' : '✗'} ${name}`);
  if (!cond) {
    failed = true;
    if (got !== undefined) console.log(`    got:  ${got}`);
    if (want !== undefined) console.log(`    want: ${want}`);
  }
}
function throws(name: string, fn: () => unknown, msgPart: string) {
  try {
    fn();
    check(name, false, 'no lanzó error', msgPart);
  } catch (e) {
    const msg = (e as Error).message;
    check(name, msg.includes(msgPart), msg, `…${msgPart}…`);
  }
}

// ─── 1. Vectores de los BIPs ────────────────────────────────

const cases = [
  { bip: 'BIP84', key: 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
    type: 'p2wpkh' as const, chain: 0, index: 0, want: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu' },
  { bip: 'BIP84', key: 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
    type: 'p2wpkh' as const, chain: 1, index: 0, want: 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el' },
  { bip: 'BIP49', key: 'ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP',
    type: 'p2sh-p2wpkh' as const, chain: 0, index: 0, want: '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf' },
  { bip: 'BIP86', key: 'xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ',
    type: 'p2tr' as const, chain: 0, index: 0, want: 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr' },
  { bip: 'BIP44', key: 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj',
    type: 'p2pkh' as const, chain: 0, index: 0, want: '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA' },
];

for (const c of cases) {
  const input = parseAuditInput(c.key);
  const source = input.chains.find(s => s.chain === c.chain)!;
  const d = deriveAt(source, c.index, c.type, input.mainnet);
  check(`${c.bip} ${c.type} …/${c.chain}/${c.index} desde ${input.prefix}`, d.address === c.want, d.address ?? 'null', c.want);
}

// Las xpub de cuenta del vector salen de la misma seed (cruce con la derivación privada)
const master = masterKeyFromSeed(mnemonicToSeed('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'.split(' ')));
const acct86 = serializeXpub(derivePath(master, "m/86'/0'/0'").node, true);
check('la xpub BIP86 del vector sale de la seed abandon…about', acct86 === cases[3].key, acct86, cases[3].key);

// Pistas de tipo según el prefijo
check('zpub sugiere solo P2WPKH', parseAuditInput(cases[0].key).types.join() === 'p2wpkh');
check('ypub sugiere solo P2SH-P2WPKH', parseAuditInput(cases[2].key).types.join() === 'p2sh-p2wpkh');
check('xpub sola sugiere los 5 tipos de una clave (es ambigua)', parseAuditInput(cases[3].key).types.length === 5);

// ─── Descriptores ───────────────────────────────────────────

const desc = parseAuditInput(`tr([73c5da0a/86h/0h/0h]${cases[3].key}/<0;1>/*)`);
check('descriptor tr multipath: tipo fijado P2TR', desc.typeFixed && desc.types.join() === 'p2tr');
check('descriptor multipath: dos cadenas (0 y 1)', desc.chains.map(c => c.chain).join() === '0,1');
const dd = deriveAt(desc.chains[0], 0, 'p2tr', desc.mainnet);
check('descriptor: ruta con origen', dd.path === "m/86'/0'/0'/0/0", dd.path, "m/86'/0'/0'/0/0");
check('descriptor: misma dirección que el vector BIP86', dd.address === cases[3].want, dd.address ?? '', cases[3].want);

const descChange = parseAuditInput(`wpkh(${cases[0].key}/1/*)`);
check('descriptor /1/*: solo la cadena de cambio',
  descChange.chains.length === 1 && descChange.chains[0].chain === 1 &&
  deriveAt(descChange.chains[0], 0, 'p2wpkh', true).address === cases[1].want);

throws('rechaza xprv', () => parseAuditInput('xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi'), 'clave PRIVADA');
throws('rechaza checksum roto', () => parseAuditInput(cases[0].key.slice(0, -1) + 't'), 'Checksum');
throws('rechaza tr() con árbol', () => parseAuditInput(`tr(${cases[3].key}/0/*,pk(${cases[3].key}/1/*))`), 'árbol');

// ─── 2. scripthash (formato Esplora) ────────────────────────

const genesisSpk = '4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac';
const gh = esploraScripthash(genesisSpk);
check('scripthash del P2PK génesis (orden natural, el que acepta mempool.space)',
  gh === '3318537dfb3135df9f3d950dbdf8a7ae68dd7c7dfef61ed17963ff80f3850474', gh);

// Estructura de los scriptPubKey
const pub = deriveAt(parseAuditInput(cases[0].key).chains[0], 0, 'p2wpkh', true);
const p2pk = deriveScript(parseAuditInput(cases[0].key).chains[0].nodes[0].publicKey, 'p2pk', true);
check('P2PK = 21 <33 bytes> ac, sin dirección', /^21(02|03)[0-9a-f]{64}ac$/.test(p2pk.scriptPubKey) && p2pk.address === null, p2pk.scriptPubKey);
check('P2WPKH = 0014 <20 bytes>', /^0014[0-9a-f]{40}$/.test(pub.scriptPubKey), pub.scriptPubKey);
const tr = deriveAt(parseAuditInput(cases[3].key).chains[0], 0, 'p2tr', true);
check('P2TR: la clave expuesta es la output key Q (no la interna)', tr.scriptPubKey === `5120${tr.exposedKey}` && tr.exposedKey !== tr.publicKey.slice(2));

// ─── 3. Clasificación ───────────────────────────────────────

const zero: TxoStats = { funded_txo_count: 0, funded_txo_sum: 0, spent_txo_count: 0, spent_txo_sum: 0, tx_count: 0 };
const st = (f: number, fs: number, s: number, ss: number, t: number): TxoStats =>
  ({ funded_txo_count: f, funded_txo_sum: fs, spent_txo_count: s, spent_txo_sum: ss, tx_count: t });

check('nunca usada → sin-uso', classify('p2wpkh', zero, zero).status === 'sin-uso');
check('P2WPKH recibida 1 vez, sin gastar → limpia', classify('p2wpkh', st(1, 5000, 0, 0, 1), zero).status === 'limpia');
check('P2WPKH recibida 2 veces, sin gastar → reutilizada-saldo', classify('p2wpkh', st(2, 9000, 0, 0, 2), zero).status === 'reutilizada-saldo');
check('P2WPKH gastó 1 de 2 y le queda saldo → peligro', classify('p2wpkh', st(2, 9000, 1, 5000, 3), zero).status === 'peligro');
check('P2WPKH vaciada → expuesta-vacia', classify('p2wpkh', st(1, 5000, 1, 5000, 2), zero).status === 'expuesta-vacia');
check('P2TR con saldo (recibida una vez) → peligro', classify('p2tr', st(1, 5000, 0, 0, 1), zero).status === 'peligro');
check('P2PK con saldo → peligro', classify('p2pk', st(19, 5001036288, 0, 0, 19), zero).status === 'peligro');
check('gasto aún en MEMPOOL ya expone la clave',
  classify('p2wpkh', st(2, 9000, 0, 0, 2), st(0, 0, 1, 5000, 1)).keyOnChain &&
  classify('p2wpkh', st(2, 9000, 0, 0, 2), st(0, 0, 1, 5000, 1)).status === 'peligro');

// ─── 4. Localizar la clave en tx sintéticas ─────────────────

const fakeSig = '30440220' + '11'.repeat(32) + '0220' + '22'.repeat(32) + '01';
check('parsePushes: scriptSig <sig> <pub>',
  parsePushes(`47${fakeSig}21${pub.publicKey}`).join() === `${fakeSig},${pub.publicKey}`);

const other = '0014' + 'ab'.repeat(20);
const txs: TxLike[] = [
  // la más reciente (gasto) en mempool, después la confirmada de gasto, y la de recepción
  { txid: 'c'.repeat(64), status: { confirmed: false },
    vin: [{ scriptsig: '', witness: [fakeSig, pub.publicKey], prevout: { scriptpubkey: pub.scriptPubKey } }], vout: [{ scriptpubkey: other }] },
  { txid: 'b'.repeat(64), status: { confirmed: true, block_height: 900_100 },
    vin: [
      { scriptsig: '', witness: [fakeSig, '02' + 'cd'.repeat(32)], prevout: { scriptpubkey: other } },
      { scriptsig: '', witness: [fakeSig, pub.publicKey], prevout: { scriptpubkey: pub.scriptPubKey } },
    ], vout: [{ scriptpubkey: other }] },
  { txid: 'a'.repeat(64), status: { confirmed: true, block_height: 900_000 },
    vin: [{ scriptsig: '', witness: [], prevout: { scriptpubkey: other } }], vout: [{ scriptpubkey: other }, { scriptpubkey: pub.scriptPubKey }] },
];
const ev = findExposure(txs, pub);
check('P2WPKH: encuentra el gasto confirmado más antiguo (input 1, witness[1])',
  ev?.txid === 'b'.repeat(64) && ev.kind === 'input' && ev.index === 1 && ev.field === 'witness[1]', JSON.stringify(ev));
check('P2WPKH: la clave del witness coincide con la derivada', ev?.matches === true);
check('P2WPKH: solo recibir NO expone', findExposure([txs[2]], pub) === null);

const trTx: TxLike[] = [{ txid: 'd'.repeat(64), status: { confirmed: true, block_height: 1 },
  vin: [{ scriptsig: '', witness: [], prevout: null }], vout: [{ scriptpubkey: other }, { scriptpubkey: tr.scriptPubKey }] }];
const evTr = findExposure(trTx, tr);
check('P2TR: expuesta en el OUTPUT 1 al recibir, y Q coincide',
  evTr?.kind === 'output' && evTr.index === 1 && evTr.matches === true, JSON.stringify(evTr));

const pkh = deriveAt(parseAuditInput(cases[4].key).chains[0], 0, 'p2pkh', true);
const evPkh = findExposure([{ txid: 'e'.repeat(64), status: { confirmed: true, block_height: 5 },
  vin: [{ scriptsig: `47${fakeSig}21${pkh.publicKey}`, prevout: { scriptpubkey: pkh.scriptPubKey } }], vout: [] }], pkh);
check('P2PKH: la clave sale del scriptSig y coincide', evPkh?.field === 'scriptSig' && evPkh.matches === true, JSON.stringify(evPkh));

// ─── 5. Multisig (Electrum, 2FA, descriptores) ──────────────

// Tres cosignatarios de prueba (cuentas distintas de la seed pública abandon…about)
const cosigners = ["m/48'/0'/0'/0'", "m/48'/0'/1'/0'", "m/48'/0'/2'/0'"].map(p => derivePath(master, p).node);
const [xA, xB, xC] = cosigners.map(n => serializeXpub(n, true));

const ms = parseAuditInput(`${xA}\n${xB}\n${xC}`);
check('3 xpubs → multisig 2-de-3 ordenado (lo de Electrum)',
  ms.multisig?.m === 2 && ms.multisig.n === 3 && ms.multisig.sorted && !ms.multisig.thresholdFixed);
check('3 xpubs → sugiere los 3 tipos multisig', ms.types.join() === 'p2sh-multi,p2sh-p2wsh-multi,p2wsh-multi', ms.types.join());
check('umbral por defecto: 2-de-3, 2-de-2, 3-de-5', defaultThreshold(3) === 2 && defaultThreshold(2) === 2 && defaultThreshold(5) === 3);

// P2WSH: cruce con la implementación de la Fase 4 (descriptor.ts), que monta el
// multisig desde las claves ya derivadas por su cuenta
const pubsAt = (chain: number, i: number) =>
  cosigners.map(n => hexToBytes(compressPublicKey(deriveChildPublic(deriveChildPublic(n, chain), i).publicKey)));
for (const [chain, i] of [[0, 0], [0, 7], [1, 3]]) {
  const want = p2wshMultisigAddress(pubsAt(chain, i), 2, true).address;
  const got = deriveAt(ms.chains[chain], i, 'p2wsh-multi', true);
  check(`P2WSH 2-de-3 …/${chain}/${i} igual que descriptor.ts`, got.address === want, got.address ?? '', want);
  check(`P2WSH …/${chain}/${i}: la ruta no arrastra el ×3`, got.path === `…/${chain}/${i}`, got.path);
}

const msP2sh = deriveAt(ms.chains[0], 0, 'p2sh-multi', true);
const msNested = deriveAt(ms.chains[0], 0, 'p2sh-p2wsh-multi', true);
const msWsh = deriveAt(ms.chains[0], 0, 'p2wsh-multi', true);
check('P2SH multisig: dirección 3…, spk a914…87', /^3/.test(msP2sh.address ?? '') && /^a914[0-9a-f]{40}87$/.test(msP2sh.scriptPubKey), msP2sh.address ?? '');
check('P2SH-P2WSH multisig: dirección 3… distinta de la P2SH', /^3/.test(msNested.address ?? '') && msNested.address !== msP2sh.address);
check('P2WSH multisig: bc1q de 62 caracteres', /^bc1q[02-9ac-hj-np-z]{58}$/.test(msWsh.address ?? ''), msWsh.address ?? '');
check('los tres tipos publican el MISMO script (52 <3 claves> 53 ae)',
  msP2sh.exposedKey === msWsh.exposedKey && msNested.exposedKey === msWsh.exposedKey &&
  /^52(21(02|03)[0-9a-f]{64}){3}53ae$/.test(msWsh.exposedKey), msWsh.exposedKey);
check('claves ordenadas (BIP67) dentro del script',
  msWsh.publicKeys!.join() === [...msWsh.publicKeys!].sort().join() && msWsh.publicKeys!.length === 3);

const shuffled = parseAuditInput(`${xC}, ${xA}, ${xB}`);
check('sortedmulti: el orden de las xpubs no cambia la dirección',
  deriveAt(shuffled.chains[0], 0, 'p2sh-multi', true).address === msP2sh.address);
const ms1of3 = parseAuditInput(`${xA} ${xB} ${xC}`, { threshold: 1 });
check('cambiar el umbral cambia la dirección', deriveAt(ms1of3.chains[0], 0, 'p2sh-multi', true).address !== msP2sh.address);

// Descriptores multisig
const dSorted = parseAuditInput(`sh(sortedmulti(2,[73c5da0a/48h/0h/2h/0h]${xC}/<0;1>/*,${xA}/<0;1>/*,${xB}/<0;1>/*))`);
check('descriptor sh(sortedmulti): tipo y umbral fijados',
  dSorted.typeFixed && dSorted.types.join() === 'p2sh-multi' && dSorted.multisig?.thresholdFixed === true && dSorted.chains.length === 2);
check('descriptor sh(sortedmulti) = las 3 xpubs sueltas',
  deriveAt(dSorted.chains[0], 0, 'p2sh-multi', true).address === msP2sh.address);
const dWsh = parseAuditInput(`wsh(sortedmulti(2,${xA}/0/*,${xB}/0/*,${xC}/0/*))#abcdefgh`);
check('descriptor wsh(sortedmulti) /0/*: una cadena, misma dirección',
  dWsh.chains.length === 1 && deriveAt(dWsh.chains[0], 7, 'p2wsh-multi', true).address === deriveAt(ms.chains[0], 7, 'p2wsh-multi', true).address);
const dNested = parseAuditInput(`sh(wsh(sortedmulti(2,${xA}/<0;1>/*,${xB}/<0;1>/*,${xC}/<0;1>/*)))`);
check('descriptor sh(wsh(sortedmulti)) → P2SH-P2WSH',
  dNested.types.join() === 'p2sh-p2wsh-multi' && deriveAt(dNested.chains[0], 0, 'p2sh-p2wsh-multi', true).address === msNested.address);
const dUnsorted = parseAuditInput(`wsh(multi(2,${xC}/<0;1>/*,${xA}/<0;1>/*,${xB}/<0;1>/*))`);
const unsorted = deriveAt(dUnsorted.chains[0], 0, 'p2wsh-multi', true);
const wantUnsorted = p2wshMultisigAddress([2, 0, 1].map(k => pubsAt(0, 0)[k]), 2, true);
check('multi() SIN ordenar respeta el orden del descriptor',
  !dUnsorted.multisig!.sorted && unsorted.exposedKey === `52${[2, 0, 1].map(k => '21' + Array.from(pubsAt(0, 0)[k]).map(b => b.toString(16).padStart(2, '0')).join('')).join('')}53ae`
  && unsorted.address !== msWsh.address, unsorted.exposedKey, wantUnsorted.witnessScriptHex);

throws('multisig: umbral mayor que n', () => parseAuditInput(`${xA} ${xB} ${xC}`, { threshold: 4 }), 'entre 1 y 3');
throws('multisig: xpub repetida', () => parseAuditInput(`${xA} ${xB} ${xA}`), 'repetida');
throws('multisig: una xprv entre las claves', () => parseAuditInput(`${xA}\nxprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi`), 'clave PRIVADA');
throws('multisig: mezcla mainnet/testnet', () => parseAuditInput(`${xA} ${serializeXpub(cosigners[1], false)}`), 'misma red');
throws('una clave sola no da direcciones multisig', () => deriveAt(parseAuditInput(xA).chains[0], 0, 'p2sh-multi', true), 'cosignatarios');
throws('varias claves no dan direcciones de una firma', () => deriveAt(ms.chains[0], 0, 'p2wpkh', true), 'solo hay direcciones multisig');

// Localizar el script en un gasto: P2SH (scriptSig) y P2WSH (witness)
const redeemLen = (msP2sh.exposedKey.length / 2).toString(16);
const evMs = findExposure([{ txid: 'f'.repeat(64), status: { confirmed: true, block_height: 7 },
  vin: [{ scriptsig: `0047${fakeSig}47${fakeSig}4c${redeemLen}${msP2sh.exposedKey}`, prevout: { scriptpubkey: msP2sh.scriptPubKey } }], vout: [] }], msP2sh);
check('P2SH multisig: el redeemScript sale del scriptSig (PUSHDATA1) y coincide',
  evMs?.field === 'scriptSig (redeemScript)' && evMs.matches === true, JSON.stringify(evMs));
const evWsh = findExposure([{ txid: '9'.repeat(64), status: { confirmed: true, block_height: 8 },
  vin: [{ scriptsig: '', witness: ['', fakeSig, fakeSig, msWsh.exposedKey], prevout: { scriptpubkey: msWsh.scriptPubKey } }], vout: [] }], msWsh);
check('P2WSH multisig: el witnessScript es el último del witness y coincide',
  evWsh?.field === 'witness (witnessScript)' && evWsh.matches === true, JSON.stringify(evWsh));
check('multisig expone al GASTAR: recibida y gastada con saldo → peligro',
  classify('p2sh-multi', st(2, 9000, 1, 5000, 3), zero).status === 'peligro' &&
  classify('p2sh-multi', st(1, 5000, 0, 0, 1), zero).status === 'limpia');

if (failed) {
  console.log('\n✗ Hay fallos');
  process.exit(1);
}
console.log('\n✓ Todo OK');
