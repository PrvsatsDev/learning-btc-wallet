/**
 * Tests de la guía "Direcciones y exposición".
 *
 * - Pipeline contra los vectores oficiales de BIP84 (mnemónico abandon…about)
 * - xpub + privada hija (no hardened) → privada de la cuenta, comprobada contra la real
 * - Ciclo de vida: qué monedas quedan con la pública a la vista
 * - Coin control: vbytes P2WPKH, cambio, polvo, avoidpartialspends
 *
 * Sin framework: console.log + process.exit(1). Ejecutar: npx tsx src/crypto/address-exposure.test.ts
 */

import {
  DEMO_MNEMONIC, accountContext, buildKeyPipeline, deriveLeaf, recoverParentPrivateKey,
  hex64, blastRadius, BLAST_TREE, txVsize, simulateSpend, replayLife, LIFE_SCENARIOS,
  type WalletCoin, demoCosigners, multisigAddressAt,
} from './address-exposure';
import { deriveMultisigScript } from './quantum-exposure';
import { getPublicKey } from './secp256k1';
import { deriveChild } from './hdwallet';
import { base58Decode } from './base58';
import { bytesToHex } from './hmac';

let failed = false;
function check(name: string, cond: boolean, got?: unknown, want?: unknown) {
  console.log(`${cond ? '✓' : '✗'} ${name}`);
  if (!cond) {
    failed = true;
    if (got !== undefined) console.log(`    got:  ${String(got)}`);
    if (want !== undefined) console.log(`    want: ${String(want)}`);
  }
}

// ─── 1. Pipeline (vectores BIP84) ───────────────────────────
const ctx = accountContext(DEMO_MNEMONIC.split(' '));
const p00 = buildKeyPipeline(ctx, 0, 0);
check('BIP84 m/84\'/0\'/0\'/0/0 pública', p00.leaf.publicKeyHex ===
  '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c', p00.leaf.publicKeyHex);
check('BIP84 m/84\'/0\'/0\'/0/0 dirección', p00.address === 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', p00.address);
check('scriptPubKey = 0014 + hash160', p00.scriptPubKey === '0014' + p00.hash160 && p00.hash160.length === 40);
check('BIP84 /0/1', buildKeyPipeline(ctx, 0, 1).address === 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g');
check('BIP84 /1/0 (cambio)', buildKeyPipeline(ctx, 1, 0).address === 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el');

// La xpub de la cuenta es la misma clave que la zpub oficial (solo cambia el prefijo de versión)
const zpub = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
check('xpub de cuenta = zpub BIP84 (bytes 4..78)',
  bytesToHex(base58Decode(p00.account.xpub).slice(4, 78)) === bytesToHex(base58Decode(zpub).slice(4, 78)));

// ─── 2. xpub + privada hija → privada de la cuenta ─────────
const chain0 = ctx.account; // padre de /0 es la cuenta
const child = deriveLeaf(ctx.account, 0, 0);
// Paso 1: de la hoja /0/0 al nodo /0 (la xpub de la cuenta da su pública y chain code)
const recv = deriveChild(ctx.account, 0, false);
const r1 = recoverParentPrivateKey(recv.publicKey, recv.chainCode, child.privateKey, 0, getPublicKey);
check('k(/0) = k(/0/0) − IL', r1.recoveredPrivateKeyHex === hex64(recv.privateKey) && r1.recoveredPublicMatches);
const r2 = recoverParentPrivateKey(chain0.publicKey, chain0.chainCode, BigInt('0x' + r1.recoveredPrivateKeyHex), 0, getPublicKey);
check('k(cuenta) = k(/0) − IL → coincide con la privada real de la cuenta',
  r2.recoveredPrivateKeyHex === hex64(ctx.account.privateKey) && r2.recoveredPublicMatches);
let threw = false;
try { recoverParentPrivateKey(chain0.publicKey, chain0.chainCode, 1n, 0x80000000, getPublicKey); } catch { threw = true; }
check('con un índice hardened se niega', threw);

// Árbol de daños
const fates = (s: Parameters<typeof blastRadius>[0], a: Parameters<typeof blastRadius>[1]) => blastRadius(s, a);
check('child-key: solo cae /0/0', Object.entries(fates('child-key', 'classic')).filter(([, f]) => f === 'lost').map(([k]) => k).join() === 'a0/0/0');
check('xpub clásico: cuenta 0 vigilada, nada perdido',
  Object.values(fates('xpub', 'classic')).every(f => f !== 'lost') && fates('xpub', 'classic')['a0/1/1'] === 'watched');
check('xpub cuántico: cuenta 0 perdida, cuenta 1 y m a salvo',
  fates('xpub', 'quantum')['a0'] === 'lost' && fates('xpub', 'quantum')['a1/0/0'] === 'safe' && fates('xpub', 'quantum')['m'] === 'safe');
check('xpub+hija: la hardened protege la cuenta 1', fates('xpub-child', 'classic')['a1'] === 'safe' && fates('xpub-child', 'classic')['a0/0/2'] === 'lost');
check('semilla: todo perdido', BLAST_TREE.every(n => fates('seed', 'classic')[n.id] === 'lost'));

// ─── 3. Ciclo de vida ───────────────────────────────────────
const [good, reuse, partial] = LIFE_SCENARIOS;
const g = replayLife(good.actions, good.actions.length - 1);
check('uso correcto: 0 sats expuestos, cambio protegido', g.exposedSats === 0 && g.hiddenSats === 50_000 - 30_000 - 1_100);
check('reutilizar: antes de volver a recibir, 0 expuesto', replayLife(reuse.actions, 1).exposedSats === 0);
check('reutilizar: el UTXO nuevo en A nace expuesto', replayLife(reuse.actions, 2).exposedSats === 80_000);
check('parcial: antes de gastar, nada expuesto (solo hash)', replayLife(partial.actions, 2).exposedSats === 0);
const pEnd = replayLife(partial.actions, 3);
check('parcial: la moneda 3 queda expuesta', pEnd.exposedSats === 10_000 && pEnd.coins.find(c => c.id === 'u3')!.exposed);
check('parcial: cambio = 20.000 − 15.000 − 1.050', pEnd.coins.find(c => c.id === 'c1')!.amount === 3_950);

// ─── 4. Coin control ────────────────────────────────────────
check('vsize 1-in 2-out P2WPKH = 141 vB', txVsize(1, 2) === 141, txVsize(1, 2));
check('vsize 2-in 2-out P2WPKH = 209 vB', txVsize(2, 2) === 209, txVsize(2, 2));

const wallet: WalletCoin[] = [
  { id: 'a1', address: 'A', amount: 10_000 },
  { id: 'a2', address: 'A', amount: 10_000 },
  { id: 'a3', address: 'A', amount: 10_000 },
  { id: 'b1', address: 'B', amount: 25_000 },
];
const base = { coins: wallet, frozen: [] as string[], amount: 15_000, feeRate: 5, avoidPartialSpends: false };

const s1 = simulateSpend({ ...base, selected: ['a1', 'a2'] });
check('2×10k → 15k: fee 1045, cambio 3955', s1.ok && s1.fee === 1045 && s1.change === 3955, `${s1.fee}/${s1.change}`);
check('2×10k: a3 queda en A y EXPUESTA, b1 no',
  s1.remaining.find(c => c.id === 'a3')!.exposed && !s1.remaining.find(c => c.id === 'b1')!.exposed);
check('suma cuadra: in = pago + cambio + fee', s1.totalIn === 15_000 + s1.change + s1.fee);

const s2 = simulateSpend({ ...base, selected: ['a1'], avoidPartialSpends: true });
check('avoidpartialspends: añade a2 y a3', s2.autoAdded.join() === 'a2,a3' && s2.inputs.length === 3);
check('avoidpartialspends: nada queda expuesto', s2.remaining.every(c => !c.exposed));

const s3 = simulateSpend({ ...base, selected: ['a1'], frozen: ['a3'], avoidPartialSpends: true });
check('congelada: avoidpartialspends no la toca, pero queda expuesta',
  s3.autoAdded.join() === 'a2' && s3.remaining.find(c => c.id === 'a3')!.exposed && s3.remaining.find(c => c.id === 'a3')!.frozen);

const s4 = simulateSpend({ ...base, selected: ['a1'] });
check('1×10k no llega a 15k', !s4.ok && s4.error === 'insufficient' && s4.missing > 0);

const s5 = simulateSpend({ ...base, selected: ['a1', 'b1'], amount: 34_000 });
// 35.000 − 34.000 − 209·5 = −45 → sin cambio: 178 vB·5 = 890, sobran 110 → al minero
check('cambio por debajo del polvo → sin output de cambio, va a comisión',
  s5.ok && s5.change === 0 && s5.changeDroppedToFee === 110 && s5.fee === 1000, `${s5.change}/${s5.changeDroppedToFee}/${s5.fee}`);
check('mezclar A y B las enlaza', s5.linkedAddresses.length === 2);

check('sin selección → error', simulateSpend({ ...base, selected: [] }).error === 'no-selection');

// ─── 6. Multisig 2-de-3 ─────────────────────────────────────
const cos = demoCosigners();
const build = (pubs: Parameters<typeof deriveMultisigScript>[0]) => deriveMultisigScript(pubs, { m: 2, n: 3, sorted: true }, 'p2wsh-multi', true);
const ms0 = multisigAddressAt(cos, 0, build);
const ms1 = multisigAddressAt(cos, 1, build);
check('multisig: dirección P2WSH (bc1q, 62 caracteres)', ms0.address.startsWith('bc1q') && ms0.address.length === 62, ms0.address);
check('multisig: el witnessScript contiene las 3 públicas', ms0.pubs.length === 3 && ms0.pubs.every(p => ms0.witnessScript.includes(p.pub)));
check('multisig: witnessScript = OP_2 … OP_3 OP_CHECKMULTISIG', ms0.witnessScript.startsWith('52') && ms0.witnessScript.endsWith('53ae'));
check('multisig: claves en orden BIP67', ms0.pubs.map(p => p.pub).join() === [...ms0.pubs.map(p => p.pub)].sort().join());
check('multisig: /0/1 usa otras 3 públicas', ms1.pubs.every(p => !ms0.witnessScript.includes(p.pub)));

console.log(failed ? '\nRESULTADO: FALLOS ✗' : '\nRESULTADO: TODO OK ✓');
if (failed) process.exit(1);
