/**
 * Smoke test de BIP48 + serialización xpub (paso 3 de multisig).
 *
 * La serialización xpub se verifica contra los VECTORES OFICIALES de BIP32
 * (test vector 1, seed 000102030405060708090a0b0c0d0e0f):
 *   https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
 *
 * Sin framework: console.log + process.exit(1). Ejecutar bundleando con esbuild.
 */

import {
  masterKeyFromSeed,
  derivePath,
  serializeXpub,
  fingerprint,
  getMultisigDerivationPath,
  deriveMultisigKey,
  getAddress,
  getDerivationPath,
  mnemonicToSeed,
} from './hdwallet';
import { addressP2PKH } from './script';
import { addressFor } from './bip32-tree';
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

function hexToBytes(hex: string): Uint8Array {
  const b = new Uint8Array(hex.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  return b;
}

// ─── Vectores oficiales BIP32 (test vector 1) ───────────────
const seed = hexToBytes('000102030405060708090a0b0c0d0e0f');
const master = masterKeyFromSeed(seed);

const XPUB_M =
  'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
const XPUB_M_0H =
  'xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw';

const gotMaster = serializeXpub(master, true);
check('xpub master coincide con BIP32 vector 1', gotMaster === XPUB_M, gotMaster, XPUB_M);

check('fingerprint del master = 3442193e', fingerprint(master) === '3442193e', fingerprint(master), '3442193e');

const { node: m0h } = derivePath(master, "m/0'");
const gotM0h = serializeXpub(m0h, true);
check("xpub m/0' coincide con BIP32 vector 1", gotM0h === XPUB_M_0H, gotM0h, XPUB_M_0H);

// ─── BIP48: rutas ───────────────────────────────────────────
check("ruta P2WSH = m/48'/0'/0'/2'",
  getMultisigDerivationPath('p2wsh') === "m/48'/0'/0'/2'", getMultisigDerivationPath('p2wsh'));
check("ruta P2SH-P2WSH = m/48'/0'/0'/1'",
  getMultisigDerivationPath('p2sh-p2wsh') === "m/48'/0'/0'/1'", getMultisigDerivationPath('p2sh-p2wsh'));
check("ruta Taproot = m/48'/0'/1'/3' (account=1)",
  getMultisigDerivationPath('p2tr', 1) === "m/48'/0'/1'/3'", getMultisigDerivationPath('p2tr', 1));

// ─── deriveMultisigKey: expresión de clave para descriptor ──
const k = deriveMultisigKey(master, 'p2wsh', 0, 0, true);
check('deriveMultisigKey: fingerprint = master', k.fingerprint === '3442193e', k.fingerprint);
check('deriveMultisigKey: path correcto', k.path === "m/48'/0'/0'/2'", k.path);
check('deriveMultisigKey: keyExpression con origen [3442193e/48h/0h/0h/2h]',
  k.keyExpression.startsWith('[3442193e/48h/0h/0h/2h]xpub'), k.keyExpression);
check('deriveMultisigKey: la xpub del origen es la del nodo derivado',
  k.keyExpression === `[3442193e/48h/0h/0h/2h]${k.xpub}`);

// La xpub de la cuenta debe ser válida y distinta del master.
check('deriveMultisigKey: xpub != master', k.xpub !== gotMaster);
check('deriveMultisigKey: xpub empieza por "xpub"', k.xpub.startsWith('xpub'));

// tpub (testnet) para la misma cuenta
const kTest = deriveMultisigKey(master, 'p2wsh', 0, 0, false);
check('deriveMultisigKey testnet: xpub empieza por "tpub"', kTest.xpub.startsWith('tpub'), kTest.xpub.slice(0, 8));

// ─── getAddress: vectores oficiales BIP44 / BIP84 / BIP86 ───
// Mnemónico de los BIPs: "abandon ×11 about", sin passphrase.
const abandon = masterKeyFromSeed(mnemonicToSeed('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'.split(' ')));
const addrVectors: [44 | 84 | 86, boolean, number, string][] = [
  [44, false, 0, '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA'],
  [44, false, 1, '1Ak8PffB2meyfYnbXZR9EGfLfFZVpzJvQP'],
  [84, false, 0, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'],
  [86, false, 0, 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'],
  [86, false, 1, 'bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh'],
  [86, true, 0, 'bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7'],
];
for (const [purpose, change, i, want] of addrVectors) {
  const { node } = derivePath(abandon, getDerivationPath(purpose, 0, change, i));
  const got = getAddress(node, purpose);
  check(`getAddress BIP${purpose} m/${purpose}'/0'/0'/${change ? 1 : 0}/${i}`, got === want, got, want);
}
// Cambio BIP44 y cruce con la implementación independiente del árbol BIP32
for (const purpose of [44, 84, 86] as const) {
  const { node } = derivePath(abandon, getDerivationPath(purpose, 0, true, 3));
  check(`getAddress = addressFor (árbol BIP32) en BIP${purpose} cambio/3`, getAddress(node, purpose) === addressFor(node, purpose, true));
}
const { node: n44t } = derivePath(abandon, getDerivationPath(44, 0, false, 0, 1));
check('getAddress BIP44 testnet empieza por m/n', /^[mn]/.test(getAddress(n44t, 44, false)), getAddress(n44t, 44, false));
check('addressP2PKH: Base58Check, no hex', addressP2PKH(hexToBytes('751e76e8199196d454941c45d1b3a323f1433bd6')) === '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH');

console.log(failed ? '\nRESULTADO: FALLOS ✗' : '\nRESULTADO: TODO OK ✓');
if (failed) process.exit(1);
