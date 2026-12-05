/**
 * Exposición cuántica: ¿qué monedas tienen su clave pública ya en la blockchain?
 *
 * El problema
 * ───────────
 * Toda la seguridad de una clave de Bitcoin descansa en el problema del logaritmo
 * discreto en secp256k1: con la pública P = d·G es inviable sacar d. Un ordenador
 * cuántico suficientemente grande, con el algoritmo de Shor, lo resolvería en
 * tiempo polinómico: pública → privada.
 *
 * Pero muchas direcciones NO publican la clave pública, solo un hash de ella
 * (HASH160 = RIPEMD-160(SHA-256(P))). Contra un hash, Shor no sirve; Grover solo
 * da una ventaja cuadrática, insuficiente. Así que la pregunta clave es:
 *
 *     ¿cuándo aparece la clave pública en la cadena?
 *
 *   P2PK          → AL RECIBIR. El output es literalmente `<P> OP_CHECKSIG`.
 *   P2TR          → AL RECIBIR. El output es `OP_1 <Q>`, con Q la clave
 *                   (ajustada con el tweak) que firma por key-path. Q ES una clave
 *                   pública: con su privada q se gasta, sin saber nada más.
 *   P2PKH         → AL GASTAR. La pública va en el scriptSig del input.
 *   P2SH-P2WPKH   → AL GASTAR. Va en el witness (witness[1]).
 *   P2WPKH        → AL GASTAR. Va en el witness (witness[1]).
 *   Multisig      → AL GASTAR, y TODAS a la vez: el input publica el script
 *   (P2SH / P2WSH)  completo `OP_m <P1> … <Pn> OP_n OP_CHECKMULTISIG`, con las n
 *                   claves, no solo las de quien firma. Es lo que hay debajo de
 *                   las carteras multisig de Electrum y de sus carteras 2FA
 *                   (TrustedCoin: un 2-de-3 con dos claves tuyas y una del servidor).
 *
 * Una dirección de hash que ya gastó y SIGUE con saldo (porque recibió más de
 * una vez) está tan expuesta como un P2PK: esa es la reutilización de
 * direcciones, y por eso este auditor la marca "en peligro".
 *
 * Este módulo es puro (sin red): deriva los scripts, clasifica y localiza la
 * clave dentro de transacciones ya descargadas. La red va en api/quantumScan.ts.
 */

import { deriveChildPublic, type HDNode } from './hdwallet';
import { base58Decode, base58CheckEncode } from './base58';
import { compressPublicKey, decompressPublicKey, type Point } from './secp256k1';
import { sha256 } from './sha256';
import { ripemd160Hex } from './ripemd160';
import { bigintToBytes, bytesToHex } from './hmac';
import { hexToBytes } from './ecdsa';
import { createP2PKH, createP2WPKH, createMultisig, addressP2WPKH, addressP2TR, addressP2WSH } from './script';
import { sortPubKeysBIP67 } from './descriptor';
import { tweakPublicKey } from './taproot';

// ─── Tipos de script ────────────────────────────────────────

export type ScriptType =
  | 'p2pk' | 'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh' | 'p2tr'      // una clave
  | 'p2sh-multi' | 'p2sh-p2wsh-multi' | 'p2wsh-multi';        // multisig m-de-n

export const SINGLE_SCRIPT_TYPES: ScriptType[] = ['p2wpkh', 'p2tr', 'p2sh-p2wpkh', 'p2pkh', 'p2pk'];
export const MULTISIG_SCRIPT_TYPES: ScriptType[] = ['p2sh-multi', 'p2sh-p2wsh-multi', 'p2wsh-multi'];
export const SCRIPT_TYPES: ScriptType[] = [...SINGLE_SCRIPT_TYPES, ...MULTISIG_SCRIPT_TYPES];

export function isMultisigType(t: ScriptType): boolean {
  return MULTISIG_SCRIPT_TYPES.includes(t);
}

export interface ScriptTypeInfo {
  label: string;
  bip: string;                         // BIP de la ruta estándar
  exposedWhen: 'recibir' | 'gastar';   // cuándo aparece la pública en la cadena
  where: string;                       // dónde se ve exactamente
}

export const SCRIPT_INFO: Record<ScriptType, ScriptTypeInfo> = {
  'p2pk':        { label: 'P2PK',        bip: '—',      exposedWhen: 'recibir', where: 'en el propio output: <P> OP_CHECKSIG' },
  'p2pkh':       { label: 'P2PKH',       bip: 'BIP44',  exposedWhen: 'gastar',  where: 'scriptSig del input: <firma> <P>' },
  'p2sh-p2wpkh': { label: 'P2SH-P2WPKH', bip: 'BIP49',  exposedWhen: 'gastar',  where: 'witness[1] del input' },
  'p2wpkh':      { label: 'P2WPKH',      bip: 'BIP84',  exposedWhen: 'gastar',  where: 'witness[1] del input' },
  'p2tr':        { label: 'P2TR',        bip: 'BIP86',  exposedWhen: 'recibir', where: 'en el propio output: OP_1 <Q>' },
  'p2sh-multi':       { label: 'P2SH multisig',       bip: 'BIP16',  exposedWhen: 'gastar', where: 'scriptSig: OP_0 <firmas> <redeemScript con las n claves>' },
  'p2sh-p2wsh-multi': { label: 'P2SH-P2WSH multisig', bip: 'BIP141', exposedWhen: 'gastar', where: 'último elemento del witness: witnessScript con las n claves' },
  'p2wsh-multi':      { label: 'P2WSH multisig',      bip: 'BIP141', exposedWhen: 'gastar', where: 'último elemento del witness: witnessScript con las n claves' },
};

// ─── Entrada: xpub / ypub / zpub / descriptor ───────────────

/**
 * Versiones de extended key (SLIP-0132). El prefijo solo es una PISTA del tipo de
 * script: la clave es la misma; ypub/zpub nacieron para que Electrum supiera qué
 * direcciones generar antes de que existieran los descriptores.
 */
interface KeyVersion {
  prefix: string;
  mainnet: boolean;
  isPrivate: boolean;
  hint: ScriptType[];        // tipos sugeridos si se usa sola
  multiHint: ScriptType[];   // tipos sugeridos si es un cosignatario de un multisig
}

const ALL_SINGLE = SINGLE_SCRIPT_TYPES;
const ALL_MULTI = MULTISIG_SCRIPT_TYPES;

const KEY_VERSIONS: Record<number, KeyVersion> = {
  0x0488b21e: { prefix: 'xpub', mainnet: true,  isPrivate: false, hint: ALL_SINGLE,      multiHint: ALL_MULTI },
  0x049d7cb2: { prefix: 'ypub', mainnet: true,  isPrivate: false, hint: ['p2sh-p2wpkh'], multiHint: ALL_MULTI },
  0x04b24746: { prefix: 'zpub', mainnet: true,  isPrivate: false, hint: ['p2wpkh'],      multiHint: ALL_MULTI },
  0x0295b43f: { prefix: 'Ypub', mainnet: true,  isPrivate: false, hint: [],              multiHint: ['p2sh-p2wsh-multi'] },
  0x02aa7ed3: { prefix: 'Zpub', mainnet: true,  isPrivate: false, hint: [],              multiHint: ['p2wsh-multi'] },
  0x043587cf: { prefix: 'tpub', mainnet: false, isPrivate: false, hint: ALL_SINGLE,      multiHint: ALL_MULTI },
  0x044a5262: { prefix: 'upub', mainnet: false, isPrivate: false, hint: ['p2sh-p2wpkh'], multiHint: ALL_MULTI },
  0x045f1cf6: { prefix: 'vpub', mainnet: false, isPrivate: false, hint: ['p2wpkh'],      multiHint: ALL_MULTI },
  0x024289ef: { prefix: 'Upub', mainnet: false, isPrivate: false, hint: [],              multiHint: ['p2sh-p2wsh-multi'] },
  0x02575483: { prefix: 'Vpub', mainnet: false, isPrivate: false, hint: [],              multiHint: ['p2wsh-multi'] },
  0x0488ade4: { prefix: 'xprv', mainnet: true,  isPrivate: true,  hint: [], multiHint: [] },
  0x049d7878: { prefix: 'yprv', mainnet: true,  isPrivate: true,  hint: [], multiHint: [] },
  0x04b2430c: { prefix: 'zprv', mainnet: true,  isPrivate: true,  hint: [], multiHint: [] },
  0x0295b005: { prefix: 'Yprv', mainnet: true,  isPrivate: true,  hint: [], multiHint: [] },
  0x02aa7a99: { prefix: 'Zprv', mainnet: true,  isPrivate: true,  hint: [], multiHint: [] },
  0x04358394: { prefix: 'tprv', mainnet: false, isPrivate: true,  hint: [], multiHint: [] },
  0x044a4e28: { prefix: 'uprv', mainnet: false, isPrivate: true,  hint: [], multiHint: [] },
  0x045f18bc: { prefix: 'vprv', mainnet: false, isPrivate: true,  hint: [], multiHint: [] },
  0x024285b5: { prefix: 'Uprv', mainnet: false, isPrivate: true,  hint: [], multiHint: [] },
  0x02575048: { prefix: 'Vprv', mainnet: false, isPrivate: true,  hint: [], multiHint: [] },
};

/**
 * Una cadena de direcciones a recorrer: los nodos padre de las direcciones …/i.
 * Una wallet de una clave tiene un solo nodo; un multisig, uno por cosignatario,
 * y cada dirección combina la clave i-ésima de TODOS ellos.
 */
export interface ChainSource {
  chain: number | null;   // 0 recepción, 1 cambio, null si el descriptor fija otra ruta
  nodes: HDNode[];
  pathPrefix: string;     // para mostrar: "m/84'/0'/0'/0" o "…/0"
  multisig?: MultisigPolicy;
}

export interface MultisigPolicy {
  m: number;          // firmas necesarias
  n: number;          // claves en total
  sorted: boolean;    // sortedmulti (BIP67, lo que hace Electrum) o multi (orden del descriptor)
}

export interface AuditInput {
  source: 'extended-key' | 'descriptor';
  prefix: string;               // xpub, zpub, tpub…
  mainnet: boolean;
  types: ScriptType[];          // tipos sugeridos (el usuario puede cambiarlos)
  typeFixed: boolean;           // un descriptor fija el tipo; una xpub no
  chains: ChainSource[];
  fingerprint?: string;         // del origen del descriptor, si lo trae
  multisig?: MultisigPolicy & { thresholdFixed: boolean };   // el descriptor fija m; varias xpubs no
}

const PRIVATE_KEY_ERROR =
  'Eso es una clave PRIVADA extendida. Este auditor solo necesita la pública (xpub/zpub…): ' +
  'nunca pegues claves privadas en una herramienta que se conecta a la red.';

function decodeExtendedKey(str: string): { node: HDNode; version: KeyVersion } {
  let data: Uint8Array;
  try {
    data = base58Decode(str);
  } catch {
    throw new Error('No es Base58 válido: revisa que la clave esté completa');
  }
  if (data.length !== 82) throw new Error('Longitud inválida: una extended key ocupa 78 bytes + 4 de checksum');

  const payload = data.slice(0, 78);
  const expected = hexToBytes(sha256(hexToBytes(sha256(payload).hash)).hash).slice(0, 4);
  if (!data.slice(78).every((b, i) => b === expected[i])) throw new Error('Checksum inválido: ¿falta o sobra algún carácter?');

  const v = data[0] * 0x1000000 + data[1] * 0x10000 + data[2] * 0x100 + data[3];
  const version = KEY_VERSIONS[v];
  if (!version) throw new Error(`Versión desconocida 0x${v.toString(16).padStart(8, '0')}`);
  if (version.isPrivate) throw new Error(PRIVATE_KEY_ERROR);
  if (data[45] !== 0x02 && data[45] !== 0x03) throw new Error('La clave pública no está comprimida (byte inicial 02/03)');

  const node: HDNode = {
    privateKey: 0n,
    publicKey: decompressPublicKey(bytesToHex(data.slice(45, 78))),
    chainCode: data.slice(13, 45),
    depth: data[4],
    index: data[9] * 0x1000000 + data[10] * 0x10000 + data[11] * 0x100 + data[12],
    parentFingerprint: bytesToHex(data.slice(5, 9)),
  };
  return { node, version };
}

/** Deriva una secuencia de pasos NO hardened (lo único posible desde una xpub). */
function derivePublicSteps(node: HDNode, steps: number[]): HDNode {
  return steps.reduce((n, i) => deriveChildPublic(n, i), node);
}

const DESCRIPTOR_WRAPPERS: { re: RegExp; type: ScriptType }[] = [
  { re: /^sh\(wpkh\((.+)\)\)$/, type: 'p2sh-p2wpkh' },
  { re: /^wpkh\((.+)\)$/, type: 'p2wpkh' },
  { re: /^pkh\((.+)\)$/, type: 'p2pkh' },
  { re: /^tr\((.+)\)$/, type: 'p2tr' },
  { re: /^pk\((.+)\)$/, type: 'p2pk' },
];

/** Multisig: el orden importa (sh(wsh(…)) antes que sh(…)). Grupo 1 = "sorted" o vacío. */
const MULTISIG_WRAPPERS: { re: RegExp; type: ScriptType }[] = [
  { re: /^sh\(wsh\((sorted)?multi\((.+)\)\)\)$/, type: 'p2sh-p2wsh-multi' },
  { re: /^wsh\((sorted)?multi\((.+)\)\)$/, type: 'p2wsh-multi' },
  { re: /^sh\((sorted)?multi\((.+)\)\)$/, type: 'p2sh-multi' },
];

/**
 * Expresión de clave de un descriptor:
 *   [fp/84h/0h/0h]xpub…/<0;1>/*     (multipath BIP389: recepción y cambio)
 *   [fp/84h/0h/0h]xpub…/0/*         (solo recepción)
 */
const KEY_EXPR = /^(?:\[([0-9a-fA-F]{8})((?:\/\d+[h']?)*)\])?([1-9A-HJ-NP-Za-km-z]{100,120})((?:\/\d+)*)(?:\/<(\d+);(\d+)>)?\/\*$/;

interface ParsedKeyExpr {
  version: KeyVersion;
  fingerprint?: string;
  chains: { chain: number | null; node: HDNode; label: string }[];
}

function parseKeyExpr(expr: string): ParsedKeyExpr {
  const m = expr.match(KEY_EXPR);
  if (!m) throw new Error('Expresión de clave no reconocida: se espera [origen]xpub/<0;1>/* o xpub/0/*');

  const [, fp, originPath, key, fixed, mpA, mpB] = m;
  const { node, version } = decodeExtendedKey(key);
  const fixedSteps = fixed ? fixed.split('/').filter(Boolean).map(Number) : [];
  const base = derivePublicSteps(node, fixedSteps);
  const origin = fp ? `m${(originPath ?? '').replace(/h/g, "'")}` : '…';
  const baseLabel = origin + fixedSteps.map(s => `/${s}`).join('');

  let chains: ParsedKeyExpr['chains'];
  if (mpA !== undefined) {
    chains = [Number(mpA), Number(mpB)].map(c => ({ chain: c, node: deriveChildPublic(base, c), label: `${baseLabel}/${c}` }));
  } else {
    const last = fixedSteps.length ? fixedSteps[fixedSteps.length - 1] : null;
    chains = [{ chain: last === 0 || last === 1 ? last : null, node: base, label: baseLabel }];
  }
  return { version, fingerprint: fp?.toLowerCase(), chains };
}

function parseDescriptor(desc: string): AuditInput {
  const body = desc.replace(/#[a-z0-9]{8}$/, '');

  const multi = MULTISIG_WRAPPERS.find(w => w.re.test(body));
  if (multi) return parseMultisigDescriptor(body, multi);

  const wrapper = DESCRIPTOR_WRAPPERS.find(w => w.re.test(body));
  if (!wrapper) {
    throw new Error('Descriptor no soportado: usa wpkh, sh(wpkh), pkh, tr, pk o un multisig sh/wsh((sorted)multi(…))');
  }
  const inner = body.match(wrapper.re)![1];
  if (wrapper.type === 'p2tr' && inner.includes(',')) {
    throw new Error('tr() con árbol de scripts no está soportado aquí: solo Taproot de una clave (BIP86)');
  }
  const k = parseKeyExpr(inner);
  return {
    source: 'descriptor',
    prefix: k.version.prefix,
    mainnet: k.version.mainnet,
    types: [wrapper.type],
    typeFixed: true,
    chains: k.chains.map(c => ({ chain: c.chain, nodes: [c.node], pathPrefix: c.label })),
    fingerprint: k.fingerprint,
  };
}

function parseMultisigDescriptor(body: string, wrapper: { re: RegExp; type: ScriptType }): AuditInput {
  const [, sortedFlag, inner] = body.match(wrapper.re)!;
  const [mStr, ...exprs] = inner.split(',');
  if (!/^\d+$/.test(mStr)) throw new Error('multi(): el primer argumento debe ser el umbral m');
  const keys = exprs.map(parseKeyExpr);
  const policy = checkPolicy(Number(mStr), keys.length, sortedFlag === 'sorted');
  checkSameNetwork(keys.map(k => k.version));

  const nChains = keys[0].chains.length;
  if (keys.some(k => k.chains.length !== nChains)) {
    throw new Error('Todas las claves del multisig deben tener la misma forma de ruta (todas /<0;1>/* o todas /0/*)');
  }

  return {
    source: 'descriptor',
    prefix: keys[0].version.prefix,
    mainnet: keys[0].version.mainnet,
    types: [wrapper.type],
    typeFixed: true,
    chains: keys[0].chains.map((c, ci) => ({
      chain: c.chain,
      nodes: keys.map(k => k.chains[ci].node),
      pathPrefix: `${c.label} ×${policy.n}`,
      multisig: policy,
    })),
    multisig: { ...policy, thresholdFixed: true },
  };
}

function checkPolicy(m: number, n: number, sorted: boolean): MultisigPolicy {
  // OP_CHECKMULTISIG admite hasta 20, pero P2SH limita el redeemScript a 520 bytes:
  // 15 claves comprimidas es el máximo que cabe. Lo usamos para los tres tipos.
  if (n < 1 || n > 15) throw new Error(`Un multisig admite de 1 a 15 claves (hay ${n})`);
  if (!Number.isInteger(m) || m < 1 || m > n) throw new Error(`El umbral m debe estar entre 1 y ${n}`);
  return { m, n, sorted };
}

function checkSameNetwork(versions: KeyVersion[]) {
  if (versions.some(v => v.mainnet !== versions[0].mainnet)) {
    throw new Error('Mezcla de claves de mainnet y de testnet: todas las del multisig deben ser de la misma red');
  }
}

/** Umbral por defecto si no se indica: 2-de-3 (el de Electrum 2FA), mayoría en general. */
export function defaultThreshold(n: number): number {
  return n <= 2 ? n : Math.floor(n / 2) + 1;
}

/**
 * Varias xpubs sueltas = cosignatarios de un multisig, como los enseña Electrum en
 * "Información de la cartera". Electrum ordena siempre las claves (sortedmulti) y
 * deriva cada dirección como xpub/0/i (recepción) y xpub/1/i (cambio).
 */
function parseMultisigKeys(tokens: string[], threshold?: number): AuditInput {
  const decoded = tokens.map(decodeExtendedKey);
  const versions = decoded.map(d => d.version);
  checkSameNetwork(versions);
  const pubs = decoded.map(d => compressPublicKey(d.node.publicKey));
  if (new Set(pubs).size !== pubs.length) throw new Error('Hay una xpub repetida: cada cosignatario debe aparecer una sola vez');

  const policy = checkPolicy(threshold ?? defaultThreshold(tokens.length), tokens.length, true);
  // Tipos sugeridos: los que admiten TODAS las claves (Ypub/Zpub los fijan)
  const types = ALL_MULTI.filter(t => versions.every(v => v.multiHint.includes(t)));

  return {
    source: 'extended-key',
    prefix: [...new Set(versions.map(v => v.prefix))].join('+'),
    mainnet: versions[0].mainnet,
    types: types.length ? types : ALL_MULTI,
    typeFixed: false,
    chains: [0, 1].map(c => ({
      chain: c,
      nodes: decoded.map(d => deriveChildPublic(d.node, c)),
      pathPrefix: `…/${c} ×${policy.n}`,
      multisig: policy,
    })),
    multisig: { ...policy, thresholdFixed: false },
  };
}

/**
 * Interpreta lo que pega el usuario:
 *  - una extended key pública (xpub/ypub/zpub/tpub/upub/vpub, normalmente de
 *    CUENTA, profundidad 3);
 *  - varias, separadas por espacios, comas o saltos de línea: los cosignatarios
 *    de un multisig (con umbral `threshold`, por defecto 2-de-3 / mayoría);
 *  - o un descriptor: de una clave, o multisig sh/wsh/sh(wsh) con (sorted)multi.
 */
export function parseAuditInput(raw: string, opts: { threshold?: number } = {}): AuditInput {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Pega una xpub/zpub, varias (multisig) o un descriptor');
  if (/(^|[^1-9A-HJ-NP-Za-km-z])[xyztuv]prv/i.test(trimmed)) throw new Error(PRIVATE_KEY_ERROR);
  if (trimmed.includes('(')) return parseDescriptor(trimmed.replace(/\s+/g, ''));

  const tokens = trimmed.split(/[\s,;]+/).filter(Boolean);
  if (tokens.length > 1) return parseMultisigKeys(tokens, opts.threshold);

  const { node, version } = decodeExtendedKey(tokens[0]);
  if (version.hint.length === 0) {
    throw new Error(`Una ${version.prefix} es la clave de un cosignatario de un multisig: pega TODAS las xpubs de la cartera (una por línea)`);
  }
  return {
    source: 'extended-key',
    prefix: version.prefix,
    mainnet: version.mainnet,
    types: version.hint,
    typeFixed: false,
    chains: [0, 1].map(c => ({ chain: c, nodes: [deriveChildPublic(node, c)], pathPrefix: `…/${c}` })),
  };
}

// ─── Scripts derivados ──────────────────────────────────────

export interface DerivedScript {
  type: ScriptType;
  publicKey: string;       // pública comprimida derivada (33 bytes hex); en multisig, la primera del script
  publicKeys?: string[];   // multisig: las n claves en el orden del script
  exposedKey: string;      // lo que acabaría en la cadena: la clave (en P2TR, la output key Q x-only)
                           // o, en multisig, el script entero (redeemScript / witnessScript)
  scriptPubKey: string;    // hex
  address: string | null;  // P2PK no tiene formato de dirección
  scripthash: string;      // sha256(scriptPubKey) en orden NATURAL (formato Esplora)
}

function hash160(bytes: Uint8Array): Uint8Array {
  return hexToBytes(ripemd160Hex(hexToBytes(sha256(bytes).hash)));
}

/**
 * scripthash para la API de Esplora / mempool.space: sha256(scriptPubKey) tal cual.
 * OJO: Electrum usa el MISMO hash pero con los bytes invertidos. Comprobado contra
 * mempool.space con el P2PK del bloque génesis (solo responde al orden natural).
 */
export function esploraScripthash(scriptPubKeyHex: string): string {
  return sha256(hexToBytes(scriptPubKeyHex)).hash;
}

export function deriveScript(pub: Point, type: ScriptType, mainnet: boolean): DerivedScript {
  const pubHex = compressPublicKey(pub);
  const pubBytes = hexToBytes(pubHex);
  let spk: Uint8Array;
  let address: string | null;
  let exposedKey = pubHex;

  switch (type) {
    case 'p2pk':
      // <33 bytes P> OP_CHECKSIG — la forma original de Satoshi (aquí comprimida)
      spk = new Uint8Array([0x21, ...pubBytes, 0xac]);
      address = null;
      break;
    case 'p2pkh': {
      const h = hash160(pubBytes);
      spk = createP2PKH(h);
      address = base58CheckEncode(mainnet ? 0x00 : 0x6f, h).address;
      break;
    }
    case 'p2sh-p2wpkh': {
      // El redeemScript es un P2WPKH; el output solo guarda el HASH160 de ese script
      const redeem = createP2WPKH(hash160(pubBytes));
      const h = hash160(redeem);
      spk = new Uint8Array([0xa9, 0x14, ...h, 0x87]);   // OP_HASH160 <20> OP_EQUAL
      address = base58CheckEncode(mainnet ? 0x05 : 0xc4, h).address;
      break;
    }
    case 'p2wpkh': {
      const h = hash160(pubBytes);
      spk = createP2WPKH(h);
      address = addressP2WPKH(h, mainnet);
      break;
    }
    case 'p2tr': {
      // BIP86: Q = P + taggedHash("TapTweak", P.x)·G, sin árbol de scripts
      const { outputKey } = tweakPublicKey(pub!.x);
      const q = bigintToBytes(outputKey, 32);
      spk = new Uint8Array([0x51, 0x20, ...q]);
      address = addressP2TR(q, mainnet);
      exposedKey = bytesToHex(q);
      break;
    }
    default:
      throw new Error(`${type} es multisig: usa deriveMultisigScript`);
  }

  const scriptPubKey = bytesToHex(spk);
  return { type, publicKey: pubHex, exposedKey, scriptPubKey, address, scripthash: esploraScripthash(scriptPubKey) };
}

/**
 * Multisig: `OP_m <P1> … <Pn> OP_n OP_CHECKMULTISIG`. Ese script es el que se
 * publica al gastar (como redeemScript en P2SH, como witnessScript en P2WSH);
 * el output solo guarda su hash. Con `sorted` se ordenan las claves (BIP67): así
 * lo hacen Electrum y `sortedmulti`, y el orden de los cosignatarios da igual.
 */
export function deriveMultisigScript(pubs: Point[], policy: MultisigPolicy, type: ScriptType, mainnet: boolean): DerivedScript {
  let keys = pubs.map(p => hexToBytes(compressPublicKey(p)));
  if (policy.sorted) keys = sortPubKeysBIP67(keys);
  const script = createMultisig(policy.m, keys);
  let spk: Uint8Array;
  let address: string;

  switch (type) {
    case 'p2sh-multi': {
      const h = hash160(script);
      spk = new Uint8Array([0xa9, 0x14, ...h, 0x87]);
      address = base58CheckEncode(mainnet ? 0x05 : 0xc4, h).address;
      break;
    }
    case 'p2wsh-multi': {
      spk = new Uint8Array([0x00, 0x20, ...hexToBytes(sha256(script).hash)]);
      address = addressP2WSH(script, mainnet);
      break;
    }
    case 'p2sh-p2wsh-multi': {
      // El redeemScript es un P2WSH (OP_0 <sha256(witnessScript)>); el output, su HASH160
      const redeem = new Uint8Array([0x00, 0x20, ...hexToBytes(sha256(script).hash)]);
      const h = hash160(redeem);
      spk = new Uint8Array([0xa9, 0x14, ...h, 0x87]);
      address = base58CheckEncode(mainnet ? 0x05 : 0xc4, h).address;
      break;
    }
    default:
      throw new Error(`${type} no es un tipo multisig`);
  }

  const publicKeys = keys.map(bytesToHex);
  const scriptPubKey = bytesToHex(spk);
  return {
    type, publicKey: publicKeys[0], publicKeys, exposedKey: bytesToHex(script),
    scriptPubKey, address, scripthash: esploraScripthash(scriptPubKey),
  };
}

/** Deriva la dirección `index` de una cadena para un tipo de script. */
export function deriveAt(source: ChainSource, index: number, type: ScriptType, mainnet: boolean): DerivedScript & { path: string } {
  const path = `${source.pathPrefix.replace(/ ×\d+$/, '')}/${index}`;
  const pubs = source.nodes.map(n => deriveChildPublic(n, index).publicKey);
  if (isMultisigType(type)) {
    if (!source.multisig) throw new Error(`${SCRIPT_INFO[type].label} necesita las xpubs de todos los cosignatarios`);
    return { ...deriveMultisigScript(pubs, source.multisig, type, mainnet), path };
  }
  if (source.multisig) throw new Error(`Con varias claves solo hay direcciones multisig, no ${SCRIPT_INFO[type].label}`);
  return { ...deriveScript(pubs[0], type, mainnet), path };
}

// ─── Clasificación ──────────────────────────────────────────

export interface TxoStats {
  funded_txo_count: number;
  funded_txo_sum: number;
  spent_txo_count: number;
  spent_txo_sum: number;
  tx_count: number;
}

export type ExposureStatus = 'peligro' | 'expuesta-vacia' | 'reutilizada-saldo' | 'limpia' | 'sin-uso';

export interface Classification {
  status: ExposureStatus;
  balance: number;        // sats (confirmado + mempool)
  received: number;       // nº de outputs recibidos
  spent: number;          // nº de outputs gastados
  keyOnChain: boolean;    // ¿la clave pública ya es visible para cualquiera?
  reason: string;
}

export const STATUS_INFO: Record<ExposureStatus, { label: string; order: number }> = {
  'peligro':           { label: 'En peligro',         order: 0 },
  'reutilizada-saldo': { label: 'Reutilizada · saldo', order: 1 },
  'expuesta-vacia':    { label: 'Expuesta · vacía',   order: 2 },
  'limpia':            { label: 'Limpia',             order: 3 },
  'sin-uso':           { label: 'Sin uso',            order: 4 },
};

/**
 * Clasifica una dirección a partir de las estadísticas del servidor.
 *
 * Contamos también la mempool: un gasto pendiente YA ha difundido la clave a
 * todos los nodos, aunque aún no esté en un bloque. Esa ventana (~10 min de
 * media) es justo la del "ataque en tránsito": un atacante cuántico muy rápido
 * podría derivar la privada y emitir un gasto rival con más fee.
 */
export function classify(type: ScriptType, chain: TxoStats, mempool: TxoStats): Classification {
  const received = chain.funded_txo_count + mempool.funded_txo_count;
  const spent = chain.spent_txo_count + mempool.spent_txo_count;
  const balance = chain.funded_txo_sum + mempool.funded_txo_sum - chain.spent_txo_sum - mempool.spent_txo_sum;
  const txCount = chain.tx_count + mempool.tx_count;
  const atReceive = SCRIPT_INFO[type].exposedWhen === 'recibir';
  const keyOnChain = atReceive ? received > 0 : spent > 0;

  let status: ExposureStatus;
  let reason: string;
  if (txCount === 0) {
    status = 'sin-uso';
    reason = 'Nunca ha recibido nada.';
  } else if (keyOnChain && balance > 0) {
    status = 'peligro';
    reason = atReceive
      ? `${SCRIPT_INFO[type].label} publica la clave al recibir: estos fondos la tienen visible desde el primer día.`
      : 'Ya se gastó desde aquí (la clave quedó en la cadena) y aún le quedan fondos: reutilización.';
  } else if (keyOnChain) {
    status = 'expuesta-vacia';
    reason = 'La clave ya es pública, pero no hay fondos. Si vuelve a recibir, estarían en peligro.';
  } else if (received > 1) {
    status = 'reutilizada-saldo';
    reason = 'Ha recibido varias veces sin gastar: la clave sigue oculta tras el hash, pero en cuanto gastes UNA de las monedas quedarán todas expuestas (y ya enlaza tus pagos: privacidad).';
  } else {
    status = 'limpia';
    reason = 'Usada una vez y la clave sigue oculta tras el hash.';
  }

  return { status, balance, received, spent, keyOnChain, reason };
}

// ─── Localizar la clave en la cadena (verificación) ─────────

/** Lo mínimo que necesitamos de una tx en formato Esplora. */
export interface TxLike {
  txid: string;
  status: { confirmed: boolean; block_height?: number };
  vin: { scriptsig: string; witness?: string[]; prevout: { scriptpubkey: string } | null }[];
  vout: { scriptpubkey: string }[];
}

export interface ExposureEvidence {
  txid: string;
  kind: 'output' | 'input';
  index: number;           // nº de output o de input
  field: string;           // dónde: "output", "scriptSig", "witness[1]"
  foundKey: string;        // la clave tal cual aparece en la tx
  matches: boolean;        // ¿coincide con la que hemos derivado nosotros?
  confirmed: boolean;
  blockHeight?: number;
}

/** Trocea un script en sus pushes de datos (scriptSig de P2PKH / P2SH). */
export function parsePushes(hex: string): string[] {
  const b = hexToBytes(hex);
  const out: string[] = [];
  let i = 0;
  while (i < b.length) {
    const op = b[i++];
    let len: number;
    if (op >= 0x01 && op <= 0x4b) len = op;
    else if (op === 0x4c) len = b[i++];
    else if (op === 0x4d) { len = b[i] | (b[i + 1] << 8); i += 2; }
    else continue;   // opcodes sin datos (OP_0, etc.)
    out.push(bytesToHex(b.slice(i, i + len)));
    i += len;
  }
  return out;
}

/**
 * Busca, en el historial descargado, la tx que dejó la clave a la vista y comprueba
 * que la clave que aparece ES la que hemos derivado de la xpub. No nos fiamos de
 * la clasificación por estadísticas: lo vemos en los bytes.
 *
 * Si hay varias, devuelve la más antigua de las descargadas (la API pagina el
 * historial: en direcciones muy usadas puede no ser la primera absoluta).
 */
export function findExposure(txs: TxLike[], d: DerivedScript): ExposureEvidence | null {
  const found: ExposureEvidence[] = [];
  const atReceive = SCRIPT_INFO[d.type].exposedWhen === 'recibir';

  for (const tx of txs) {
    const base = { txid: tx.txid, confirmed: tx.status.confirmed, blockHeight: tx.status.block_height };
    if (atReceive) {
      tx.vout.forEach((o, index) => {
        if (o.scriptpubkey !== d.scriptPubKey) return;
        // P2PK: 21 <33 bytes> ac   ·   P2TR: 51 20 <32 bytes>
        const foundKey = d.type === 'p2pk' ? o.scriptpubkey.slice(2, 68) : o.scriptpubkey.slice(4, 68);
        found.push({ ...base, kind: 'output', index, field: 'output', foundKey, matches: foundKey === d.exposedKey });
      });
    } else {
      tx.vin.forEach((input, index) => {
        if (input.prevout?.scriptpubkey !== d.scriptPubKey) return;
        let foundKey = '';
        let field = '';
        if (d.type === 'p2sh-multi') {
          // scriptSig: OP_0 <firma>… <redeemScript>  → el último push es el script
          const pushes = parsePushes(input.scriptsig);
          foundKey = pushes[pushes.length - 1] ?? '';
          field = 'scriptSig (redeemScript)';
        } else if (isMultisigType(d.type)) {
          // witness: <vacío> <firma>… <witnessScript>  → el último elemento
          foundKey = input.witness?.[input.witness.length - 1] ?? '';
          field = 'witness (witnessScript)';
        } else if (d.type === 'p2pkh') {
          const pushes = parsePushes(input.scriptsig);
          foundKey = pushes[pushes.length - 1] ?? '';
          field = 'scriptSig';
        } else {
          foundKey = input.witness?.[1] ?? '';
          field = 'witness[1]';
        }
        found.push({ ...base, kind: 'input', index, field, foundKey, matches: foundKey === d.exposedKey });
      });
    }
  }

  if (found.length === 0) return null;
  const rank = (e: ExposureEvidence) => (e.confirmed ? e.blockHeight ?? 0 : Number.MAX_SAFE_INTEGER);
  return found.reduce((a, b) => (rank(b) < rank(a) ? b : a));
}
