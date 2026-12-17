/**
 * Direcciones, claves y UTXOs: qué queda expuesto y cuándo.
 *
 * Lógica de la guía "Direcciones y exposición" (5 subsecciones en la UI):
 *
 *   1. Pipeline real semilla → xprv → xpub de cuenta → hija → pública → HASH160 → dirección
 *   2. Qué clave firma cada input y "qué cae si se filtra…" (incluida la recuperación
 *      REAL de la clave privada de la cuenta a partir de xpub + una privada hija)
 *   3. Ciclo de vida de una dirección: cuándo aparece la pública en la cadena
 *   4. Coin control: inputs/outputs/comisión con vbytes reales de P2WPKH, gasto
 *      parcial vs `avoidpartialspends`, y qué monedas quedan con la pública a la vista
 *   5. Comparativa de tipos de dirección (reutiliza deriveScript del auditor cuántico)
 *
 * Todo es didáctico y de solo lectura: no se firma ni se emite nada.
 */

import {
  mnemonicToSeed,
  masterKeyFromSeed,
  deriveChild,
  serializeXpub,
  type HDNode,
} from './hdwallet';
import { N, compressPublicKey, type Point } from './secp256k1';
import { sha256 } from './sha256';
import { ripemd160Hex } from './ripemd160';
import { hmacSha512, bytesToHex, bytesToBigint } from './hmac';
import { hexToBytes } from './ecdsa';
import { addressP2WPKH } from './script';

/** El mnemónico de los vectores de prueba de BIP84: público, NUNCA usarlo con fondos. */
export const DEMO_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

export function hex64(n: bigint): string {
  return n.toString(16).padStart(64, '0');
}

export function hash160Hex(bytes: Uint8Array): string {
  return ripemd160Hex(hexToBytes(sha256(bytes).hash));
}

// ─── 1. Pipeline semilla → dirección ────────────────────────

export interface KeyPair {
  path: string;
  privateKeyHex: string;
  publicKeyHex: string;   // comprimida, 33 bytes
  chainCodeHex: string;
}

export interface KeyPipeline {
  words: string[];
  seedHex: string;          // 512 bits (PBKDF2)
  master: KeyPair;
  account: KeyPair & { xpub: string };
  chain: KeyPair;           // m/84'/0'/0'/branch
  leaf: KeyPair;            // m/84'/0'/0'/branch/index
  hash160: string;          // HASH160(pública de la hoja)
  scriptPubKey: string;     // 0014<hash160>
  address: string;          // bc1q…
}

function pair(node: HDNode, path: string): KeyPair {
  return {
    path,
    privateKeyHex: hex64(node.privateKey),
    publicKeyHex: compressPublicKey(node.publicKey),
    chainCodeHex: bytesToHex(node.chainCode),
  };
}

/** Nodos de cuenta BIP84 cacheados por semilla (el PBKDF2 de 2048 rondas no es gratis). */
export interface AccountContext {
  words: string[];
  seedHex: string;
  master: HDNode;
  account: HDNode;          // m/84'/0'/0'
}

export function accountContext(words: string[], accountIndex = 0): AccountContext {
  const seed = mnemonicToSeed(words);
  const master = masterKeyFromSeed(seed);
  const account = deriveChild(deriveChild(deriveChild(master, 84, true), 0, true), accountIndex, true);
  return { words, seedHex: bytesToHex(seed), master, account };
}

export function deriveLeaf(account: HDNode, branch: 0 | 1, index: number): HDNode {
  return deriveChild(deriveChild(account, branch, false), index, false);
}

export function p2wpkhOf(pub: Point): { hash160: string; scriptPubKey: string; address: string } {
  const h = hash160Hex(hexToBytes(compressPublicKey(pub)));
  return { hash160: h, scriptPubKey: '0014' + h, address: addressP2WPKH(hexToBytes(h), true) };
}

export function buildKeyPipeline(ctx: AccountContext, branch: 0 | 1, index: number): KeyPipeline {
  const chainNode = deriveChild(ctx.account, branch, false);
  const leafNode = deriveChild(chainNode, index, false);
  const accPath = "m/84'/0'/0'";
  return {
    words: ctx.words,
    seedHex: ctx.seedHex,
    master: pair(ctx.master, 'm'),
    account: { ...pair(ctx.account, accPath), xpub: serializeXpub(ctx.account, true) },
    chain: pair(chainNode, `${accPath}/${branch}`),
    leaf: pair(leafNode, `${accPath}/${branch}/${index}`),
    ...p2wpkhOf(leafNode.publicKey),
  };
}

// ─── 2. xpub + privada hija → privada de la cuenta ──────────

/**
 * Por qué una xpub filtrada + UNA privada hija (no hardened) lo rompe todo:
 *
 *   derivación normal:  k_hija = k_padre + IL  (mod n)
 *   con IL = HMAC-SHA512(chain code, pública_padre || índice)[0..32]
 *
 * IL solo depende de datos que están DENTRO de la xpub (chain code + pública).
 * Despejando:          k_padre = k_hija − IL  (mod n)
 *
 * La derivación hardened usa la PRIVADA del padre dentro del HMAC, así que el
 * atacante no puede calcular IL: por eso la frontera m/84'/0'/0' protege la
 * semilla y las demás cuentas.
 */
export interface ParentRecovery {
  ilHex: string;
  recoveredPrivateKeyHex: string;
  recoveredPublicMatches: boolean;   // ¿k_padre·G coincide con la pública de la xpub?
}

export function recoverParentPrivateKey(
  parentPublic: Point,
  parentChainCode: Uint8Array,
  childPrivateKey: bigint,
  index: number,
  getPublicKey: (k: bigint) => Point,
): ParentRecovery {
  if (index >= 0x80000000) throw new Error('Con un hijo hardened no se puede: IL depende de la privada del padre');
  const data = new Uint8Array(37);
  data.set(hexToBytes(compressPublicKey(parentPublic)), 0);
  data[33] = (index >>> 24) & 0xff;
  data[34] = (index >>> 16) & 0xff;
  data[35] = (index >>> 8) & 0xff;
  data[36] = index & 0xff;
  const IL = bytesToBigint(hmacSha512(parentChainCode, data).slice(0, 32));
  const k = (((childPrivateKey - IL) % N) + N) % N;
  return {
    ilHex: hex64(IL),
    recoveredPrivateKeyHex: hex64(k),
    recoveredPublicMatches: compressPublicKey(getPublicKey(k)) === compressPublicKey(parentPublic),
  };
}

/** Árbol fijo para el diagrama "¿qué cae si se filtra…?" */
export type LeakScenario = 'child-key' | 'xpub' | 'xpub-child' | 'seed';
export type Attacker = 'classic' | 'quantum';
export type NodeFate = 'safe' | 'watched' | 'lost';

export interface BlastNode {
  id: string;
  label: string;
  level: 'master' | 'account' | 'chain' | 'leaf';
  account?: 0 | 1;
}

export const BLAST_TREE: BlastNode[] = [
  { id: 'm', label: 'm', level: 'master' },
  ...([0, 1] as const).flatMap((a): BlastNode[] => [
    { id: `a${a}`, label: `m/84'/0'/${a}'`, level: 'account', account: a },
    { id: `a${a}/0`, label: '/0 recibir', level: 'chain', account: a },
    { id: `a${a}/0/0`, label: '/0/0', level: 'leaf', account: a },
    { id: `a${a}/0/1`, label: '/0/1', level: 'leaf', account: a },
    { id: `a${a}/0/2`, label: '/0/2', level: 'leaf', account: a },
    { id: `a${a}/1`, label: '/1 cambio', level: 'chain', account: a },
    { id: `a${a}/1/0`, label: '/1/0', level: 'leaf', account: a },
    { id: `a${a}/1/1`, label: '/1/1', level: 'leaf', account: a },
  ]),
];

export function blastRadius(scenario: LeakScenario, attacker: Attacker): Record<string, NodeFate> {
  const fate: Record<string, NodeFate> = {};
  for (const n of BLAST_TREE) {
    let f: NodeFate = 'safe';
    const inAcc0 = n.account === 0;
    switch (scenario) {
      case 'child-key':
        f = n.id === 'a0/0/0' ? 'lost' : 'safe';
        break;
      case 'xpub':
        // Clásico: ve todas las direcciones de la cuenta (privacidad), no puede gastar.
        // Cuántico: la xpub ES una pública → saca la privada de la cuenta → todo.
        if (inAcc0) f = attacker === 'quantum' ? 'lost' : 'watched';
        break;
      case 'xpub-child':
        if (inAcc0) f = 'lost';
        break;
      case 'seed':
        f = 'lost';
        break;
    }
    fate[n.id] = f;
  }
  return fate;
}

// ─── Tamaños P2WPKH (vbytes) ────────────────────────────────

/**
 * Peso de una tx P2WPKH → P2WPKH, en weight units (WU); vbytes = WU / 4.
 *   cabecera: version 4 + nIn 1 + nOut 1 + locktime 4 = 10 B ×4 = 40 WU
 *             + marker y flag de SegWit (cuentan ×1)          =  2 WU
 *   input:    outpoint 36 + scriptSig vacío 1 + sequence 4 = 41 B ×4 = 164 WU
 *             witness: nº items 1 + (1+72 firma) + (1+33 pública) = 108 WU
 *   output:   valor 8 + longitud 1 + script 22 = 31 B ×4 = 124 WU
 * La firma DER mide 71-72 bytes; usamos 72 (estimación conservadora, como Core).
 */
export const WEIGHT = { overhead: 42, input: 272, output: 124 } as const;
/** Umbral de polvo para un output P2WPKH a 3 sat/vB (Bitcoin Core): por debajo, nadie lo crea. */
export const DUST_P2WPKH = 294;

export function txWeight(nIn: number, nOut: number): number {
  return WEIGHT.overhead + WEIGHT.input * nIn + WEIGHT.output * nOut;
}
export function txVsize(nIn: number, nOut: number): number {
  return Math.ceil(txWeight(nIn, nOut) / 4);
}

// ─── 3. Ciclo de vida de una dirección ──────────────────────

export interface Coin {
  id: string;
  address: string;   // etiqueta de dirección (A, B, C…)
  amount: number;
}

export type LifeAction =
  | { kind: 'receive'; coin: Coin; text: string }
  | { kind: 'spend'; inputs: string[]; pay: number; changeTo?: string; changeId?: string; fee: number; text: string };

export interface CoinView extends Coin {
  spent: boolean;
  /** La pública de su dirección ya está en la cadena (y la moneda sigue sin gastar). */
  exposed: boolean;
}

export interface LifeState {
  coins: CoinView[];
  revealed: string[];         // direcciones cuya pública ya se ha publicado
  exposedSats: number;        // sats sin gastar con la pública a la vista
  hiddenSats: number;         // sats sin gastar protegidos solo por el hash
}

/** Reproduce las acciones [0..upto] y devuelve el estado resultante. */
export function replayLife(actions: LifeAction[], upto: number): LifeState {
  const coins = new Map<string, Coin & { spent: boolean }>();
  const revealed = new Set<string>();
  for (const a of actions.slice(0, upto + 1)) {
    if (a.kind === 'receive') {
      coins.set(a.coin.id, { ...a.coin, spent: false });
    } else {
      let totalIn = 0;
      for (const id of a.inputs) {
        const c = coins.get(id);
        if (!c || c.spent) throw new Error(`Moneda ${id} inexistente o ya gastada`);
        c.spent = true;
        totalIn += c.amount;
        revealed.add(c.address);           // el witness publica la pública de esa dirección
      }
      const change = totalIn - a.pay - a.fee;
      if (change < 0) throw new Error('Gasto mayor que las entradas');
      if (change > 0) {
        if (!a.changeTo || !a.changeId) throw new Error('Falta la dirección de cambio');
        coins.set(a.changeId, { id: a.changeId, address: a.changeTo, amount: change, spent: false });
      }
    }
  }
  const views: CoinView[] = [...coins.values()].map(c => ({
    ...c,
    exposed: !c.spent && revealed.has(c.address),
  }));
  const unspent = views.filter(c => !c.spent);
  return {
    coins: views,
    revealed: [...revealed],
    exposedSats: unspent.filter(c => c.exposed).reduce((s, c) => s + c.amount, 0),
    hiddenSats: unspent.filter(c => !c.exposed).reduce((s, c) => s + c.amount, 0),
  };
}

export interface LifeScenario {
  id: 'good' | 'reuse' | 'partial';
  label: string;
  summary: string;
  actions: LifeAction[];
}

export const LIFE_SCENARIOS: LifeScenario[] = [
  {
    id: 'good',
    label: 'Uso correcto',
    summary: 'Una dirección, un cobro, un gasto. El cambio va a una dirección nueva.',
    actions: [
      { kind: 'receive', coin: { id: 'u1', address: 'A', amount: 50_000 },
        text: 'Te pagan 50.000 sats en A. En la cadena solo aparece el HASH de tu pública: el candado está cerrado y nadie sabe qué clave lo abre.' },
      { kind: 'spend', inputs: ['u1'], pay: 30_000, changeTo: 'C', changeId: 'c1', fee: 1_100,
        text: 'Gastas: el witness publica tu firma y tu PÚBLICA de A. Pero A ya está vacía: no queda nada que proteger. El cambio va a C, nueva y sin estrenar.' },
    ],
  },
  {
    id: 'reuse',
    label: 'Reutilizar tras gastar',
    summary: 'Gastas de A y luego vuelves a recibir en A.',
    actions: [
      { kind: 'receive', coin: { id: 'u1', address: 'A', amount: 50_000 },
        text: 'Recibes 50.000 sats en A. Solo el hash está en la cadena.' },
      { kind: 'spend', inputs: ['u1'], pay: 30_000, changeTo: 'C', changeId: 'c1', fee: 1_100,
        text: 'Gastas desde A: tu pública de A queda publicada para siempre en el witness de esta transacción.' },
      { kind: 'receive', coin: { id: 'u2', address: 'A', amount: 80_000 },
        text: 'Alguien te vuelve a pagar a A (por ejemplo, porque la tenías impresa en tu web). Este UTXO nuevo nace con su pública YA a la vista: solo lo protege ECDSA, sin la capa extra del hash.' },
    ],
  },
  {
    id: 'partial',
    label: 'Varias monedas, gasto parcial',
    summary: '3 monedas de 10.000 en A; gastas 15.000 eligiendo solo 2.',
    actions: [
      { kind: 'receive', coin: { id: 'u1', address: 'A', amount: 10_000 }, text: 'Primer cobro en A: 10.000 sats.' },
      { kind: 'receive', coin: { id: 'u2', address: 'A', amount: 10_000 },
        text: 'Segundo cobro en la MISMA dirección. Ya es reutilización (de privacidad: cualquiera ve que los dos pagos van al mismo sitio), aunque la pública aún no se ve.' },
      { kind: 'receive', coin: { id: 'u3', address: 'A', amount: 10_000 },
        text: 'Tercer cobro. "La dirección tiene 30.000" es una forma de hablar: son 3 monedas independientes con el mismo candado.' },
      { kind: 'spend', inputs: ['u1', 'u2'], pay: 15_000, changeTo: 'C', changeId: 'c1', fee: 1_050,
        text: 'Pagas 15.000 usando solo las monedas 1 y 2. Se publican la firma y la pública de A… y la moneda 3 sigue en A con la MISMA clave: se queda expuesta sin que hayas vuelto a recibir nada.' },
    ],
  },
];

// ─── 4. Coin control ────────────────────────────────────────

export interface WalletCoin extends Coin {
  /** La pública de esta dirección ya se publicó en un gasto anterior. */
  revealedBefore?: boolean;
}

export interface SpendRequest {
  coins: WalletCoin[];
  selected: string[];
  frozen: string[];
  amount: number;
  feeRate: number;          // sat/vB
  avoidPartialSpends: boolean;
}

export interface SpendResult {
  ok: boolean;
  error?: 'no-selection' | 'bad-amount' | 'insufficient';
  inputs: WalletCoin[];
  autoAdded: string[];       // monedas añadidas por avoidPartialSpends
  totalIn: number;
  vsize: number;
  weight: number;
  fee: number;
  change: number;            // 0 si no hay output de cambio
  changeDroppedToFee: number; // cambio por debajo del polvo que se regala al minero
  /** Monedas que NO se gastan, con su estado después de emitir la tx. */
  remaining: (WalletCoin & { exposed: boolean; frozen: boolean })[];
  linkedAddresses: string[]; // direcciones que esta tx deja enlazadas (heurística de input común)
  missing: number;           // cuánto falta si no llega
}

export function simulateSpend(req: SpendRequest): SpendResult {
  const frozen = new Set(req.frozen);
  const chosen = new Set(req.selected.filter(id => !frozen.has(id)));
  const autoAdded: string[] = [];

  if (req.avoidPartialSpends) {
    // Como -avoidpartialspends de Bitcoin Core: si gastas una moneda de una
    // dirección, gastas TODAS las de esa dirección (menos las congeladas).
    const addrs = new Set(req.coins.filter(c => chosen.has(c.id)).map(c => c.address));
    for (const c of req.coins) {
      if (addrs.has(c.address) && !chosen.has(c.id) && !frozen.has(c.id)) {
        chosen.add(c.id);
        autoAdded.push(c.id);
      }
    }
  }

  const inputs = req.coins.filter(c => chosen.has(c.id));
  const totalIn = inputs.reduce((s, c) => s + c.amount, 0);
  const spentAddrs = new Set(inputs.map(c => c.address));
  const remaining = req.coins
    .filter(c => !chosen.has(c.id))
    .map(c => ({ ...c, frozen: frozen.has(c.id), exposed: !!c.revealedBefore || spentAddrs.has(c.address) }));
  const linkedAddresses = [...spentAddrs];

  const base: SpendResult = {
    ok: false, inputs, autoAdded, totalIn, vsize: 0, weight: 0, fee: 0, change: 0,
    changeDroppedToFee: 0, remaining, linkedAddresses, missing: 0,
  };

  if (!(req.amount > 0) || !Number.isFinite(req.amount)) return { ...base, error: 'bad-amount' };
  if (inputs.length === 0) return { ...base, error: 'no-selection' };

  // Primero con cambio (2 outputs); si el cambio sale por debajo del polvo, sin él (1 output).
  const n = inputs.length;
  const feeWith = Math.ceil(txVsize(n, 2) * req.feeRate);
  const changeWith = totalIn - req.amount - feeWith;
  if (changeWith >= DUST_P2WPKH) {
    return { ...base, ok: true, vsize: txVsize(n, 2), weight: txWeight(n, 2), fee: feeWith, change: changeWith };
  }
  const feeWithout = Math.ceil(txVsize(n, 1) * req.feeRate);
  const leftover = totalIn - req.amount - feeWithout;
  if (leftover >= 0) {
    return {
      ...base, ok: true, vsize: txVsize(n, 1), weight: txWeight(n, 1),
      fee: feeWithout + leftover, change: 0, changeDroppedToFee: leftover,
    };
  }
  return { ...base, error: 'insufficient', vsize: txVsize(n, 2), weight: txWeight(n, 2), fee: feeWith, missing: -leftover };
}

// ─── 6. Multisig: qué publica un gasto ──────────────────────

/**
 * Tres cosignatarios de ejemplo para un 2-de-3 P2WSH `wsh(sortedmulti(2,A,B,C))`.
 * Cada uno tiene su propia semilla (aquí, sha256 de una etiqueta: claves de juguete,
 * públicas) y su xpub BIP48 m/48'/0'/0'/2'. La dirección i combina la hija /0/i de
 * los tres; el output guarda solo SHA256(witnessScript).
 */
export interface Cosigner {
  name: 'A' | 'B' | 'C';
  account: HDNode;     // m/48'/0'/0'/2'
  xpub: string;
}

export function demoCosigners(): Cosigner[] {
  return (['A', 'B', 'C'] as const).map(name => {
    const seed = hexToBytes(sha256(new TextEncoder().encode(`guia-exposicion/cosignatario-${name}`)).hash);
    const m = masterKeyFromSeed(seed);
    const account = deriveChild(deriveChild(deriveChild(deriveChild(m, 48, true), 0, true), 0, true), 2, true);
    return { name, account, xpub: serializeXpub(account, true) };
  });
}

export interface MultisigAddress {
  index: number;
  pubs: { name: 'A' | 'B' | 'C'; pub: string }[];   // en el orden del script (BIP67)
  witnessScript: string;
  address: string;
}

/** Dirección 2-de-3 P2WSH en /0/index: claves ordenadas (sortedmulti) y script completo. */
export function multisigAddressAt(cosigners: Cosigner[], index: number,
  build: (pubs: Point[]) => { publicKeys?: string[]; exposedKey: string; address: string | null }): MultisigAddress {
  const named = cosigners.map(c => ({ name: c.name, pub: compressPublicKey(deriveLeaf(c.account, 0, index).publicKey) }));
  const d = build(cosigners.map(c => deriveLeaf(c.account, 0, index).publicKey));
  const order = d.publicKeys ?? named.map(n => n.pub);
  return {
    index,
    pubs: order.map(pub => named.find(n => n.pub === pub)!),
    witnessScript: d.exposedKey,
    address: d.address ?? '',
  };
}
