/**
 * Escáner de exposición cuántica: recorre las direcciones de una xpub y pregunta
 * a un servidor Esplora (mempool.space u otro) por cada una.
 *
 * Privacidad: el servidor ve TODAS las direcciones de tu wallet juntas
 * ──────────────────────────────────────────────────────────────────────
 * Al consultar una xpub entera, el servidor puede deducir que esas direcciones
 * son de la misma persona, y con tu IP sabe además QUIÉN es. Por eso:
 *
 *   · Transporte "Tor": las peticiones las hace el lado Rust de Tauri a través
 *     del proxy SOCKS5 de un Tor local (127.0.0.1:9050). Se usa `socks5h`: la
 *     "h" significa que el NOMBRE del servidor también lo resuelve Tor. Con
 *     `socks5` a secas, el DNS saldría por tu conexión normal y delataría a qué
 *     servidor hablas (fuga de DNS), y además los .onion no resolverían.
 *   · Aislamiento por dirección: Tor separa circuitos según el usuario/contraseña
 *     SOCKS (IsolateSOCKSAuth, activo por defecto). Si cada dirección usa unas
 *     credenciales distintas, cada una sale por un circuito con otra IP de salida.
 *     No es magia: el servidor aún puede correlacionar por tiempos, pero ya no
 *     tiene la IP común como prueba.
 *   · Con un .onion ni siquiera hay nodo de salida: el tráfico no sale de Tor.
 *
 * Desde el navegador no se puede elegir proxy, por eso Tor solo existe en la app
 * de escritorio (Tauri). En web queda el modo directo, con aviso explícito.
 */

import { invoke, isTauri } from '@tauri-apps/api/core';
import {
  classify,
  deriveAt,
  findExposure,
  SCRIPT_INFO,
  STATUS_INFO,
  type AuditInput,
  type Classification,
  type DerivedScript,
  type ExposureEvidence,
  type ExposureStatus,
  type ScriptType,
  type TxLike,
  type TxoStats,
} from '../crypto/quantum-exposure';
import type { Network } from './mempool';

// ─── Servidores ─────────────────────────────────────────────

/** mempool.space por clearnet y por su servicio onion (no sale de la red Tor). */
export const MEMPOOL_ONION = 'http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion';

const NET_PATH: Record<Network, string> = { mainnet: '/api', testnet4: '/testnet4/api', signet: '/signet/api' };

export function defaultServer(network: Network, onion: boolean): string {
  return (onion ? MEMPOOL_ONION : 'https://mempool.space') + NET_PATH[network];
}

// ─── Servidor propio: comprobaciones de la URL ──────────────

/**
 * ¿Le falta `/api` a la URL? Mempool (también el de Umbrel, Start9…) sirve la
 * web en `/` y la API REST en `/api`. Si apuntas a la raíz, cada petición
 * devuelve la página HTML de Mempool en vez de JSON.
 *
 * No lo añadimos a ciegas: un Esplora "puro" (el electrs de Blockstream, puerto
 * 3000) sirve la API en la raíz, sin `/api`. Por eso solo avisamos cuando la URL
 * no tiene ruta (o es `/testnet4`, `/signet`), y el usuario decide.
 */
export function missingApiSuffix(raw: string): string | null {
  let u: URL;
  try { u = new URL(raw.trim()); } catch { return null; }
  const path = u.pathname.replace(/\/+$/, '');
  if (path === '' || path === '/testnet4' || path === '/signet') {
    return `${u.origin}${path}/api`;
  }
  return null;
}

/**
 * ¿El servidor está en tu red local? Tor no puede llegar ahí: la petición sale
 * por un nodo de salida en otro país, que no ve tu LAN (y los exits rechazan las
 * IPs privadas). Los nombres `.local` (mDNS) tampoco los resuelve Tor.
 */
export function isLocalNetworkHost(raw: string): boolean {
  let host: string;
  try { host = new URL(raw.trim()).hostname.toLowerCase(); } catch { return false; }
  host = host.replace(/^\[|\]$/g, '');                     // IPv6 entre corchetes
  if (host.endsWith('.onion')) return false;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (/\.(local|lan|home|internal|home\.arpa)$/.test(host)) return true;
  if (!host.includes('.') && !host.includes(':')) return true; // "umbrel", "nodo"…: nombre de la LAN

  const v4 = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 10 || a === 127 || (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127);                   // CGNAT (Tailscale)
  }
  if (host.includes(':')) {
    return host === '::1' || /^f[cd]/.test(host) || /^fe[89ab]/.test(host);
  }
  return false;
}

/** La respuesta parece una página web y no JSON. */
function looksLikeHtml(body: string): boolean {
  return /^\s*</.test(body);
}

// ─── Transportes ────────────────────────────────────────────

export interface HttpResult { status: number; body: string }

export interface Transport {
  kind: 'direct' | 'tor';
  label: string;
  /** isolationKey: peticiones con distinta clave van por circuitos Tor distintos */
  get(url: string, isolationKey?: string): Promise<HttpResult>;
}

const REQUEST_TIMEOUT_MS = 30_000;

export function directTransport(): Transport {
  return {
    kind: 'direct',
    label: 'Directo (tu IP es visible para el servidor)',
    async get(url) {
      try {
        const r = await fetch(url, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
        return { status: r.status, body: await r.text() };
      } catch (e) {
        // mempool.space manda `Access-Control-Allow-Origin` en los 200 pero NO en
        // los 429: el navegador oculta el rate limit tras un "Failed to fetch".
        // Lo devolvemos como status 0 para que entre en el mismo backoff.
        return { status: 0, body: `sin respuesta legible (${(e as Error).message}): probablemente rate limit sin cabecera CORS` };
      }
    },
  };
}

export const DEFAULT_TOR_PROXY = '127.0.0.1:9050';

/** ¿Estamos dentro de la app de escritorio? (solo ahí hay Rust para hablar SOCKS5) */
export function torAvailable(): boolean {
  return isTauri();
}

export function torTransport(proxy = DEFAULT_TOR_PROXY): Transport {
  return {
    kind: 'tor',
    label: `Tor (SOCKS5 ${proxy})`,
    get(url, isolationKey) {
      // Comando Rust definido en src-tauri/src/tor.rs
      return invoke<HttpResult>('tor_get', { url, proxy, isolationKey: isolationKey ?? null });
    },
  };
}

/**
 * Comprueba que de verdad salimos por Tor: el propio proyecto Tor expone un
 * endpoint que responde si la IP que le llega es un nodo de salida conocido.
 */
export async function checkTor(transport: Transport): Promise<{ isTor: boolean; ip: string }> {
  const r = await transport.get('https://check.torproject.org/api/ip', randomKey());
  if (r.status !== 200) throw new Error(`check.torproject.org respondió ${r.status}`);
  const j = JSON.parse(r.body) as { IsTor: boolean; IP: string };
  return { isTor: j.IsTor, ip: j.IP };
}

function randomKey(): string {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}

// ─── Límite de concurrencia y reintentos ────────────────────

/** Semáforo: como mucho `n` peticiones en vuelo (los servidores públicos limitan). */
function limiter(n: number) {
  let active = 0;
  const queue: (() => void)[] = [];
  return async function run<T>(fn: () => Promise<T>): Promise<T> {
    if (active >= n) await new Promise<void>(res => queue.push(res));
    active++;
    try {
      return await fn();
    } finally {
      active--;
      queue.shift()?.();
    }
  };
}

const MAX_RETRIES = 6;
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

// ─── Escaneo ────────────────────────────────────────────────

export interface ScanOptions {
  server: string;               // base URL Esplora, p. ej. https://mempool.space/api
  types: ScriptType[];
  gapLimit: number;             // direcciones seguidas sin uso antes de parar
  maxIndex?: number;            // tope de seguridad por cadena
  concurrency?: number;
  isolatePerAddress?: boolean;  // un circuito Tor por dirección
  signal?: AbortSignal;
  onProgress?: (p: ScanProgress) => void;
}

export interface ScanProgress {
  scanned: number;
  requests: number;
  inDanger: number;
  current: string;
}

export interface AuditedAddress {
  type: ScriptType;
  chain: number | null;
  index: number;
  path: string;
  derived: DerivedScript;
  classification: Classification;
  utxos: { txid: string; vout: number; value: number; confirmed: boolean }[];
  evidence: ExposureEvidence | null;
}

export interface AuditReport {
  generatedAt: string;
  network: Network;
  server: string;
  transport: string;
  types: ScriptType[];
  gapLimit: number;
  scanned: number;               // direcciones consultadas (incluidas las vírgenes)
  requests: number;
  durationMs: number;
  addresses: AuditedAddress[];   // solo las que tienen historial
  summary: Record<ExposureStatus, { count: number; sats: number }>;
  aborted: boolean;
}

interface EsploraStats { chain_stats: TxoStats; mempool_stats: TxoStats }
interface EsploraUtxo { txid: string; vout: number; value: number; status: { confirmed: boolean } }

export async function runQuantumAudit(
  input: AuditInput,
  network: Network,
  transport: Transport,
  opts: ScanOptions,
): Promise<AuditReport> {
  const started = Date.now();
  const run = limiter(opts.concurrency ?? 3);
  const maxIndex = opts.maxIndex ?? 500;
  const mainnet = network === 'mainnet';
  const server = opts.server.replace(/\/+$/, '');
  let requests = 0;
  let scanned = 0;
  let inDanger = 0;
  const found: AuditedAddress[] = [];

  async function getJson<T>(path: string, isolationKey?: string): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      if (opts.signal?.aborted) throw new DOMException('Escaneo cancelado', 'AbortError');
      requests++;
      const r = await run(() => transport.get(server + path, isolationKey));
      if (r.status === 200 || (r.status === 404 && looksLikeHtml(r.body))) {
        // Un 200 con HTML (o el 404 en HTML de una web) = no es la API REST.
        if (looksLikeHtml(r.body)) {
          const hint = missingApiSuffix(server);
          throw new Error(
            `${server} devolvió una página web (HTML), no la API. ` +
            (hint ? `¿Falta /api? Prueba con ${hint}` : 'Comprueba que la URL apunta a la API REST (Esplora/Mempool).'),
          );
        }
        try {
          return JSON.parse(r.body) as T;
        } catch {
          throw new Error(`${server}${path} no devolvió JSON válido: ${r.body.slice(0, 120)}`);
        }
      }
      // 429 = rate limit; 5xx = servidor saturado; 0 = fallo de red / CORS.
      // Backoff exponencial: 2, 4, 8, 16, 32, 60 s (~2 min antes de rendirse)
      if ((r.status === 429 || r.status === 0 || r.status >= 500) && attempt < MAX_RETRIES) {
        const wait = Math.min(2000 * 2 ** attempt, 60_000);
        opts.onProgress?.({ scanned, requests, inDanger, current: `servidor saturado (${r.status || 'sin respuesta'}): reintento en ${wait / 1000} s` });
        await sleep(wait);
        continue;
      }
      throw new Error(`El servidor respondió ${r.status} a ${path}: ${r.body.slice(0, 120)}`);
    }
  }

  async function audit(d: DerivedScript & { path: string }, chain: number | null, index: number): Promise<boolean> {
    // Mismas credenciales SOCKS para todas las peticiones de UNA dirección
    // (de todas formas van enlazadas), distintas entre direcciones.
    const key = opts.isolatePerAddress ? randomKey() : undefined;
    const sh = d.scripthash;
    const stats = await getJson<EsploraStats>(`/scripthash/${sh}`, key);
    scanned++;
    const c = classify(d.type, stats.chain_stats, stats.mempool_stats);
    if (c.status === 'sin-uso') return false;

    const [utxos, txs] = await Promise.all([
      c.balance > 0 ? getJson<EsploraUtxo[]>(`/scripthash/${sh}/utxo`, key) : Promise.resolve([]),
      c.keyOnChain ? getJson<TxLike[]>(`/scripthash/${sh}/txs`, key) : Promise.resolve([]),
    ]);

    if (c.status === 'peligro') inDanger++;
    found.push({
      type: d.type, chain, index, path: d.path, derived: d, classification: c,
      utxos: utxos.map(u => ({ txid: u.txid, vout: u.vout, value: u.value, confirmed: u.status.confirmed })),
      evidence: c.keyOnChain ? findExposure(txs, d) : null,
    });
    return true;
  }

  /** Gap limit (BIP44): recorre la cadena hasta ver `gapLimit` direcciones vírgenes seguidas. */
  async function scanSequence(type: ScriptType, sourceIdx: number) {
    const source = input.chains[sourceIdx];
    let gap = 0;
    for (let start = 0; gap < opts.gapLimit && start < maxIndex; start += opts.gapLimit) {
      const batch = Array.from({ length: Math.min(opts.gapLimit, maxIndex - start) }, (_, k) => start + k);
      const used = await Promise.all(batch.map(i => {
        const d = deriveAt(source, i, type, mainnet);
        opts.onProgress?.({ scanned, requests, inDanger, current: `${SCRIPT_INFO[type].label} ${d.path}` });
        return audit(d, source.chain, i);
      }));
      for (const u of used) gap = u ? 0 : gap + 1;
    }
  }

  let aborted = false;
  try {
    await Promise.all(opts.types.flatMap(t => input.chains.map((_, i) => scanSequence(t, i))));
  } catch (e) {
    if ((e as Error).name !== 'AbortError') throw e;
    aborted = true;
  }
  opts.onProgress?.({ scanned, requests, inDanger, current: aborted ? 'cancelado' : 'terminado' });

  const summary = Object.fromEntries(
    (Object.keys(STATUS_INFO) as ExposureStatus[]).map(s => [s, { count: 0, sats: 0 }]),
  ) as AuditReport['summary'];
  for (const a of found) {
    summary[a.classification.status].count++;
    summary[a.classification.status].sats += a.classification.balance;
  }
  summary['sin-uso'].count = scanned - found.length;

  found.sort((a, b) =>
    STATUS_INFO[a.classification.status].order - STATUS_INFO[b.classification.status].order ||
    b.classification.balance - a.classification.balance);

  return {
    generatedAt: new Date().toISOString(),
    network, server, transport: transport.label,
    types: opts.types, gapLimit: opts.gapLimit,
    scanned, requests, durationMs: Date.now() - started,
    addresses: found, summary, aborted,
  };
}

// ─── Exportar ───────────────────────────────────────────────
// El informe NO incluye la xpub: con ella cualquiera vería tu wallet entera,
// incluidas las direcciones futuras. Las direcciones sueltas ya son públicas.

export function reportToJson(r: AuditReport): string {
  return JSON.stringify(r, null, 2);
}

export function reportToCsv(r: AuditReport): string {
  const head = ['estado', 'tipo', 'ruta', 'direccion', 'saldo_sats', 'recibidos', 'gastados', 'clave_expuesta', 'tx_exposicion', 'donde', 'verificada'];
  const rows = r.addresses.map(a => [
    STATUS_INFO[a.classification.status].label,
    SCRIPT_INFO[a.type].label,
    a.path,
    a.derived.address ?? `scripthash:${a.derived.scripthash}`,
    a.classification.balance,
    a.classification.received,
    a.classification.spent,
    a.classification.keyOnChain ? (a.derived.publicKeys?.join(' ') ?? a.derived.exposedKey) : '',
    a.evidence?.txid ?? '',
    a.evidence ? `${a.evidence.kind} ${a.evidence.index} · ${a.evidence.field}` : '',
    a.evidence ? (a.evidence.matches ? 'sí' : 'NO') : '',
  ]);
  return [head, ...rows].map(row => row.map(v => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n');
}
