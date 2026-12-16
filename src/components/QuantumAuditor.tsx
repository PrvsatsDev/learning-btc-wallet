/**
 * Quantum Exposure Auditor — ¿qué monedas de MI wallet tienen la clave pública
 * ya a la vista en la blockchain?
 *
 * Inspirado en keyhole (callebtc/keyhole). Pegas una xpub/zpub, las xpubs de los
 * cosignatarios de un multisig (p. ej. una cartera 2FA de Electrum) o un
 * descriptor (nunca una privada), se derivan las direcciones de cada tipo de
 * script, se consultan por scripthash a un servidor Esplora — idealmente por
 * Tor, desde el lado Rust de Tauri — y cada dirección se clasifica según si su
 * clave pública ya es visible. Cuando lo es, se localiza la tx exacta y se
 * comprueba que la clave que aparece en sus bytes es la que hemos derivado.
 *
 * Solo lectura: no firma ni mueve nada.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  parseAuditInput,
  MULTISIG_SCRIPT_TYPES,
  SCRIPT_INFO,
  SCRIPT_TYPES,
  SINGLE_SCRIPT_TYPES,
  STATUS_INFO,
  type AuditInput,
  type ExposureStatus,
  type ScriptType,
} from '../crypto/quantum-exposure';
import {
  checkTor,
  defaultServer,
  directTransport,
  isLocalNetworkHost,
  missingApiSuffix,
  reportToCsv,
  reportToJson,
  runQuantumAudit,
  torAvailable,
  torTransport,
  DEFAULT_TOR_PROXY,
  type AuditedAddress,
  type AuditReport,
  type ScanProgress,
} from '../api/quantumScan';
import { satsToBtc, type Network } from '../api/mempool';
import './QuantumAuditor.css';

/** zpub del vector oficial BIP84 (seed pública "abandon … about"): tiene historial real en mainnet. */
const EXAMPLE_ZPUB = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';

type TransportMode = 'tor' | 'direct';
type ServerMode = 'onion' | 'clearnet' | 'custom';

const STATUS_ORDER: ExposureStatus[] = ['peligro', 'reutilizada-saldo', 'expuesta-vacia', 'limpia', 'sin-uso'];

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function short(hex: string, n = 10): string {
  return hex.length > 2 * n + 1 ? `${hex.slice(0, n)}…${hex.slice(-n)}` : hex;
}

function download(name: string, content: string, mime: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function QuantumAuditor() {
  const tauri = torAvailable();

  // ─── Entrada ───
  const [keyText, setKeyText] = useState('');
  const debounced = useDebounced(keyText, 300);
  // El umbral m va atado al texto, como la selección de tipos: si cambias las
  // claves (y con ellas n), se vuelve al umbral por defecto.
  const [thresholdSel, setThresholdSel] = useState<{ for?: string; m?: number }>({});
  const threshold = thresholdSel.for === debounced ? thresholdSel.m : undefined;
  const setThreshold = (m: number) => setThresholdSel({ for: debounced, m });
  const parsed = useMemo<{ input?: AuditInput; error?: string }>(() => {
    if (!debounced.trim()) return {};
    try {
      return { input: parseAuditInput(debounced, { threshold }) };
    } catch (e) {
      return { error: (e as Error).message };
    }
  }, [debounced, threshold]);
  const input = parsed.input;

  const [testNet, setTestNet] = useState<Network>('testnet4');
  const network: Network | null = input ? (input.mainnet ? 'mainnet' : testNet) : null;

  // La selección de tipos pertenece al texto para el que se hizo: al cambiar de
  // clave se vuelve a los tipos sugeridos por su prefijo / descriptor. (Se ata al
  // texto y no al objeto parseado para que cambiar el umbral m no la borre.)
  const [typeSel, setTypeSel] = useState<{ for?: string; types: ScriptType[] }>({ types: [] });
  const types = typeSel.for === debounced ? typeSel.types : input?.types ?? [];
  const setTypes = (t: ScriptType[]) => setTypeSel({ for: debounced, types: t });
  const typeChoices = input?.multisig ? MULTISIG_SCRIPT_TYPES : SINGLE_SCRIPT_TYPES;
  const [gapLimit, setGapLimit] = useState(10);

  // ─── Transporte ───
  const [mode, setMode] = useState<TransportMode>(tauri ? 'tor' : 'direct');
  const [serverMode, setServerMode] = useState<ServerMode>(tauri ? 'onion' : 'clearnet');
  const [customServer, setCustomServer] = useState('');
  const [proxy, setProxy] = useState(DEFAULT_TOR_PROXY);
  const [isolate, setIsolate] = useState(true);
  const [directAck, setDirectAck] = useState(false);
  const [torState, setTorState] = useState<{ busy?: boolean; ok?: boolean; msg?: string }>({});

  const effectiveServerMode: ServerMode = mode === 'direct' && serverMode === 'onion' ? 'clearnet' : serverMode;
  const server = network
    ? effectiveServerMode === 'custom' ? customServer.trim() : defaultServer(network, effectiveServerMode === 'onion')
    : '';
  // Avisos para servidor propio: URL sin /api, y Tor apuntando a tu red local
  const apiHint = effectiveServerMode === 'custom' ? missingApiSuffix(server) : null;
  const torToLan = mode === 'tor' && effectiveServerMode === 'custom' && isLocalNetworkHost(server);

  // ─── Escaneo ───
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const needsAck = mode === 'direct' && network === 'mainnet' && effectiveServerMode !== 'custom';
  const canScan = !!input && types.length > 0 && !!server && !running && (!needsAck || directAck);

  async function handleCheckTor() {
    setTorState({ busy: true });
    try {
      const r = await checkTor(torTransport(proxy));
      setTorState({ ok: r.isTor, msg: r.isTor ? `Saliendo por Tor (IP de salida ${r.ip})` : `¡NO es Tor! El servidor vería ${r.ip}` });
    } catch (e) {
      setTorState({ ok: false, msg: String(e) });
    }
  }

  async function handleScan() {
    if (!input || !network) return;
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setRunning(true);
    setError(null);
    setReport(null);
    setProgress({ scanned: 0, requests: 0, inDanger: 0, current: 'empezando…' });
    try {
      const transport = mode === 'tor' ? torTransport(proxy) : directTransport();
      const r = await runQuantumAudit(input, network, transport, {
        server, types, gapLimit,
        concurrency: mode === 'tor' ? 4 : 2,
        isolatePerAddress: mode === 'tor' && isolate,
        signal: ctrl.signal,
        onProgress: setProgress,
      });
      setReport(r);
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    } finally {
      setRunning(false);
      abortRef.current = null;
    }
  }

  return (
    <div className="qa">
      <header className="qa-header">
        <span className="qa-phase-tag">Auditoría · solo lectura</span>
        <h1>Exposición cuántica</h1>
        <p className="qa-subtitle">
          Un ordenador cuántico grande podría sacar la clave privada de una <strong>clave pública</strong>, pero no de un
          <strong> hash</strong>. Aquí buscamos qué monedas de tu wallet tienen ya la clave pública a la vista en la blockchain.
          La comprobación no se hace solo con estadísticas: se localiza la transacción exacta y se verifica en sus bytes.
        </p>
      </header>

      <Concepts />

      {/* ─── Entrada ─── */}
      <section className="qa-panel">
        <h2>1 · Tu clave pública extendida (o las de tu multisig)</h2>
        <textarea
          className="qa-key"
          value={keyText}
          onChange={e => setKeyText(e.target.value)}
          placeholder={'zpub… / xpub… / ypub… / tpub…\nmultisig: una xpub por línea (p. ej. las 3 de una cartera 2FA de Electrum)\no un descriptor: wpkh([fp/84h/0h/0h]xpub…/<0;1>/*) · sh(sortedmulti(2,xpub…/<0;1>/*,…))'}
          spellCheck={false}
          autoComplete="off"
          rows={4}
          aria-label="xpub o descriptor"
        />
        <div className="qa-row">
          <button type="button" className="qa-chip" onClick={() => setKeyText(EXAMPLE_ZPUB)}>
            Ejemplo: zpub del vector BIP84 (seed pública)
          </button>
          <span className="qa-note">Solo claves públicas: con una xpub se ve, pero no se gasta. Las privadas se rechazan.</span>
        </div>
        {parsed.error && <div className="qa-status qa-status--error">{parsed.error}</div>}
        {input && (
          <div className="qa-parsed">
            <span><span className="qa-k">tipo</span> {input.source === 'descriptor' ? 'descriptor' : input.prefix}</span>
            {input.multisig && (
              <span>
                <span className="qa-k">multisig</span> {input.multisig.m}-de-{input.multisig.n}
                {input.multisig.sorted ? ' (claves ordenadas, sortedmulti)' : ' (orden del descriptor, multi)'}
              </span>
            )}
            <span><span className="qa-k">red</span> {input.mainnet ? 'mainnet' : 'testnet / signet'}</span>
            <span><span className="qa-k">cadenas</span> {input.chains.map(c => c.pathPrefix).join(' · ')}</span>
            {input.fingerprint && <span><span className="qa-k">fingerprint</span> {input.fingerprint}</span>}
            {!input.mainnet && (
              <span className="qa-toggle" role="group" aria-label="Red de pruebas">
                {(['testnet4', 'signet'] as Network[]).map(n => (
                  <button type="button" key={n} className={testNet === n ? 'active' : ''} onClick={() => setTestNet(n)}>{n}</button>
                ))}
              </span>
            )}
          </div>
        )}

        {input && (
          <>
            {input.multisig && !input.multisig.thresholdFixed && (
              <>
                <h3>Umbral del multisig</h3>
                <label className="qa-inline">
                  Firmas necesarias
                  <input type="number" min={1} max={input.multisig.n} value={input.multisig.m}
                    onChange={e => setThreshold(Math.max(1, Math.min(input.multisig!.n, Number(e.target.value) || 1)))} />
                  <span className="qa-note">
                    de {input.multisig.n}. El umbral forma parte del script: con otro m salen otras direcciones. Las carteras
                    2FA de Electrum (TrustedCoin) son siempre 2-de-3; en un multisig normal, Electrum lo indica en
                    «Información de la cartera».
                  </span>
                </label>
              </>
            )}

            <h3>Tipos de script a revisar</h3>
            <p className="qa-note">
              {input.typeFixed
                ? 'El descriptor fija el tipo de script.'
                : input.multisig
                  ? 'Electrum llama «p2sh» al P2SH multisig (también el de las carteras 2FA antiguas), «p2wsh-p2sh» al P2SH-P2WSH y «p2wsh» al P2WSH. Las claves se ordenan como hace Electrum, y cada dirección es xpub/0/i (recepción) o xpub/1/i (cambio) de cada cosignatario.'
                : input.prefix === 'xpub' || input.prefix === 'tpub'
                  ? 'Una xpub/tpub no dice qué direcciones genera tu wallet (se usa para BIP44, BIP84 y BIP86), así que por defecto se prueban todos.'
                  : `El prefijo ${input.prefix} indica ${SCRIPT_INFO[input.types[0]].label}. Puedes añadir otros: misma clave, otras direcciones.`}
            </p>
            <div className="qa-types">
              {typeChoices.map(t => (
                <label key={t} className={`qa-type ${types.includes(t) ? 'on' : ''} ${input.typeFixed ? 'fixed' : ''}`}>
                  <input
                    type="checkbox"
                    checked={types.includes(t)}
                    disabled={input.typeFixed}
                    onChange={e => setTypes(e.target.checked ? [...types, t] : types.filter(x => x !== t))}
                  />
                  <strong>{SCRIPT_INFO[t].label}</strong>
                  <span className={`qa-when qa-when--${SCRIPT_INFO[t].exposedWhen}`}>expone al {SCRIPT_INFO[t].exposedWhen}</span>
                </label>
              ))}
            </div>
            <label className="qa-inline">
              Gap limit
              <input type="number" min={1} max={100} value={gapLimit}
                onChange={e => setGapLimit(Math.max(1, Math.min(100, Number(e.target.value) || 1)))} />
              <span className="qa-note">direcciones vírgenes seguidas antes de dar una cadena por terminada (BIP44 propone 20)</span>
            </label>
          </>
        )}
      </section>

      {/* ─── Conexión ─── */}
      <section className="qa-panel">
        <h2>2 · Cómo preguntar sin delatarte</h2>
        <p className="qa-note">
          El servidor verá <strong>todas</strong> tus direcciones a la vez: puede deducir que son de la misma wallet. Con Tor
          al menos no sabrá desde qué IP preguntas, y con el aislamiento cada dirección sale por un circuito distinto.
        </p>
        <div className="qa-toggle qa-toggle--big" role="group" aria-label="Transporte">
          <button type="button" className={mode === 'tor' ? 'active' : ''} disabled={!tauri} onClick={() => setMode('tor')}>
            🧅 Tor (SOCKS5)
          </button>
          <button type="button" className={mode === 'direct' ? 'active' : ''} onClick={() => setMode('direct')}>
            Directo
          </button>
        </div>
        {!tauri && (
          <div className="qa-status qa-status--warn">
            Estás en el navegador: una página web no puede elegir proxy, así que Tor solo funciona en la app de escritorio
            (<code>npm run tauri dev</code>), donde las peticiones las hace Rust.
          </div>
        )}

        {mode === 'tor' && (
          <div className="qa-tor">
            <label className="qa-inline">
              Proxy
              <input value={proxy} onChange={e => setProxy(e.target.value)} spellCheck={false} />
              <span className="qa-note">9050 = servicio <code>tor</code> · 9150 = Tor Browser abierto</span>
            </label>
            <label className="qa-check">
              <input type="checkbox" checked={isolate} onChange={e => setIsolate(e.target.checked)} />
              Un circuito Tor por dirección (credenciales SOCKS distintas → IsolateSOCKSAuth)
            </label>
            <div className="qa-row">
              <button type="button" className="qa-btn qa-btn--ghost" onClick={handleCheckTor} disabled={torState.busy}>
                Comprobar que salgo por Tor
              </button>
              {torState.busy && <span className="qa-spinner" />}
              {torState.msg && <span className={torState.ok ? 'ok' : 'bad'}>{torState.msg}</span>}
            </div>
          </div>
        )}

        <div className="qa-servers">
          <span className="qa-k">Servidor Esplora</span>
          <div className="qa-toggle" role="group" aria-label="Servidor">
            <button type="button" className={effectiveServerMode === 'onion' ? 'active' : ''} disabled={mode !== 'tor'} onClick={() => setServerMode('onion')}>mempool.space .onion</button>
            <button type="button" className={effectiveServerMode === 'clearnet' ? 'active' : ''} onClick={() => setServerMode('clearnet')}>mempool.space</button>
            <button type="button" className={effectiveServerMode === 'custom' ? 'active' : ''} onClick={() => setServerMode('custom')}>Propio</button>
          </div>
          {effectiveServerMode === 'custom' && (
            <input className="qa-server-input" value={customServer} onChange={e => setCustomServer(e.target.value)}
              placeholder="http://tu-nodo.local:3006/api  (mempool/esplora propio)" spellCheck={false} />
          )}
          {server && effectiveServerMode !== 'custom' && <code className="qa-server-url">{server}</code>}
        </div>

        {apiHint && (
          <div className="qa-status qa-status--warn qa-row">
            <span>
              ¿Falta <code>/api</code>? Mempool (Umbrel, Start9…) sirve la web en la raíz y la API en <code>/api</code>:
              sin él, cada consulta devuelve la página HTML. (Un Esplora «puro», como el electrs de Blockstream, sí
              va en la raíz.)
            </span>
            <button type="button" className="qa-btn qa-btn--ghost" onClick={() => setCustomServer(apiHint)}>
              Usar {apiHint}
            </button>
          </div>
        )}

        {torToLan && (
          <div className="qa-status qa-status--warn qa-row">
            <span>
              Ese servidor está en tu red local, y Tor no llega ahí: la petición sale por un nodo de salida en otro país,
              que no ve tu LAN ni resuelve nombres <code>.local</code>. Con tu propio nodo no hay nadie de quien
              esconderse, así que lo normal es <strong>Directo</strong>. Si quieres Tor, usa el <code>.onion</code> de tu nodo.
            </span>
            <button type="button" className="qa-btn qa-btn--ghost" onClick={() => setMode('direct')}>
              Cambiar a Directo
            </button>
          </div>
        )}

        {needsAck && (
          <label className="qa-check qa-check--warn">
            <input type="checkbox" checked={directAck} onChange={e => setDirectAck(e.target.checked)} />
            Entiendo que mempool.space verá mi IP junto a todas las direcciones de esta wallet.
          </label>
        )}

        <div className="qa-row qa-actions">
          <button type="button" className="qa-btn" disabled={!canScan} onClick={handleScan}>Auditar</button>
          {running && <button type="button" className="qa-btn qa-btn--ghost" onClick={() => abortRef.current?.abort()}>Cancelar</button>}
          {progress && running && (
            <span className="qa-progress">
              <span className="qa-spinner" />
              {progress.scanned} direcciones · {progress.requests} peticiones · {progress.inDanger} en peligro · <code>{progress.current}</code>
            </span>
          )}
        </div>
        {error && <div className="qa-status qa-status--error">{error}</div>}
      </section>

      {report && <Report report={report} />}
    </div>
  );
}

// ─── Explicación ────────────────────────────────────────────

function Concepts() {
  return (
    <details className="qa-panel qa-concepts">
      <summary>¿Por qué importa dónde está la clave pública?</summary>
      <div className="qa-concepts-body">
        <p>
          Una clave de Bitcoin es un número secreto <code>d</code>; la pública es el punto <code>P = d·G</code> de la curva
          secp256k1. Ir de <code>d</code> a <code>P</code> es fácil; volver es el <em>problema del logaritmo discreto</em>,
          inviable para un ordenador clásico. El <strong>algoritmo de Shor</strong>, en un ordenador cuántico con suficientes
          qubits lógicos, lo resolvería: <strong>quien vea tu clave pública podría calcular tu privada</strong>.
        </p>
        <p>
          Contra un <em>hash</em> (HASH160 = RIPEMD-160 ∘ SHA-256) Shor no sirve, y Grover solo da una ventaja cuadrática.
          Así que lo que decide si una moneda está expuesta es <strong>cuándo aparece la clave pública en la cadena</strong>:
        </p>
        <table className="qa-table qa-table--concepts">
          <thead><tr><th>Script</th><th>La clave aparece…</th><th>Dónde</th></tr></thead>
          <tbody>
            {SCRIPT_TYPES.map(t => (
              <tr key={t}>
                <td><strong>{SCRIPT_INFO[t].label}</strong> <span className="qa-k">{SCRIPT_INFO[t].bip}</span></td>
                <td><span className={`qa-when qa-when--${SCRIPT_INFO[t].exposedWhen}`}>al {SCRIPT_INFO[t].exposedWhen}</span></td>
                <td><code>{SCRIPT_INFO[t].where}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
        <ul>
          <li>
            <strong>Taproot</strong> publica la <em>output key</em> <code>Q = P + t·G</code>. No es la clave interna, pero da
            igual: con la privada de <code>Q</code> se gasta por key-path sin saber nada más. Taproot cambió una pequeña
            privacidad cuántica por eficiencia y firmas Schnorr.
          </li>
          <li>
            <strong>Reutilizar direcciones</strong> anula la protección del hash: al gastar la primera moneda, la clave queda
            publicada y las demás que sigan en esa dirección están igual de expuestas que un P2PK.
          </li>
          <li>
            <strong>Multisig</strong> (P2SH / P2WSH) también esconde sus claves tras un hash, pero al gastar publica el script
            entero con <em>las n claves</em>, no solo las de quien firma. Las carteras <strong>2FA de Electrum</strong> son un
            multisig 2-de-3 (dos claves tuyas y una de TrustedCoin): para auditarlas hacen falta las tres xpubs juntas.
            Cada una por separado da direcciones de una firma que nunca has usado.
          </li>
          <li>
            <strong>Ataque en reposo vs. en tránsito.</strong> Este auditor busca lo expuesto <em>en reposo</em> (años a la
            vista). Pero al gastar, <em>cualquier</em> tipo de script difunde la clave por la mempool unos minutos; un atacante
            cuántico muy rápido podría adelantarse con un gasto rival. Contra eso solo protege un cambio de protocolo
            (hay propuestas en discusión, como BIP-360).
          </li>
          <li>
            <strong>Qué hacer con lo que sale "en peligro":</strong> mover esas monedas a una dirección nueva, nunca usada y de
            un tipo con hash (P2WPKH), y no volver a reutilizar direcciones. Este auditor no mueve nada: hazlo desde tu wallet.
          </li>
        </ul>
      </div>
    </details>
  );
}

// ─── Informe ────────────────────────────────────────────────

function Report({ report }: { report: AuditReport }) {
  const [open, setOpen] = useState<string | null>(null);
  const danger = report.summary['peligro'];
  const stamp = report.generatedAt.slice(0, 19).replace(/[:T]/g, '-');

  return (
    <section className="qa-panel qa-report">
      <div className="qa-report-head">
        <h2>3 · Informe</h2>
        <div className="qa-row">
          <button type="button" className="qa-btn qa-btn--ghost"
            onClick={() => download(`exposicion-cuantica-${stamp}.json`, reportToJson(report), 'application/json')}>JSON</button>
          <button type="button" className="qa-btn qa-btn--ghost"
            onClick={() => download(`exposicion-cuantica-${stamp}.csv`, reportToCsv(report), 'text/csv')}>CSV</button>
        </div>
      </div>
      {report.aborted && <div className="qa-status qa-status--warn">Escaneo cancelado: el informe es parcial.</div>}

      <div className={`qa-verdict ${danger.count ? 'bad' : 'ok'}`}>
        {danger.count
          ? <>⚠ <strong>{satsToBtc(danger.sats)} BTC</strong> en {danger.count} {danger.count === 1 ? 'dirección' : 'direcciones'} con la clave pública ya en la blockchain.</>
          : <>✓ Ninguna moneda con saldo tiene su clave pública a la vista.</>}
      </div>

      <div className="qa-cards">
        {STATUS_ORDER.map(s => (
          <div key={s} className={`qa-card qa-card--${s}`}>
            <span className="qa-card-label">{STATUS_INFO[s].label}</span>
            <span className="qa-card-value">{report.summary[s].count}</span>
            <span className="qa-card-sub">{s === 'sin-uso' ? 'direcciones vírgenes' : `${satsToBtc(report.summary[s].sats)} BTC`}</span>
          </div>
        ))}
      </div>
      <p className="qa-note">
        {report.scanned} direcciones consultadas con {report.requests} peticiones en {(report.durationMs / 1000).toFixed(1)} s ·{' '}
        {report.transport} · <code>{report.server}</code> · {report.network}. El informe exportado <strong>no incluye la xpub</strong>.
      </p>

      {report.addresses.length === 0
        ? <p className="qa-note">Ninguna dirección con historial dentro del gap limit.</p>
        : (
          <div className="qa-table-wrap">
            <table className="qa-table qa-table--addr">
              <thead>
                <tr><th>Estado</th><th>Tipo</th><th>Ruta</th><th>Dirección</th><th className="num">Saldo</th><th className="num">Rec./Gast.</th><th>Clave en la cadena</th></tr>
              </thead>
              <tbody>
                {report.addresses.map(a => {
                  const id = `${a.type}:${a.path}`;
                  return (
                    <AddressRows key={id} a={a} open={open === id} onToggle={() => setOpen(open === id ? null : id)} />
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
    </section>
  );
}

function AddressRows({ a, open, onToggle }: { a: AuditedAddress; open: boolean; onToggle: () => void }) {
  const c = a.classification;
  const ev = a.evidence;
  return (
    <>
      <tr className={`qa-tr ${open ? 'open' : ''}`} onClick={onToggle}>
        <td data-label="Estado"><span className={`qa-badge qa-badge--${c.status}`}>{STATUS_INFO[c.status].label}</span></td>
        <td data-label="Tipo">{SCRIPT_INFO[a.type].label}</td>
        <td data-label="Ruta" className="qa-path"><code>{a.path}</code></td>
        <td data-label="Dirección"><code>{a.derived.address ?? `scripthash ${short(a.derived.scripthash, 6)}`}</code></td>
        <td data-label="Saldo" className="num">{c.balance ? satsToBtc(c.balance) : '—'}</td>
        <td data-label="Rec./Gast." className="num">{c.received}/{c.spent}</td>
        <td data-label="Clave">
          {c.keyOnChain
            ? ev ? <span className={ev.matches ? 'ok' : 'bad'}>{ev.matches ? '✓' : '✗'} {ev.kind === 'output' ? `output ${ev.index}` : `input ${ev.index} · ${ev.field}`}</span>
              : <span className="warn">sí (tx fuera de la página descargada)</span>
            : <span className="qa-k">oculta tras el hash</span>}
        </td>
      </tr>
      {open && (
        <tr className="qa-detail">
          <td colSpan={7}>
            <p>{c.reason}</p>
            <dl>
              {a.derived.publicKeys ? (
                <>
                  <dt>Claves públicas ({a.derived.publicKeys.length}, en el orden del script)</dt>
                  <dd>{a.derived.publicKeys.map(k => <code key={k} className="wrap">{k}</code>)}</dd>
                  <dt>{a.type === 'p2sh-multi' ? 'redeemScript' : 'witnessScript'} (lo que se publica al gastar)</dt>
                  <dd><code className="wrap">{a.derived.exposedKey}</code></dd>
                </>
              ) : (
                <><dt>Clave pública derivada</dt><dd><code className="wrap">{a.derived.publicKey}</code></dd></>
              )}
              {a.type === 'p2tr' && <><dt>Output key Q (la que se publica)</dt><dd><code className="wrap">{a.derived.exposedKey}</code></dd></>}
              <dt>scriptPubKey</dt><dd><code className="wrap">{a.derived.scriptPubKey}</code></dd>
              {ev && (
                <>
                  <dt>Tx donde se ve</dt>
                  <dd>
                    <code className="wrap">{ev.txid}</code>
                    {ev.confirmed ? `bloque ${ev.blockHeight}` : 'en mempool (aún sin confirmar)'} ·{' '}
                    {ev.kind === 'output' ? `output ${ev.index}` : `input ${ev.index}, ${ev.field}`}
                  </dd>
                  <dt>{a.derived.publicKeys ? 'Script tal cual aparece en la tx' : 'Clave tal cual aparece en la tx'}</dt>
                  <dd>
                    <code className="wrap">{ev.foundKey}</code>
                    <span className={ev.matches ? 'ok' : 'bad'}>
                      {ev.matches
                        ? a.derived.publicKeys ? '✓ coincide byte a byte con el derivado de tus xpubs: las n claves quedaron publicadas' : '✓ coincide byte a byte con la derivada de tu xpub'
                        : '✗ no coincide con la derivada'}
                    </span>
                  </dd>
                </>
              )}
              {a.utxos.length > 0 && (
                <>
                  <dt>Monedas vivas (UTXOs)</dt>
                  <dd>
                    {a.utxos.map(u => (
                      <div key={`${u.txid}:${u.vout}`}><code>{short(u.txid, 8)}:{u.vout}</code> {satsToBtc(u.value)} BTC{u.confirmed ? '' : ' (mempool)'}</div>
                    ))}
                  </dd>
                </>
              )}
            </dl>
            <button type="button" className="qa-btn qa-btn--ghost"
              onClick={e => { e.stopPropagation(); void navigator.clipboard.writeText(a.derived.publicKeys?.join('\n') ?? a.derived.exposedKey); }}>
              {a.derived.publicKeys ? 'Copiar las claves públicas' : `Copiar clave ${a.type === 'p2tr' ? 'Q' : 'pública'}`}
            </button>
          </td>
        </tr>
      )}
    </>
  );
}
