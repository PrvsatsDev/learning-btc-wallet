import { useMemo, useState } from 'react';
import { generateMnemonic } from '../../crypto/hdwallet';
import { accountContext, buildKeyPipeline, deriveLeaf, p2wpkhOf, type AccountContext } from '../../crypto/address-exposure';
import { GuideHeader, GuideFooter, Section, Legend, Tech, Takeaways } from './shared';
import { demoContext, short } from './guide';

/**
 * 1 · De la semilla a la dirección.
 *
 * Escalera de dos columnas: a la izquierda lo que FIRMA (privadas), a la derecha
 * lo que MIRA (públicas). Cada fila se une con "×G" (multiplicar por el punto
 * generador de secp256k1). Por encima de la frontera hardened solo se puede
 * bajar por la izquierda; por debajo, también por la derecha (eso es la xpub).
 */
export function ExposureKeys() {
  const [ctx, setCtx] = useState<AccountContext>(() => demoContext());
  const [isDemo, setIsDemo] = useState(true);
  const [branch, setBranch] = useState<0 | 1>(0);
  const [index, setIndex] = useState(0);

  const p = useMemo(() => buildKeyPipeline(ctx, branch, index), [ctx, branch, index]);

  const firstAddrs = useMemo(() => {
    const rows: { branch: 0 | 1; index: number; address: string }[] = [];
    for (const b of [0, 1] as const) {
      for (let i = 0; i < 4; i++) rows.push({ branch: b, index: i, address: p2wpkhOf(deriveLeaf(ctx.account, b, i).publicKey).address });
    }
    return rows;
  }, [ctx]);

  const newSeed = () => {
    // Solo en memoria, mientras la pestaña esté abierta: nunca se guarda.
    setCtx(accountContext(generateMnemonic().words));
    setIsDemo(false);
    setIndex(0);
  };

  return (
    <div className="ax-page">
      <GuideHeader step="exp-keys" title="De la semilla a la dirección">
        Doce palabras generan infinitas direcciones. Pero no todo lo que hay por el camino es
        igual de secreto: hay cosas que te permiten <strong>gastar</strong>, cosas que solo
        permiten <strong>mirar</strong>, y cosas que acaban publicadas en la cadena. Los colores
        de esta guía siempre significan lo mismo:
      </GuideHeader>

      <Legend />

      <Section label="Pruébalo" title="Elige una dirección">
        <div className="ax-controls">
          <div className="ax-control">
            Rama
            <div className="ax-seg">
              <button className={branch === 0 ? 'is-on' : ''} onClick={() => setBranch(0)}>/0 recibir</button>
              <button className={branch === 1 ? 'is-on' : ''} onClick={() => setBranch(1)}>/1 cambio</button>
            </div>
          </div>
          <div className="ax-control">
            Índice
            <div className="ax-stepper">
              <button className="ax-btn" onClick={() => setIndex(i => Math.max(0, i - 1))} disabled={index === 0}>−</button>
              <span className="ax-stepper-val">{index}</span>
              <button className="ax-btn" onClick={() => setIndex(i => i + 1)}>+</button>
            </div>
          </div>
          <div className="ax-control">
            {isDemo
              ? <button className="ax-btn ax-btn--ghost" onClick={newSeed}>🎲 Otra semilla aleatoria</button>
              : <button className="ax-btn ax-btn--ghost" onClick={() => { setCtx(demoContext()); setIsDemo(true); setIndex(0); }}>↺ Volver a la de ejemplo</button>}
          </div>
        </div>
        <p className="ax-text" style={{ fontSize: '0.82rem', color: '#94a3b8' }}>
          {isDemo
            ? 'Semilla de ejemplo de BIP84 (pública, la usan todos los tests): las direcciones coinciden con las del estándar.'
            : 'Semilla aleatoria generada en tu navegador. Vive solo en memoria: no se guarda en ningún sitio.'}
        </p>
      </Section>

      <Section className="ax-flow-section">
        <div className="ax-flow">
          {/* Semilla */}
          <div className="ax-card ax-card--secret">
            <div className="ax-card-title">Frase semilla <span className="ax-tag ax-tag--secret">secreto</span></div>
            <div className="ax-card-sub">El único backup que necesitas. Todo lo de abajo sale de aquí, siempre igual.</div>
            <div className="ax-words">
              {p.words.map((w, i) => <span key={i} className="ax-word"><i>{i + 1}</i>{w}</span>)}
            </div>
          </div>

          <Tech>
            <div className="ax-arrow">PBKDF2-HMAC-SHA512 · 2048 rondas · sal "mnemonic" (+ passphrase)</div>
            <div className="ax-card ax-card--muted">
              <div className="ax-card-title">Seed binaria (512 bits)</div>
              <span className="ax-mono">{short(p.seedHex, 24, 16)}</span>
            </div>
            <div className="ax-arrow">HMAC-SHA512(clave = "Bitcoin seed", seed) → 32 B de clave + 32 B de chain code</div>
          </Tech>
          <div className="ax-arrow ax-arrow--strong">genera</div>

          {/* Escalera */}
          <div className="ax-ladder-head">
            <div className="is-priv">🔑 Firma (privadas)</div>
            <div />
            <div className="is-pub">👁 Mira (públicas)</div>
          </div>

          <div className="ax-ladder-row">
            <div className="ax-card ax-card--secret">
              <div className="ax-card-title">Clave maestra <span className="ax-mono" style={{ display: 'inline', margin: 0 }}>m</span></div>
              <div className="ax-card-sub">"Maestra" y "extendida" a la vez: clave + chain code = xprv.</div>
              <span className="ax-mono">{short(p.master.privateKeyHex, 10, 6)}</span>
              <Tech><span className="ax-mono">chain code {short(p.master.chainCodeHex, 8, 6)}</span></Tech>
            </div>
            <div className="ax-times-g">×G</div>
            <div className="ax-card ax-card--muted">
              <div className="ax-card-title">Pública maestra</div>
              <div className="ax-card-sub">Existe, pero casi nadie la usa: no sirve para bajar por el árbol (ver abajo).</div>
              <Tech><span className="ax-mono">{short(p.master.publicKeyHex, 10, 6)}</span></Tech>
            </div>
          </div>

          <div className="ax-ladder-gap">
            <div className="ax-arrow ax-arrow--strong">84' / 0' / 0'<br /><span style={{ fontWeight: 400, color: '#94a3b8' }}>propósito · moneda · cuenta</span></div>
            <div />
            <div className="ax-blocked"><b>✕</b>no se puede bajar<br />sin la privada</div>
          </div>

          <div className="ax-frontier"><span>Frontera hardened ( ' )</span></div>

          <div className="ax-ladder-row">
            <div className="ax-card ax-card--secret">
              <div className="ax-card-title">xprv de la cuenta</div>
              <div className="ax-card-sub">{p.account.path}</div>
              <span className="ax-mono">{short(p.account.privateKeyHex, 10, 6)}</span>
            </div>
            <div className="ax-times-g">×G</div>
            <div className="ax-card ax-card--private">
              <div className="ax-card-title">xpub de la cuenta <span className="ax-tag ax-tag--private">privada, no secreta</span></div>
              <div className="ax-card-sub">Lo que exportas a Sparrow o a una wallet watch-only. Genera todas las direcciones de abajo, pero no puede firmar.</div>
              <span className="ax-mono">{short(p.account.xpub, 14, 8)}</span>
              <Tech>Una zpub es la misma clave con otro prefijo de versión (pista de que son direcciones bc1q).</Tech>
            </div>
          </div>

          <div className="ax-ladder-gap">
            <div className="ax-arrow">/{branch} {branch === 0 ? 'recibir' : 'cambio'}</div>
            <div />
            <div className="ax-arrow">/{branch} {branch === 0 ? 'recibir' : 'cambio'}</div>
          </div>

          <Tech>
            <div className="ax-ladder-row">
              <div className="ax-card ax-card--muted">
                <div className="ax-card-title">Nodo de rama</div>
                <span className="ax-mono">{p.chain.path}</span>
              </div>
              <div className="ax-times-g">×G</div>
              <div className="ax-card ax-card--muted">
                <div className="ax-card-title">Nodo de rama (público)</div>
                <span className="ax-mono">{short(p.chain.publicKeyHex, 8, 6)}</span>
              </div>
            </div>
            <div className="ax-ladder-gap">
              <div className="ax-arrow">/{index}</div><div /><div className="ax-arrow">/{index}</div>
            </div>
          </Tech>

          <div className="ax-ladder-row">
            <div className="ax-card ax-card--secret">
              <div className="ax-card-title">Privada hija <span className="ax-tag ax-tag--secret">firma</span></div>
              <div className="ax-card-sub">{p.leaf.path}. Firma <strong>solo</strong> las monedas de esta dirección.</div>
              <span className="ax-mono">{short(p.leaf.privateKeyHex, 10, 6)}</span>
            </div>
            <div className="ax-times-g">×G</div>
            <div className="ax-card ax-card--public-spend">
              <div className="ax-card-title">Pública hija <span className="ax-tag ax-tag--public-spend">al gastar</span></div>
              <div className="ax-card-sub">No está en la dirección. Aparece en la cadena el día que gastas.</div>
              <span className="ax-mono">{short(p.leaf.publicKeyHex, 10, 6)}</span>
            </div>
          </div>

          <div className="ax-address-out">
            <div className="ax-col">
              <div className="ax-arrow ax-arrow--strong">HASH160<Tech inline><br />RIPEMD160(SHA256(·))</Tech></div>
              <div className="ax-card ax-card--public">
                <div className="ax-card-title">Hash de la pública (20 bytes)</div>
                <span className="ax-mono">{p.hash160}</span>
              </div>
              <div className="ax-arrow">codificar<Tech inline> en bech32 (BIP173)</Tech></div>
              <div className="ax-card ax-card--public">
                <div className="ax-card-title">Dirección <span className="ax-tag ax-tag--public">pública</span></div>
                <div className="ax-address-big">{p.address}</div>
              </div>
            </div>
          </div>
        </div>

        <div className="ax-world">
          <div className="ax-world-box">
            <h4>🌍 Lo que el mundo ve cuando recibes</h4>
            <p className="ax-text" style={{ fontSize: '0.84rem' }}>
              Solo el output, con el <span style={{ color: 'var(--ax-chain)' }}>hash</span> como candado:
            </p>
            <span className="ax-mono" style={{ color: 'var(--ax-chain)' }}>OP_0 {p.hash160}</span>
            <Tech>scriptPubKey en bytes: <span className="ax-mono">{p.scriptPubKey}</span></Tech>
          </div>
          <div className="ax-world-box">
            <h4>🔐 Lo que nunca sale de tu wallet</h4>
            <p className="ax-text" style={{ fontSize: '0.84rem' }}>
              La semilla y las privadas. Ni siquiera al gastar: lo que se publica es una
              <em> firma</em> hecha con la privada, más la <span style={{ color: 'var(--ax-pub)' }}>pública</span> para
              comprobarla.
            </p>
          </div>
        </div>
      </Section>

      <Section label="Misma semilla, infinitas direcciones" title="Tus primeras direcciones">
        <p>
          Cada índice da una dirección distinta que no se parece en nada a la anterior. Desde
          fuera es imposible saber que son de la misma wallet… salvo que las mezcles al gastar
          (lo veremos en el paso 4). Pulsa una fila para verla arriba.
        </p>
        <table className="ax-addr-table" style={{ marginTop: '0.75rem' }}>
          <thead><tr><th>Ruta</th><th>Dirección</th></tr></thead>
          <tbody>
            {firstAddrs.map(r => (
              <tr
                key={`${r.branch}/${r.index}`}
                className={r.branch === branch && r.index === index ? 'is-sel' : ''}
                onClick={() => { setBranch(r.branch); setIndex(r.index); }}
              >
                <td className="ax-mono" style={{ color: '#94a3b8', whiteSpace: 'nowrap' }}>…/{r.branch}/{r.index}</td>
                <td className="ax-mono">{r.address}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <Tech>
          La rama <code>/0</code> es para direcciones que das a otros; la <code>/1</code>, para el
          cambio que te devuelves a ti mismo. Es una convención de BIP44/84 para que tu wallet
          sepa qué es un cobro y qué es un cambio, no una regla del protocolo.
        </Tech>
      </Section>

      <Takeaways items={[
        <>La <strong>semilla</strong> genera la <strong>clave maestra</strong> (maestra y extendida a la vez). De ella salen infinitas <strong>privadas hijas</strong>, y cada una tiene su <strong>pública</strong> (×G).</>,
        <>La <strong>dirección SegWit es un hash de la pública</strong>, no la pública. Al recibir, la cadena solo ve el hash.</>,
        <>La <strong>xpub</strong> de tu cuenta genera todas tus direcciones, pero no puede gastar. Por encima de ella (la parte con <code>'</code>) no se puede subir sin la privada.</>,
      ]} />

      <GuideFooter step="exp-keys" />
    </div>
  );
}
