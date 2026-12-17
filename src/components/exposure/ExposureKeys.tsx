import { useMemo, useState } from 'react';
import { generateMnemonic } from '../../crypto/hdwallet';
import { accountContext, buildKeyPipeline, deriveLeaf, p2wpkhOf, hex64, type AccountContext } from '../../crypto/address-exposure';
import { compressPublicKey } from '../../crypto/secp256k1';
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

  // Resumen: tres hijas de la rama elegida
  const kids = useMemo(() => [0, 1, 2].map(i => {
    const leaf = deriveLeaf(ctx.account, branch, i);
    return {
      path: `/${branch}/${i}`,
      priv: hex64(leaf.privateKey),
      pub: compressPublicKey(leaf.publicKey),
      address: p2wpkhOf(leaf.publicKey).address,
    };
  }), [ctx, branch]);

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

      <Section label="De un vistazo" title="Todo el camino en un diagrama">
        <div className="ax-sum">
          <div className="ax-sum-seed ax-mini ax-mini--secret">
            <span className="ax-mini-title">Frase semilla</span>
            <span className="ax-mini-sub">{p.words.slice(0, 3).join(' ')}…</span>
          </div>
          <div className="ax-sum-a1 ax-sum-arrow">→</div>
          <div className="ax-sum-mast ax-mini ax-mini--secret">
            <span className="ax-mini-title">Clave maestra</span>
            <span className="ax-mini-sub ax-mono">m</span>
          </div>

          {/* Ramificación: m ┬→ cuenta 0 / └→ cuenta 1 */}
          <div className="ax-sum-br ax-sum-br0" aria-hidden="true">
            <span className="ax-sum-br-label">84'/0'/0'</span>
            <span className="ax-sum-br-arm" />
          </div>
          <div className="ax-sum-br ax-sum-br1" aria-hidden="true">
            <span className="ax-sum-br-label">84'/0'/1'</span>
            <span className="ax-sum-br-arm" />
          </div>

          <div className="ax-sum-acc0 ax-acct">
            <div className="ax-acct-head">
              <span>Cuenta 0</span>
              <span className="ax-mono">m/84'/0'/0'</span>
            </div>
            <div className="ax-acct-grid">
              <div className="ax-sum-xprv ax-mini ax-mini--secret">
                <span className="ax-mini-title">xprv de la cuenta</span>
                <span className="ax-mini-sub">firma</span>
              </div>
              <div className="ax-sum-g1 ax-sum-arrow ax-sum-g">×G<br />→</div>
              <div className="ax-sum-xpub ax-mini ax-mini--private">
                <span className="ax-mini-title">xpub de la cuenta</span>
                <span className="ax-mini-sub">mira</span>
              </div>
              <div className="ax-sum-d1 ax-sum-arrow">↓<span className="ax-sum-note">{branch === 0 ? '/0 recibir' : '/1 cambio'}</span></div>
              <div className="ax-sum-d2 ax-sum-arrow">↓<span className="ax-sum-note">sin privada</span></div>
              <div className="ax-sum-kids">
                {kids.map(k => (
                  <div key={k.path} className="ax-sum-kid">
                    <div className="ax-mini ax-mini--secret">
                      <span className="ax-mini-title">Privada {k.path}</span>
                      <span className="ax-mini-sub ax-mono">{short(k.priv, 6, 4)}</span>
                    </div>
                    <div className="ax-sum-arrow ax-sum-g ax-sum-kid-g">×G<br />→</div>
                    <div className="ax-sum-kid-right">
                      <div className="ax-mini ax-mini--public-spend">
                        <span className="ax-mini-title">Pública {k.path}</span>
                        <span className="ax-mini-sub ax-mono">{short(k.pub, 6, 4)}</span>
                      </div>
                      <div className="ax-sum-arrow ax-sum-kid-down">↓<span className="ax-sum-note">HASH160 + bech32</span></div>
                      <div className="ax-mini ax-mini--public">
                        <span className="ax-mini-title">Dirección {k.path}</span>
                        <span className="ax-mini-sub ax-mono">{short(k.address, 8, 6)}</span>
                      </div>
                    </div>
                  </div>
                ))}
                <div className="ax-sum-kid ax-sum-kid--more">
                  <span className="ax-sum-dots">⋮</span>
                  <span />
                  <span className="ax-sum-dots">⋮</span>
                  <span className="ax-sum-note ax-sum-more-note">/{branch}/3, /{branch}/4, … sin fin</span>
                </div>
              </div>
            </div>
          </div>

          <div className="ax-sum-acc1 ax-acct ax-acct--ghost">
            <div className="ax-acct-head">
              <span>Cuenta 1</span>
              <span className="ax-mono">m/84'/0'/1'</span>
            </div>
            <p className="ax-acct-text">
              Otra rama del mismo árbol, con la misma estructura: su propia xprv y xpub, sus ramas
              /0 y /1 y sus direcciones, sin ninguna relación visible con las de la cuenta 0. Por la
              frontera hardened, la xpub de la cuenta 0 no llega hasta aquí.
            </p>
          </div>

          <div className="ax-sum-more">
            <span className="ax-sum-dots">⋮</span>
            <span className="ax-sum-note">más cuentas: 2', 3'…</span>
          </div>
        </div>
        <p className="ax-text" style={{ fontSize: '0.84rem', marginTop: '0.85rem', color: '#94a3b8' }}>
          La columna de la izquierda firma; la de la derecha solo mira. Las dos columnas bajan en paralelo
          y cada privada tiene su pública enfrente: la xpub llega a las mismas públicas sin tocar ninguna privada.
        </p>
      </Section>

      <GuideFooter step="exp-keys" />
    </div>
  );
}
