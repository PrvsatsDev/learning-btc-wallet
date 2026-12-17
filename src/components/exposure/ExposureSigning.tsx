import { useMemo, useState } from 'react';
import { deriveChild } from '../../crypto/hdwallet';
import { getPublicKey, compressPublicKey } from '../../crypto/secp256k1';
import {
  deriveLeaf, p2wpkhOf, hash160Hex, recoverParentPrivateKey, hex64,
  blastRadius, BLAST_TREE, type LeakScenario, type Attacker, type NodeFate, type BlastNode,
} from '../../crypto/address-exposure';
import { hexToBytes } from '../../crypto/ecdsa';
import { GuideHeader, GuideFooter, Section, Tech, Takeaways } from './shared';
import { demoContext, short } from './guide';

const SCENARIOS: { id: LeakScenario; title: string; desc: string }[] = [
  { id: 'child-key', title: 'Una privada hija', desc: 'Malware que roba una clave, o alguien que rompe una pública expuesta (cuántico o un ataque clásico nuevo).' },
  { id: 'xpub', title: 'Tu xpub', desc: 'La pegaste en un servidor, en un explorador o en una wallet de terceros.' },
  { id: 'xpub-child', title: 'xpub + una privada hija', desc: 'Las dos cosas a la vez, aunque sean de sitios distintos.' },
  { id: 'seed', title: 'La semilla', desc: 'Foto de las palabras, phishing, entropía débil…' },
];

const FATE_ICON: Record<NodeFate, string> = { safe: '', watched: '👁', lost: '💀' };

function explain(s: LeakScenario, a: Attacker) {
  switch (s) {
    case 'child-key':
      return <>Cae <strong>solo esa dirección</strong>. Con una privada hija no se puede calcular ni la de al lado ni la de arriba: el HMAC de la derivación no se puede "deshacer" sin el chain code del padre.</>;
    case 'xpub':
      return a === 'classic'
        ? <>Con los ataques clásicos conocidos públicamente <strong>no pueden gastar nada</strong>, pero ven <strong>todas</strong> tus direcciones de esa cuenta, pasadas y futuras: saldo, historial y a quién pagas. Es una fuga de privacidad, no de fondos… salvo que las sospechas de diciembre de 2026 sobre las curvas de 256 bits se confirmen: entonces se parecería al caso de la derecha.</>
        : <>La xpub <em>es una clave pública</em>. Quien pueda resolver el logaritmo discreto (un ordenador cuántico suficientemente grande, o un ataque clásico nuevo si se confirman las sospechas de 2026) saca la privada de la cuenta y, con ella, <strong>todas</strong> las hijas, aunque nunca hayas gastado ni reutilizado nada. Las demás cuentas se salvan gracias a la frontera hardened.</>;
    case 'xpub-child':
      return <>Esta es la sorpresa: <strong>cae toda la cuenta</strong>, con un ordenador normal. La xpub aporta el chain code, y con él se despeja la privada del padre a partir de la hija (abajo tienes la cuenta hecha con números reales). La cuenta 1 sobrevive porque está al otro lado de una derivación hardened.</>;
    case 'seed':
      return <>Se acabó: con la semilla se regenera el árbol entero, todas las cuentas y todos los tipos de dirección.</>;
  }
}

function Node({ n, fate, label }: { n: BlastNode; fate: NodeFate; label?: string }) {
  return (
    <span className={`ax-node ax-node--${fate}`} title={n.label}>
      {label ?? n.label}
      {FATE_ICON[fate] && <span className="ax-node-icon">{FATE_ICON[fate]}</span>}
    </span>
  );
}

export function ExposureSigning() {
  const ctx = demoContext();

  // ─── Parte A: una tx con dos inputs de direcciones distintas ───
  const keys = useMemo(() => [0, 1].map(i => {
    const leaf = deriveLeaf(ctx.account, 0, i);
    return { name: i === 0 ? 'A' : 'B', path: `…/0/${i}`, pub: compressPublicKey(leaf.publicKey), ...p2wpkhOf(leaf.publicKey) };
  }), [ctx]);
  // Qué pública presenta cada input (para probar a abrir A con la llave de B)
  const [presented, setPresented] = useState<[number, number]>([0, 1]);

  // ─── Parte B: el árbol de daños ───
  const [scenario, setScenario] = useState<LeakScenario>('child-key');
  const [attacker, setAttacker] = useState<Attacker>('classic');
  const fate = blastRadius(scenario, attacker);
  const byId = (id: string) => BLAST_TREE.find(n => n.id === id)!;

  // Recuperación real: xpub de la cuenta + privada de /0/0 → privada de la cuenta
  const recovery = useMemo(() => {
    const recv = deriveChild(ctx.account, 0, false);
    const leaf = deriveChild(recv, 0, false);
    const step1 = recoverParentPrivateKey(recv.publicKey, recv.chainCode, leaf.privateKey, 0, getPublicKey);
    const step2 = recoverParentPrivateKey(ctx.account.publicKey, ctx.account.chainCode, BigInt('0x' + step1.recoveredPrivateKeyHex), 0, getPublicKey);
    return {
      leafPriv: hex64(leaf.privateKey),
      step1, step2,
      matchesReal: step2.recoveredPrivateKeyHex === hex64(ctx.account.privateKey),
    };
  }, [ctx]);

  return (
    <div className="ax-page">
      <GuideHeader step="exp-signing" title="Quién firma, y qué cae si algo se filtra">
        Cuando gastas no firma la clave maestra: cada moneda se firma con la privada de
        <em> su</em> dirección. Eso hace que, en principio, el daño de una clave filtrada se quede
        en esa dirección. En principio.
      </GuideHeader>

      <Section label="Parte A" title="Cada input lleva su propia llave">
        <p>
          Una transacción que gasta una moneda de <strong>A</strong> y otra de <strong>B</strong>.
          Cada input tiene que abrir el candado del output que gasta. El candado se publicó al
          recibir; la llave se publica ahora, en el <em>witness</em>.
        </p>
        <div className="ax-sigtx" style={{ marginTop: '0.85rem' }}>
          {keys.map((k, i) => {
            const shown = keys[presented[i]];
            const hashOk = hash160Hex(hexToBytes(shown.pub)) === k.hash160;
            return (
              <div key={k.name} className="ax-input-card">
                <h4><span>Input {i}: moneda de {k.name}</span><span className="ax-mono" style={{ color: '#94a3b8' }}>{k.path}</span></h4>
                <div className="ax-slot ax-slot--lock">
                  <div className="ax-slot-label">🔒 Candado (output anterior)</div>
                  <span className="ax-mono">OP_0 <span style={{ color: 'var(--ax-chain)' }}>{short(k.hash160, 10, 6)}</span></span>
                </div>
                <div className="ax-slot ax-slot--key">
                  <div className="ax-slot-label">
                    🗝 Llave (witness)
                    <select
                      value={presented[i]}
                      onChange={e => {
                        const v = Number(e.target.value);
                        setPresented(p => (i === 0 ? [v, p[1]] : [p[0], v]));
                      }}
                    >
                      <option value={0}>pública de A</option>
                      <option value={1}>pública de B</option>
                    </select>
                  </div>
                  <span className="ax-mono">&lt;firma&gt; <span style={{ color: 'var(--ax-pub)' }}>{short(shown.pub, 10, 6)}</span></span>
                </div>
                <ul className="ax-checks">
                  <li className={hashOk ? 'ok' : 'ko'}>
                    <span>{hashOk ? '✓' : '✗'}</span>
                    <span>HASH160(pública) {hashOk ? '=' : '≠'} hash del candado</span>
                  </li>
                  <li className={hashOk ? 'ok' : 'ko'}>
                    <span>{hashOk ? '✓' : '✗'}</span>
                    <span>{hashOk ? 'La firma cuadra con esa pública' : 'Ni se llega a mirar la firma: el nodo rechaza la tx'}</span>
                  </li>
                </ul>
                {hashOk && <div className="ax-signer">Firmado con la privada de <strong>{k.name}</strong> ({k.path}). Ni la maestra ni la xpub aparecen en ningún sitio.</div>}
              </div>
            );
          })}
        </div>
        <p style={{ marginTop: '0.85rem' }}>
          Prueba a cambiar la llave de un input: con la pública de otra dirección el hash no
          coincide, y la transacción es inválida. <strong>Cada moneda solo la abre su clave.</strong>
        </p>
        <Tech>
          El orden real de comprobación de P2WPKH (BIP141): el nodo toma la pública del witness,
          comprueba que su HASH160 coincide con el programa de 20 bytes del output y luego
          ejecuta el equivalente a <code>OP_CHECKSIG</code> sobre el sighash BIP143. La firma es ECDSA
          en DER, 71-72 bytes con el byte de sighash.
        </Tech>
      </Section>

      <Section label="Parte B" title="¿Qué cae si se filtra…?">
        <div className="ax-scenarios">
          {SCENARIOS.map(s => (
            <button key={s.id} className={`ax-scenario ${scenario === s.id ? 'is-on' : ''}`} onClick={() => setScenario(s.id)}>
              <strong>{s.title}</strong>
              {s.desc}
            </button>
          ))}
        </div>

        {scenario === 'xpub' && (
          <div className="ax-controls">
            <div className="ax-control">
              Atacante
              <div className="ax-seg">
                <button className={attacker === 'classic' ? 'is-on' : ''} onClick={() => setAttacker('classic')}>💻 Clásico</button>
                <button className={attacker === 'quantum' ? 'is-on' : ''} onClick={() => setAttacker('quantum')}>⚛️ Cuántico</button>
              </div>
            </div>
          </div>
        )}

        <div className="ax-tree">
          <Node n={byId('m')} fate={fate['m']} label="m (maestra)" />
          <div className="ax-frontier-mini">frontera hardened: 84' / 0' / cuenta'</div>
          <div className="ax-tree-accounts">
            {([0, 1] as const).map(a => (
              <div key={a} className="ax-tree-account">
                <Node n={byId(`a${a}`)} fate={fate[`a${a}`]} label={`cuenta ${a}  ·  m/84'/0'/${a}'`} />
                <div className="ax-tree-chains">
                  {(['0', '1'] as const).map(c => (
                    <div key={c} className="ax-tree-chain">
                      <Node n={byId(`a${a}/${c}`)} fate={fate[`a${a}/${c}`]} />
                      <div className="ax-tree-leaves">
                        {BLAST_TREE.filter(n => n.level === 'leaf' && n.account === a && n.id.startsWith(`a${a}/${c}/`)).map(n => (
                          <Node key={n.id} n={n} fate={fate[n.id]} />
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="ax-legend" style={{ marginTop: '0.85rem', marginBottom: 0 }}>
          <span className="ax-legend-item"><span className="ax-node ax-node--safe">a salvo</span></span>
          <span className="ax-legend-item"><span className="ax-node ax-node--watched">vigilada 👁</span> ven saldo e historial</span>
          <span className="ax-legend-item"><span className="ax-node ax-node--lost">perdida 💀</span> pueden gastar</span>
        </div>

        <div className={`ax-callout ${scenario === 'child-key' || (scenario === 'xpub' && attacker === 'classic') ? 'ax-callout--amber' : 'ax-callout--warn'}`}>
          {explain(scenario, attacker)}
        </div>

        {scenario === 'xpub-child' && (
          <div className="ax-math">
            <div className="ax-section-label">La cuenta, con números reales (semilla de ejemplo)</div>
            <p className="ax-text" style={{ fontSize: '0.86rem' }}>
              Al derivar un hijo normal se hace <span className="ax-mono">k_hija = k_padre + IL</span>, y
              <span className="ax-mono"> IL</span> sale de un HMAC sobre <em>el chain code y la pública del padre</em>:
              justo lo que contiene la xpub. Así que se puede despejar:
            </p>
            <div className="ax-math-eq">k_padre = k_hija − IL (mod n)</div>
            <Tech>
              <div className="ax-math-row"><span>k(/0/0) robada</span><span className="ax-mono">{short(recovery.leafPriv, 16, 8)}</span></div>
              <div className="ax-math-row"><span>IL (de la xpub)</span><span className="ax-mono">{short(recovery.step1.ilHex, 16, 8)}</span></div>
              <div className="ax-math-row"><span>= k(/0)</span><span className="ax-mono">{short(recovery.step1.recoveredPrivateKeyHex, 16, 8)}</span></div>
              <div className="ax-math-row"><span>IL (de la xpub)</span><span className="ax-mono">{short(recovery.step2.ilHex, 16, 8)}</span></div>
              <div className="ax-math-row"><span>= k(cuenta)</span><span className="ax-mono">{short(recovery.step2.recoveredPrivateKeyHex, 16, 8)}</span></div>
            </Tech>
            <div className={`ax-callout ${recovery.matchesReal ? 'ax-callout--warn' : 'ax-callout--info'}`} style={{ marginTop: '0.5rem' }}>
              {recovery.matchesReal
                ? <>✓ Calculado aquí mismo: coincide con la privada real de la cuenta. Dos restas y la cuenta entera es del atacante.</>
                : <>✗ No coincide (no debería pasar: revisa los tests).</>}
            </div>
            <Tech>
              En la derivación hardened el HMAC lleva la <em>privada</em> del padre en vez de la
              pública, así que sin ella no hay forma de calcular IL. Por eso propósito, moneda y
              cuenta son hardened: si cae una cuenta, la maestra y las demás cuentas siguen a salvo.
            </Tech>
          </div>
        )}
      </Section>

      <Takeaways items={[
        <>Cada input se firma con la <strong>privada hija</strong> de su dirección. La maestra no firma nunca (puede estar en una hardware wallet desconectada).</>,
        <>Una privada hija filtrada compromete <strong>solo esa dirección</strong>… siempre que tu <strong>xpub</strong> no se haya filtrado también.</>,
        <>Trata la xpub como algo <strong>privado</strong>: no puede gastar, pero revela todo tu historial, y combinada con una privada hija (o ante quien sepa resolver el logaritmo discreto) lo entrega todo.</>,
      ]} />

      <GuideFooter step="exp-signing" />
    </div>
  );
}
