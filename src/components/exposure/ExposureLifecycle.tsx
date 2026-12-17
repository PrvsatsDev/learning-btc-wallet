import { useMemo, useState } from 'react';
import { compressPublicKey } from '../../crypto/secp256k1';
import { deriveLeaf, p2wpkhOf, replayLife, LIFE_SCENARIOS, type LifeAction } from '../../crypto/address-exposure';
import { GuideHeader, GuideFooter, Section, Tech, Takeaways, Lock } from './shared';
import { demoContext, demoContextOther, short, sats } from './guide';

interface AddrInfo { label: string; path: string; pub: string; hash160: string; address: string }

function useAddrBook(): Record<string, AddrInfo> {
  return useMemo(() => {
    const ctx = demoContext();
    const mk = (label: string, branch: 0 | 1, i: number): AddrInfo => {
      const leaf = deriveLeaf(ctx.account, branch, i);
      return { label, path: `m/84'/0'/0'/${branch}/${i}`, pub: compressPublicKey(leaf.publicKey), ...p2wpkhOf(leaf.publicKey) };
    };
    const other = p2wpkhOf(deriveLeaf(demoContextOther().account, 0, 0).publicKey);
    return {
      A: mk('A', 0, 0),
      C: mk('C (cambio)', 1, 0),
      DEST: { label: 'Destinatario', path: 'otra wallet', pub: '', ...other },
    };
  }, []);
}

/** Qué se ve en la cadena tras la acción actual. */
function OnChain({ action, book, actions, upto }: { action: LifeAction; book: Record<string, AddrInfo>; actions: LifeAction[]; upto: number }) {
  if (action.kind === 'receive') {
    const a = book[action.coin.address];
    return (
      <div className="ax-onchain">
        <h4>⛓ Lo que queda en la cadena</h4>
        <div className="ax-onchain-row">
          <span className="k">Output nuevo · {sats(action.coin.amount)} sats</span>
          <span className="ax-mono">OP_0 <span className="ax-hl-hash">{short(a.hash160, 12, 8)}</span></span>
        </div>
        <p className="ax-text" style={{ fontSize: '0.82rem', marginTop: '0.5rem' }}>
          Solo el <span style={{ color: 'var(--ax-chain)' }}>hash</span>. Tu pública no aparece por ningún lado.
        </p>
      </div>
    );
  }
  // Para saber de qué direcciones salen los inputs, reproducimos el estado anterior
  const before = replayLife(actions, upto - 1);
  const inputs = action.inputs.map(id => before.coins.find(c => c.id === id)!);
  const addrs = [...new Set(inputs.map(c => c.address))];
  const totalIn = inputs.reduce((s, c) => s + c.amount, 0);
  const change = totalIn - action.pay - action.fee;
  return (
    <div className="ax-onchain">
      <h4>⛓ Lo que queda en la cadena</h4>
      {inputs.map((c, i) => {
        const a = book[c.address];
        return (
          <div key={c.id} className="ax-onchain-row">
            <span className="k">Input {i} · gasta {sats(c.amount)} de {c.address} · witness</span>
            <span className="ax-mono"><span className="ax-hl-sig">&lt;firma&gt;</span> <span className="ax-hl-pub">{short(a.pub, 12, 8)}</span></span>
          </div>
        );
      })}
      <div className="ax-onchain-row">
        <span className="k">Output · pago {sats(action.pay)}</span>
        <span className="ax-mono">OP_0 <span className="ax-hl-hash">{short(book.DEST.hash160, 12, 8)}</span></span>
      </div>
      {change > 0 && action.changeTo && (
        <div className="ax-onchain-row">
          <span className="k">Output · cambio {sats(change)} → {action.changeTo}</span>
          <span className="ax-mono">OP_0 <span className="ax-hl-hash">{short(book[action.changeTo].hash160, 12, 8)}</span></span>
        </div>
      )}
      <p className="ax-text" style={{ fontSize: '0.82rem', marginTop: '0.5rem' }}>
        La <span className="ax-hl-pub">pública de {addrs.join(' y ')}</span> queda publicada <strong>para siempre</strong>.
        Cualquiera puede comprobar que su HASH160 es el hash de {addrs.length > 1 ? 'esas direcciones' : 'esa dirección'}.
      </p>
      <Tech>Comisión de esta tx: {sats(action.fee)} sats (entradas − salidas). No aparece como output: se la queda el minero.</Tech>
    </div>
  );
}

export function ExposureLifecycle() {
  const book = useAddrBook();
  const [scenarioId, setScenarioId] = useState<'good' | 'reuse' | 'partial'>('partial');
  const [step, setStep] = useState(0);
  const scenario = LIFE_SCENARIOS.find(s => s.id === scenarioId)!;
  const action = scenario.actions[step];
  const state = replayLife(scenario.actions, step);

  const shownAddrs = ['A', 'C'].filter(a => state.coins.some(c => c.address === a));
  const total = state.exposedSats + state.hiddenSats;

  const pick = (id: typeof scenarioId) => { setScenarioId(id); setStep(0); };

  return (
    <div className="ax-page">
      <GuideHeader step="exp-lifecycle" title="La vida de una dirección">
        Una dirección pasa por estados: sin usar, con monedas protegidas solo por el hash, y
        con su pública ya publicada. Reutilizar es recibir (o seguir teniendo monedas) en
        una dirección cuya pública ya está en la cadena. Avanza paso a paso:
      </GuideHeader>

      <Section>
        <div className="ax-tabs">
          {LIFE_SCENARIOS.map(s => (
            <button key={s.id} className={`ax-tab ${s.id === scenarioId ? 'is-on' : ''}`} onClick={() => pick(s.id)}>
              {s.label}
            </button>
          ))}
        </div>
        <p className="ax-text" style={{ color: '#94a3b8', fontSize: '0.86rem' }}>{scenario.summary}</p>

        <div className="ax-timeline">
          {scenario.actions.map((a, i) => (
            <span key={i} style={{ display: 'contents' }}>
              {i > 0 && <span className="ax-tl-line" />}
              <button
                className={`ax-tl-step ${i === step ? 'is-current' : ''} ${i < step ? 'is-past' : ''}`}
                onClick={() => setStep(i)}
              >
                <span className="ax-tl-dot">{a.kind === 'receive' ? '↓' : '↑'}</span>
                {a.kind === 'receive' ? `Recibir ${sats(a.coin.amount)}` : `Gastar ${sats(a.pay)}`}
              </button>
            </span>
          ))}
        </div>

        <div className="ax-story">{action.text}</div>

        <div className="ax-life">
          <div>
            <div className="ax-section-label">Tus direcciones</div>
            <div className="ax-addrs">
              {shownAddrs.map(name => {
                const info = book[name];
                const open = state.revealed.includes(name);
                const coins = state.coins.filter(c => c.address === name);
                return (
                  <div key={name} className={`ax-addr ${open ? 'is-open' : ''}`}>
                    <div className="ax-addr-head">
                      <Lock open={open} />
                      <span className="ax-addr-name">{info.label}</span>
                      <span className="ax-addr-sub ax-mono">{short(info.address, 10, 6)}</span>
                      <span className={`ax-addr-state ${open ? 'is-open' : 'is-hash'}`}>
                        {open ? 'pública publicada' : 'solo hash'}
                      </span>
                    </div>
                    <div className="ax-coins">
                      {coins.map(c => (
                        <span
                          key={`${c.id}-${c.spent}-${c.exposed}`}
                          className={`ax-coin ${c.spent ? 'ax-coin--spent' : c.exposed ? 'ax-coin--exposed' : 'ax-coin--hidden'}`}
                        >
                          {sats(c.amount)}
                          <small>{c.spent ? 'gastada' : c.exposed ? 'expuesta' : 'protegida'}</small>
                        </span>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="ax-meter">
              <div className="ax-section-label">Tus sats sin gastar</div>
              <div className="ax-meter-bar">
                <span className="ax-meter-hidden" style={{ width: total ? `${(state.hiddenSats / total) * 100}%` : '0%' }} />
                <span className="ax-meter-exposed" style={{ width: total ? `${(state.exposedSats / total) * 100}%` : '0%' }} />
              </div>
              <div className="ax-meter-legend">
                <span className="h">🔒 protegidos por hash: {sats(state.hiddenSats)}</span>
                <span className="e">🔓 con la pública a la vista: {sats(state.exposedSats)}</span>
              </div>
            </div>
          </div>

          <OnChain action={action} book={book} actions={scenario.actions} upto={step} />
        </div>

        <div className="ax-controls" style={{ marginTop: '1rem', marginBottom: 0, justifyContent: 'space-between' }}>
          <button className="ax-btn" onClick={() => setStep(s => s - 1)} disabled={step === 0}>◀ Anterior</button>
          <span style={{ color: '#94a3b8', fontSize: '0.82rem' }}>Paso {step + 1} de {scenario.actions.length}</span>
          {step < scenario.actions.length - 1
            ? <button className="ax-btn ax-btn--primary" onClick={() => setStep(s => s + 1)}>Siguiente ▶</button>
            : <button className="ax-btn" onClick={() => setStep(0)}>↺ Repetir</button>}
        </div>
      </Section>

      <Section label="¿Y qué significa 'expuesta'?" title="Dos capas de protección, y una de ellas se cae">
        <p>
          Una moneda en una dirección sin estrenar está protegida por <strong>dos</strong> cosas: hay que
          adivinar qué pública tiene ese hash (inviable: HASH160 no se invierte) <em>y</em> además
          sacar la privada de esa pública (el logaritmo discreto en secp256k1).
        </p>
        <p>
          Cuando la pública se publica, la primera capa desaparece y solo queda la segunda.
          Durante años eso daba igual: se consideraba que el logaritmo discreto solo caería ante
          un ordenador cuántico suficientemente grande (algoritmo de Shor). Desde diciembre de
          2026 esa certeza ya no existe (ver abajo), y la capa del hash vuelve a importar también
          frente a ataques clásicos. Las monedas que siguen detrás de un hash solo serían
          atacables en el rato en que tu transacción espera en el mempool.
        </p>
        <div className="ax-callout ax-callout--amber">
          <strong>Actualización (diciembre de 2026).</strong> Hasta ahora, romper ECDSA en
          secp256k1 con un ordenador clásico costaba unas 2¹²⁸ operaciones (Pollard rho): inviable.
          A principios de diciembre de 2026, la NSA, Anthropic, OpenAI y otras empresas
          comunicaron que la IA ha encontrado debilidades matemáticas en parte de la criptografía
          actual, <strong>sin publicar los detalles</strong>. La NSA pidió abandonar las curvas
          elípticas salvo P-384 y P-521, y varios criptógrafos lo leen como un posible
          debilitamiento de las curvas de 256 bits. Ninguna fuente oficial nombra secp256k1 y
          <strong> no hay ningún ataque público</strong> contra ella, pero ya no se puede dar por
          hecho que la única amenaza sea la cuántica.
        </div>
        <Tech>
          Una hipótesis que circula (no confirmada): un ataque clásico de "raíz cúbica", que
          rebajaría el coste de 2^(n/2) a unas 2^(n/3) operaciones. Para una curva de 256 bits
          serían ≈2⁸⁵ (caro, pero al alcance de un actor con muchos recursos, y por clave); para
          P-384, ≈2¹²⁸, justo el nivel que antes tenía P-256. Eso cuadraría con que la NSA salve
          P-384, y de ahí su popularidad. La idea viene de antes: Koblitz y Menezes ya se
          preguntaban en 2015 si la NSA tendría algo así, y Bernstein y Lange (2013) describieron
          un ataque de raíz cúbica que necesita una precomputación enorme. El preprint de
          Tsinghua de mediados de diciembre (L[1/2], hecho con IA) es otro resultado: a 256 bits
          no mejora las 2¹²⁸.
        </Tech>
        <div className="ax-callout ax-callout--info">
          <strong>Antes, el motivo principal para no reutilizar era la privacidad.</strong> Cada
          cobro en la misma dirección le dice al mundo que todo ese dinero es de la misma persona,
          y cuánto tienes. Ahora hay además un motivo de seguridad que podría no ser solo a largo
          plazo: mantener la pública oculta tras el hash el máximo tiempo posible.
        </div>
        <Tech>
          "Expuesta" aquí significa que la clave pública es conocida, no que alguien vaya a gastar
          esa moneda mañana. Cuánto riesgo supone depende de lo que finalmente se publique.
        </Tech>
      </Section>

      <Takeaways items={[
        <>Recibir publica solo un <strong>hash</strong>. <strong>Gastar</strong> publica la <strong>pública</strong> de esa dirección para siempre.</>,
        <>Reutilizar = tener monedas sin gastar en una dirección cuya pública ya se ve. Pasa si <strong>vuelves a recibir</strong> después de gastar…</>,
        <>…y también si recibiste <strong>varias monedas</strong> en la misma dirección y <strong>no las gastas todas a la vez</strong>. Eso es justo lo que vemos en el paso siguiente.</>,
      ]} />

      <GuideFooter step="exp-lifecycle" />
    </div>
  );
}
