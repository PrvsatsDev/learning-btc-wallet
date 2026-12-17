import { useMemo, useState } from 'react';
import { deriveLeaf, p2wpkhOf, simulateSpend, WEIGHT, DUST_P2WPKH, type WalletCoin } from '../../crypto/address-exposure';
import { GuideHeader, GuideFooter, Section, Tech, Takeaways, Lock } from './shared';
import { demoContext, short, sats } from './guide';

const COINS: WalletCoin[] = [
  { id: 'A·1', address: 'A', amount: 10_000 },
  { id: 'A·2', address: 'A', amount: 10_000 },
  { id: 'A·3', address: 'A', amount: 10_000 },
  { id: 'B·1', address: 'B', amount: 25_000 },
  { id: 'D·1', address: 'D', amount: 8_000, revealedBefore: true },
];

const ADDR_META: Record<string, { path: [0 | 1, number]; note: string }> = {
  A: { path: [0, 0], note: 'Tu ejemplo: tres cobros de 10.000 en la misma dirección.' },
  B: { path: [0, 1], note: 'Un cobro normal, en una dirección distinta.' },
  D: { path: [0, 2], note: 'Ya gastaste desde aquí una vez y luego te volvieron a pagar: reutilizada.' },
};

const PRESETS: { label: string; sel: string[]; avoid: boolean }[] = [
  { label: 'Tu ejemplo: 2 de las 3 de A', sel: ['A·1', 'A·2'], avoid: false },
  { label: 'Las 3 de A', sel: ['A·1', 'A·2', 'A·3'], avoid: false },
  { label: 'Solo B', sel: ['B·1'], avoid: false },
  { label: 'Mezclar A y B', sel: ['A·1', 'B·1'], avoid: false },
];

export function ExposureCoinControl() {
  const addrs = useMemo(() => {
    const ctx = demoContext();
    return Object.fromEntries(Object.entries(ADDR_META).map(([k, m]) => [k, p2wpkhOf(deriveLeaf(ctx.account, ...m.path).publicKey).address]));
  }, []);

  const [selected, setSelected] = useState<string[]>(['A·1', 'A·2']);
  const [frozen, setFrozen] = useState<string[]>([]);
  const [amountStr, setAmountStr] = useState('15000');
  const [feeRate, setFeeRate] = useState(5);
  const [avoid, setAvoid] = useState(false);

  const amount = Number(amountStr.replace(/\D/g, ''));
  const r = simulateSpend({ coins: COINS, selected, frozen, amount, feeRate, avoidPartialSpends: avoid });

  const toggleSel = (id: string) => {
    if (frozen.includes(id)) return;
    setSelected(s => (s.includes(id) ? s.filter(x => x !== id) : [...s, id]));
  };
  const toggleFreeze = (id: string) => {
    setFrozen(f => (f.includes(id) ? f.filter(x => x !== id) : [...f, id]));
    setSelected(s => s.filter(x => x !== id));
  };

  const inputIds = new Set(r.inputs.map(c => c.id));
  const newlyExposed = r.remaining.filter(c => c.exposed && !c.revealedBefore);
  const stillExposedBefore = r.remaining.filter(c => c.revealedBefore);
  const maxBar = Math.max(r.totalIn, 1);

  return (
    <div className="ax-page">
      <GuideHeader step="exp-coin-control" title="Coin control: qué monedas gastas">
        Una dirección no tiene "saldo": tiene monedas (UTXOs), y cada una se gasta
        <strong> entera</strong>. Con coin control eliges cuáles. La pregunta del millón: si en una
        dirección hay 3 monedas de 10.000 y gastas 15.000 con 2 de ellas, ¿qué pasa con la tercera?
      </GuideHeader>

      <Section>
        <div className="ax-presets">
          {PRESETS.map(p => (
            <button key={p.label} className="ax-btn" onClick={() => { setSelected(p.sel); setAvoid(p.avoid); setFrozen([]); }}>
              {p.label}
            </button>
          ))}
        </div>

        <div className="ax-cc">
          {/* ── Wallet ── */}
          <div>
            <div className="ax-section-label">Tu wallet · marca qué monedas gastar</div>
            {Object.keys(ADDR_META).map(a => {
              const coins = COINS.filter(c => c.address === a);
              const open = coins.some(c => c.revealedBefore);
              return (
                <div key={a} className={`ax-wallet-addr ${open ? 'is-open' : ''}`}>
                  <div className="ax-addr-head">
                    <Lock open={open} />
                    <span className="ax-addr-name">{a}</span>
                    <span className="ax-addr-sub ax-mono">{short(addrs[a], 10, 6)}</span>
                  </div>
                  <div className="ax-addr-sub" style={{ marginTop: '0.2rem' }}>{ADDR_META[a].note}</div>
                  <div className="ax-wallet-coins">
                    {coins.map(c => {
                      const isFrozen = frozen.includes(c.id);
                      const isSel = selected.includes(c.id) && !isFrozen;
                      const isAuto = r.autoAdded.includes(c.id);
                      return (
                        <div
                          key={c.id}
                          className={`ax-ccoin ${isSel ? 'is-sel' : ''} ${isAuto ? 'is-auto' : ''} ${isFrozen ? 'is-frozen' : ''}`}
                          onClick={() => toggleSel(c.id)}
                        >
                          <input type="checkbox" readOnly checked={isSel || isAuto} disabled={isFrozen} tabIndex={-1} />
                          <span className="ax-ccoin-amt">{sats(c.amount)}</span>
                          <span className="ax-ccoin-id">{c.id}{isAuto ? ' · añadida' : ''}</span>
                          <button
                            className={`ax-ccoin-freeze ${isFrozen ? 'is-on' : ''}`}
                            onClick={e => { e.stopPropagation(); toggleFreeze(c.id); }}
                            title={isFrozen ? 'Descongelar' : 'Congelar (no gastar nunca automáticamente)'}
                          >
                            🧊
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          {/* ── Transacción ── */}
          <div>
            <div className="ax-section-label">La transacción</div>
            <div className="ax-controls">
              <label className="ax-control">
                Pagar
                <input className="ax-input" inputMode="numeric" value={amountStr} onChange={e => setAmountStr(e.target.value)} />
                sats
              </label>
              <label className="ax-control">
                Comisión
                <input type="range" min={1} max={50} value={feeRate} onChange={e => setFeeRate(Number(e.target.value))} style={{ accentColor: '#f7931a' }} />
                <span style={{ color: '#f1f5f9', fontWeight: 600, minWidth: '4.5rem' }}>{feeRate} sat/vB</span>
              </label>
              <label className="ax-control" style={{ cursor: 'pointer', flexBasis: '100%' }}>
                <input type="checkbox" checked={avoid} onChange={e => setAvoid(e.target.checked)} style={{ accentColor: '#f7931a' }} />
                Evitar gastos parciales
                <Tech inline>(<code>avoidpartialspends</code> de Bitcoin Core)</Tech>
              </label>
            </div>

            {r.error === 'no-selection' && <div className="ax-callout ax-callout--info">Marca al menos una moneda a la izquierda.</div>}
            {r.error === 'bad-amount' && <div className="ax-callout ax-callout--info">Escribe cuánto quieres pagar.</div>}

            {r.inputs.length > 0 && r.error !== 'bad-amount' && (
              <div className="ax-txviz">
                <div className="ax-txcol">
                  <span className="ax-txcol-title">Entradas</span>
                  {r.inputs.map(c => (
                    <div key={c.id} className="ax-io ax-io--in" style={{ minHeight: `${1.9 + (c.amount / maxBar) * 2}rem` }}>
                      <span>{c.id}</span><b>{sats(c.amount)}</b>
                    </div>
                  ))}
                </div>
                <div className="ax-txbox">
                  TX
                  <small>{r.vsize} vB</small>
                </div>
                <div className="ax-txcol">
                  <span className="ax-txcol-title">Salidas</span>
                  {r.ok ? (
                    <>
                      <div className="ax-io ax-io--pay" style={{ minHeight: `${1.9 + (amount / maxBar) * 2}rem` }}>
                        <span>Pago</span><b>{sats(amount)}</b>
                      </div>
                      {r.change > 0 && (
                        <div className="ax-io ax-io--change" style={{ minHeight: `${1.9 + (r.change / maxBar) * 2}rem` }}>
                          <span>Cambio → /1/0 🆕</span><b>{sats(r.change)}</b>
                        </div>
                      )}
                      <div className="ax-io ax-io--fee"><span>Comisión ⛏</span><b>{sats(r.fee)}</b></div>
                    </>
                  ) : (
                    <div className="ax-callout ax-callout--warn" style={{ marginTop: 0 }}>
                      No llega: faltan <strong>{sats(r.missing)}</strong> sats (incluida la comisión).
                    </div>
                  )}
                </div>
              </div>
            )}

            {r.ok && (
              <>
                <p className="ax-text" style={{ fontSize: '0.84rem', marginTop: '0.75rem' }}>
                  Entran {sats(r.totalIn)} = pago {sats(amount)} + {r.change > 0 ? <>cambio {sats(r.change)} + </> : null}comisión {sats(r.fee)}.
                </p>
                <Tech>
                  Tamaño: {r.inputs.length} entrada{r.inputs.length > 1 ? 's' : ''} × {WEIGHT.input / 4} vB
                  + {r.change > 0 ? 2 : 1} salida{r.change > 0 ? 's' : ''} × {WEIGHT.output / 4} vB
                  + {WEIGHT.overhead / 4} vB de cabecera = {r.vsize} vB (redondeado hacia arriba) × {feeRate} sat/vB.
                  Cada input pesa más del doble que un output: por eso gastar muchas monedas sale caro.
                </Tech>
              </>
            )}

            {/* ── Avisos ── */}
            {r.inputs.length > 0 && r.ok && (
              <div className="ax-warnings">
                {newlyExposed.length > 0 && (
                  <div className="ax-callout ax-callout--warn">
                    <strong>Gasto parcial:</strong> {newlyExposed.map(c => c.id).join(', ')} {newlyExposed.length > 1 ? 'se quedan' : 'se queda'} en {[...new Set(newlyExposed.map(c => c.address))].join(', ')} sin
                    gastar, pero esta tx publica la pública de esa dirección. {newlyExposed.length > 1 ? 'Quedan' : 'Queda'} <strong>expuesta{newlyExposed.length > 1 ? 's' : ''}</strong> sin
                    que vuelvas a recibir nada.
                    {newlyExposed.some(c => frozen.includes(c.id)) && <> (Congelar una moneda evita que se gaste, no que se exponga.)</>}
                  </div>
                )}
                {r.autoAdded.length > 0 && (
                  <div className="ax-callout ax-callout--ok">
                    <strong>Evitar gastos parciales</strong> ha añadido {r.autoAdded.join(', ')}: si se revela la clave de una dirección, mejor vaciarla del todo.
                    Coste: {r.autoAdded.length} entrada{r.autoAdded.length > 1 ? 's' : ''} más (≈{sats(Math.ceil(r.autoAdded.length * (WEIGHT.input / 4) * feeRate))} sats de comisión), y el resto vuelve como cambio a una dirección nueva.
                  </div>
                )}
                {r.linkedAddresses.length > 1 && (
                  <div className="ax-callout ax-callout--amber">
                    <strong>Privacidad:</strong> esta tx gasta monedas de {r.linkedAddresses.join(' y ')} juntas. Cualquier
                    analista deducirá que son del mismo dueño (heurística de la entrada común): ya no son direcciones "independientes".
                  </div>
                )}
                {r.changeDroppedToFee > 0 && (
                  <div className="ax-callout ax-callout--amber">
                    <strong>Sin cambio:</strong> sobraban {sats(r.changeDroppedToFee)} sats, por debajo del límite de polvo
                    ({DUST_P2WPKH} sats para P2WPKH). Crear un output tan pequeño costaría más de lo que vale, así que se
                    suman a la comisión.
                  </div>
                )}
                {newlyExposed.length === 0 && r.linkedAddresses.length === 1 && !r.inputs.some(c => c.revealedBefore) && (
                  <div className="ax-callout ax-callout--ok">
                    <strong>Limpio:</strong> vacías {r.linkedAddresses[0]} por completo. Su pública se publica, pero ya no
                    queda nada detrás. El cambio va a una dirección nueva, con su pública aún oculta.
                  </div>
                )}
                {newlyExposed.length === 0 && r.linkedAddresses.length === 1 && r.inputs.some(c => c.revealedBefore) && (
                  <div className="ax-callout ax-callout--ok">
                    <strong>Limpieza:</strong> sacas la moneda de {r.linkedAddresses[0]}, cuya pública ya estaba a la vista, y el
                    cambio vuelve a estar detrás de un hash, en una dirección nueva.
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* ── Después ── */}
        {r.ok && (
          <div style={{ marginTop: '1.1rem' }}>
            <div className="ax-section-label">Después de emitir · lo que te queda</div>
            <div className="ax-after">
              {r.remaining.map(c => (
                <span key={c.id} className={`ax-coin ${c.exposed ? 'ax-coin--exposed' : 'ax-coin--hidden'}`}>
                  {c.id} · {sats(c.amount)}
                  <small>{c.exposed ? (c.revealedBefore ? 'ya estaba expuesta' : 'expuesta ahora') : 'protegida'}{c.frozen ? ' · 🧊' : ''}</small>
                </span>
              ))}
              {r.change > 0 && (
                <span className="ax-coin ax-coin--hidden">
                  cambio · {sats(r.change)}
                  <small>protegida · dirección nueva</small>
                </span>
              )}
            </div>
            {stillExposedBefore.length > 0 && !inputIds.has('D·1') && (
              <Tech>D·1 ya estaba expuesta antes de esta tx (dirección reutilizada). Para limpiarla, gástala (sola, para no enlazarla con nada) a una dirección nueva tuya.</Tech>
            )}
          </div>
        )}
      </Section>

      <Section label="La respuesta" title="Se gastan las monedas, no la dirección">
        <p>
          Con 3 × 10.000 en A, pagando 15.000 con las dos primeras: entran 20.000, salen
          15.000 al destinatario, unos 3.950 de cambio <strong>a una dirección nueva</strong> (con 5 sat/vB) y
          unos 1.050 de comisión. <strong>La tercera moneda sigue en A, intacta.</strong>
        </p>
        <p>
          Intacta, pero no igual que antes: como la clave de A es la misma para las tres monedas,
          al gastar dos se publica la pública que también protege a la tercera. Es reutilización
          sin haberlo buscado.
        </p>
      </Section>

      <Takeaways items={[
        <>Un UTXO se gasta <strong>entero</strong>. Lo que sobra vuelve como <strong>cambio</strong> a una dirección nueva (rama <code>/1</code>), y la diferencia entre entradas y salidas es la comisión.</>,
        <>Si una dirección tiene varias monedas, <strong>gastar solo algunas expone las demás</strong>. Gástalas juntas (<em>avoid partial spends</em>) o no recibas dos veces en la misma dirección.</>,
        <>Mezclar monedas de direcciones distintas en una tx las <strong>enlaza</strong> públicamente. Coin control sirve para decidir qué enlazas y qué no.</>,
      ]} />

      <GuideFooter step="exp-coin-control" />
    </div>
  );
}
