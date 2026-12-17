import { useMemo, useState } from 'react';
import { deriveScript, SCRIPT_INFO, type ScriptType } from '../../crypto/quantum-exposure';
import { deriveLeaf } from '../../crypto/address-exposure';
import { useLessonNav } from '../../lessonNav';
import { GuideHeader, GuideFooter, Section, Tech, Takeaways } from './shared';
import { demoContext, short } from './guide';

interface Row {
  type: ScriptType;
  era: string;
  stores: string;
  note: string;
}

const ROWS: Row[] = [
  { type: 'p2pk', era: '2009 · Satoshi', stores: 'La pública, tal cual', note: 'Sin dirección: el output es "<pública> OP_CHECKSIG". Las monedas de los primeros bloques (incluidas las de Satoshi) están así.' },
  { type: 'p2pkh', era: '1… · legacy', stores: 'Hash de la pública', note: 'La pública aparece en el scriptSig al gastar.' },
  { type: 'p2sh-p2wpkh', era: '3… · SegWit anidado', stores: 'Hash de un script que contiene el hash de la pública', note: 'Al gastar se publican el script y la pública.' },
  { type: 'p2wpkh', era: 'bc1q… · SegWit', stores: 'Hash de la pública', note: 'La pública va en el witness al gastar. El caso de esta guía.' },
  { type: 'p2tr', era: 'bc1p… · Taproot', stores: 'La pública (ajustada), tal cual', note: 'La output key Q está dentro de la dirección: expuesta desde el primer cobro.' },
];

/** Colorea un scriptPubKey: opcodes, hash o clave. */
function SpkBytes({ type, spk }: { type: ScriptType; spk: string }) {
  switch (type) {
    case 'p2pk':
      return <><span className="ax-spk-op">21</span><span className="ax-spk-key">{spk.slice(2, -2)}</span><span className="ax-spk-op">ac</span></>;
    case 'p2pkh':
      return <><span className="ax-spk-op">76a914</span><span className="ax-spk-hash">{spk.slice(6, -4)}</span><span className="ax-spk-op">88ac</span></>;
    case 'p2sh-p2wpkh':
      return <><span className="ax-spk-op">a914</span><span className="ax-spk-hash">{spk.slice(4, -2)}</span><span className="ax-spk-op">87</span></>;
    case 'p2wpkh':
      return <><span className="ax-spk-op">0014</span><span className="ax-spk-hash">{spk.slice(4)}</span></>;
    case 'p2tr':
      return <><span className="ax-spk-op">5120</span><span className="ax-spk-key">{spk.slice(4)}</span></>;
    default:
      return <>{spk}</>;
  }
}

const SPK_ASM: Partial<Record<ScriptType, string>> = {
  'p2pk': '<pública 33 B> OP_CHECKSIG',
  'p2pkh': 'OP_DUP OP_HASH160 <hash 20 B> OP_EQUALVERIFY OP_CHECKSIG',
  'p2sh-p2wpkh': 'OP_HASH160 <hash del script 20 B> OP_EQUAL',
  'p2wpkh': 'OP_0 <hash 20 B>',
  'p2tr': 'OP_1 <output key Q 32 B>',
};

export function ExposureCompare() {
  const goTo = useLessonNav();
  const [sel, setSel] = useState<ScriptType>('p2wpkh');

  const derived = useMemo(() => {
    const pub = deriveLeaf(demoContext().account, 0, 0).publicKey;
    return Object.fromEntries(ROWS.map(r => [r.type, deriveScript(pub, r.type, true)]));
  }, []);
  const d = derived[sel];
  const row = ROWS.find(r => r.type === sel)!;
  const keyInOutput = SCRIPT_INFO[sel].exposedWhen === 'recibir';

  return (
    <div className="ax-page">
      <GuideHeader step="exp-compare" title="Comparativa: qué revela cada tipo de dirección">
        Todo lo anterior era SegWit (bc1q). Con <strong>la misma clave</strong> se pueden hacer
        direcciones de varios tipos, y no todos esconden la pública igual. Pulsa una fila para
        ver los bytes reales del output.
      </GuideHeader>

      <Section label="Una clave, cinco candados" title="¿Cuándo aparece la pública en la cadena?">
        <table className="ax-cmp">
          <thead>
            <tr>
              <th>Tipo</th>
              <th className="ax-hide-sm">El output guarda…</th>
              <th>Pública visible</th>
            </tr>
          </thead>
          <tbody>
            {ROWS.map(r => {
              const when = SCRIPT_INFO[r.type].exposedWhen;
              return (
                <tr key={r.type} className={sel === r.type ? 'is-sel' : ''} onClick={() => setSel(r.type)}>
                  <td className="ax-cmp-type">{SCRIPT_INFO[r.type].label}<small>{r.era}</small></td>
                  <td className="ax-hide-sm">{r.stores}</td>
                  <td>
                    <span className={`ax-when ${when === 'recibir' ? 'ax-when--receive' : 'ax-when--spend'}`}>
                      {when === 'recibir' ? '⚠ desde que recibes' : '🔒 al gastar'}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>

        <div className="ax-spk">
          <div className="ax-card-title" style={{ marginBottom: '0.35rem' }}>
            {SCRIPT_INFO[sel].label}
            <span className={`ax-tag ${keyInOutput ? 'ax-tag--secret' : 'ax-tag--public'}`}>
              {keyInOutput ? 'clave en el output' : 'solo hash en el output'}
            </span>
          </div>
          <div className="ax-addr-sub" style={{ marginBottom: '0.45rem' }}>
            Dirección: <span className="ax-mono" style={{ color: 'var(--ax-chain)' }}>{d.address ?? '— (P2PK no tiene formato de dirección)'}</span>
          </div>
          <div className="ax-spk-bytes"><SpkBytes type={sel} spk={d.scriptPubKey} /></div>
          <Tech><span className="ax-mono">{SPK_ASM[sel]}</span></Tech>
          <p className="ax-text" style={{ fontSize: '0.86rem', marginTop: '0.45rem' }}>
            {row.note}{' '}
            <span style={{ color: '#94a3b8' }}>Dónde se ve la clave: {SCRIPT_INFO[sel].where}.</span>
          </p>
          <div className="ax-legend" style={{ marginTop: '0.5rem', marginBottom: 0 }}>
            <span className="ax-legend-item"><span className="ax-spk-op ax-mono">opcodes</span></span>
            <span className="ax-legend-item"><span className="ax-spk-hash ax-mono">hash</span> no revela la clave</span>
            <span className="ax-legend-item"><span className="ax-spk-key ax-mono">clave</span> pública a la vista</span>
          </div>
          {sel === 'p2tr' && (
            <Tech>
              Q = P + hash("TapTweak", P)·G (BIP86). No es tu pública "pelada", pero da igual: quien saque
              el logaritmo discreto de Q puede gastar por key-path. Pública de la clave: {short(d.publicKey, 10, 6)} →
              Q = {short(d.exposedKey, 10, 6)}.
            </Tech>
          )}
        </div>
      </Section>

      <Section label="Más allá del tipo" title="Otros sitios por donde se escapa una pública">
        <div className="ax-cards">
          <div className="ax-infocard">
            <h3>🤝 Multisig (P2WSH, P2SH)</h3>
            <p>
              El output guarda el hash del script, pero al gastar se publica el script entero con
              <strong> todas</strong> las públicas, también las de los cofirmantes que no firmaron. En un
              2-de-3, un solo gasto expone las 3.
            </p>
          </div>
          <div className="ax-infocard">
            <h3>👁 La xpub</h3>
            <p>
              No está en la cadena, pero si se la das a un servidor (un explorador, una wallet
              online), ese servidor tiene una clave pública de la que salen <strong>todas</strong> tus
              direcciones. Usa tu propio nodo, o Tor, si vas a usarla fuera de casa.
            </p>
          </div>
          <div className="ax-infocard">
            <h3>⏳ La ventana del mempool</h3>
            <p>
              Incluso sin reutilizar, la pública se ve desde que emites la tx hasta que se confirma.
              Un atacante capaz de romper la clave en minutos (hoy, solo un hipotético ordenador cuántico) podría intentar gastar antes que tú. No reutilizar
              reduce el riesgo a esos minutos; no lo elimina.
            </p>
          </div>
          <div className="ax-infocard">
            <h3>🤔 ¿Taproot es un paso atrás?</h3>
            <p>
              Se debatió al activarlo. El argumento: con tanta reutilización, tantas xpubs en
              servidores y la ventana del mempool, la protección del hash ya era parcial, y una
              futura migración post-cuántica tendrá que resolver el problema para todos los tipos.
              Con las sospechas de diciembre de 2026 sobre las curvas de 256 bits, el debate ha
              vuelto: si llegara un ataque clásico, en P2TR no habría capa de hash que lo frenase.
            </p>
          </div>
        </div>
        <Tech>
          Este mismo modelo es el que usa el auditor cuántico de esta web: deriva tus direcciones
          de cada tipo desde la xpub, consulta su historial y te dice cuáles tienen la pública a la
          vista y en qué transacción se publicó.
        </Tech>
      </Section>

      <Section label="Ahora con tu wallet" title="¿Tienes direcciones reutilizadas?">
        <p>
          El auditor de exposición cuántica recorre tus direcciones (desde la xpub, solo lectura;
          en la app de escritorio, por Tor) y clasifica cada una: sin uso, limpia, expuesta y vacía, o
          reutilizada con saldo.
        </p>
        <button className="ax-btn ax-btn--primary" style={{ marginTop: '0.75rem' }} onClick={() => goTo('quantum-audit')}>
          Abrir el auditor de exposición →
        </button>
      </Section>

      <Takeaways items={[
        <><strong>P2PKH, P2SH-P2WPKH y P2WPKH</strong> esconden la pública hasta que gastas. <strong>P2PK y P2TR</strong> la llevan en el propio output.</>,
        <>En multisig, un gasto publica <strong>todas</strong> las públicas del script.</>,
        <>Las reglas de la guía valen para todos los tipos: no reutilices, gasta las monedas de una dirección juntas y no regales tu xpub.</>,
      ]} />

      <GuideFooter step="exp-compare" />
    </div>
  );
}
