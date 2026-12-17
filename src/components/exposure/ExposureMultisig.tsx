import { useMemo, useState } from 'react';
import { demoCosigners, multisigAddressAt } from '../../crypto/address-exposure';
import { deriveMultisigScript } from '../../crypto/quantum-exposure';
import { sha256 } from '../../crypto/sha256';
import { hexToBytes } from '../../crypto/ecdsa';
import { GuideHeader, GuideFooter, Section, Tech, Takeaways, Lock } from './shared';
import { short } from './guide';

type Name = 'A' | 'B' | 'C';
const NAMES: Name[] = ['A', 'B', 'C'];

/** Script 2-de-3 coloreado: OP_2 <A> <B> <C> OP_3 OP_CHECKMULTISIG */
function ScriptView({ pubs, signers, exposed }: { pubs: { name: Name; pub: string }[]; signers?: Name[]; exposed: boolean }) {
  return (
    <span className="ax-ms-script">
      <span className="ax-spk-op">OP_2</span>
      {pubs.map(p => (
        <span key={p.name} className={`ax-ms-key ${exposed ? 'is-exposed' : ''} ${signers && !signers.includes(p.name) ? 'is-nosign' : ''}`}>
          <b>{p.name}</b> {short(p.pub, 4, 4)}
        </span>
      ))}
      <span className="ax-spk-op">OP_3 OP_CHECKMULTISIG</span>
    </span>
  );
}

export function ExposureMultisig() {
  const cosigners = useMemo(() => demoCosigners(), []);
  const [index, setIndex] = useState(0);
  const [signers, setSigners] = useState<Name[]>(['A', 'B']);
  const [spent, setSpent] = useState(true);

  const build = (pubs: Parameters<typeof deriveMultisigScript>[0]) =>
    deriveMultisigScript(pubs, { m: 2, n: 3, sorted: true }, 'p2wsh-multi', true);
  const ms = useMemo(() => multisigAddressAt(cosigners, index, build), [cosigners, index]);
  const other = useMemo(() => multisigAddressAt(cosigners, index === 0 ? 1 : 0, build), [cosigners, index]);
  const scriptHash = useMemo(() => sha256(hexToBytes(ms.witnessScript)).hash, [ms]);
  const pubOf = (n: Name) => ms.pubs.find(p => p.name === n)!.pub;

  const toggleSigner = (n: Name) => {
    setSigners(s => {
      if (s.includes(n)) return s.length > 1 ? s.filter(x => x !== n) : s;
      return s.length < 2 ? [...s, n] : [s[1], n];   // siempre 2 firmantes: sale el más antiguo
    });
  };
  const nonSigner = NAMES.find(n => !signers.includes(n));
  const ready = signers.length === 2;
  // CHECKMULTISIG exige las firmas en el mismo orden que las claves del script
  const sigsInOrder = ms.pubs.map(p => p.name).filter(n => signers.includes(n));

  return (
    <div className="ax-page">
      <GuideHeader step="exp-multisig" title="Multisig: un gasto, todas las públicas">
        En una wallet de una firma, gastar publica <em>una</em> pública. En un multisig 2-de-3
        firman dos personas… pero se publican las <strong>tres</strong>. Veamos por qué, y hasta
        dónde llega eso.
      </GuideHeader>

      <Section label="De un vistazo" title="Cómo se construye una dirección 2-de-3">
        <div className="ax-controls">
          <div className="ax-control">
            Dirección
            <div className="ax-seg">
              <button className={index === 0 ? 'is-on' : ''} onClick={() => setIndex(0)}>/0/0</button>
              <button className={index === 1 ? 'is-on' : ''} onClick={() => setIndex(1)}>/0/1</button>
            </div>
          </div>
        </div>

        <div className="ax-ms-diagram">
          <div className="ax-ms-cos">
            {cosigners.map(c => (
              <div key={c.name} className="ax-ms-col">
                <div className="ax-mini ax-mini--private">
                  <span className="ax-mini-title">xpub de {c.name}</span>
                  <span className="ax-mini-sub">su semilla, su dispositivo</span>
                </div>
                <div className="ax-sum-arrow">↓<span className="ax-sum-note">/0/{index}</span></div>
                <div className="ax-mini ax-mini--public-spend">
                  <span className="ax-mini-title">Pública {c.name} /0/{index}</span>
                  <span className="ax-mini-sub ax-mono">{short(pubOf(c.name), 6, 4)}</span>
                </div>
              </div>
            ))}
          </div>
          <div className="ax-ms-merge" aria-hidden="true">↘ &nbsp; ↓ &nbsp; ↙</div>
          <div className="ax-mini ax-mini--public-spend ax-ms-wscript">
            <span className="ax-mini-title">witnessScript (las 3 públicas + la regla "2 de 3")</span>
            <ScriptView pubs={ms.pubs} exposed={false} />
            <Tech><span className="ax-mono">sortedmulti: las claves se ordenan (BIP67), por eso el orden no es A, B, C.</span></Tech>
          </div>
          <div className="ax-sum-arrow">↓<span className="ax-sum-note">SHA256 (32 bytes) + bech32</span></div>
          <div className="ax-mini ax-mini--public ax-ms-addr">
            <span className="ax-mini-title">Dirección P2WSH /0/{index}</span>
            <span className="ax-mini-sub ax-mono">{short(ms.address, 14, 10)}</span>
          </div>
          <div className="ax-sum-dots">⋮</div>
          <span className="ax-sum-note" style={{ textAlign: 'center' }}>
            /0/{index === 0 ? 1 : 0}: otras tres públicas ({other.pubs.map(p => p.pub.slice(0, 8) + '…').join(', ')}), otro script, otra dirección
          </span>
        </div>
        <p className="ax-text" style={{ fontSize: '0.86rem', marginTop: '0.85rem' }}>
          Igual que en P2WPKH, al recibir solo se ve el hash: <strong>ninguna de las tres públicas</strong> está
          en la cadena. La diferencia está en lo que hay que enseñar para gastar.
        </p>
      </Section>

      <Section label="Pruébalo" title="Gastar: elige quién firma">
        <div className="ax-controls">
          <div className="ax-control">
            Firman
            <div className="ax-ms-signers">
              {NAMES.map(n => (
                <button key={n} className={`ax-ms-signer ${signers.includes(n) ? 'is-on' : ''}`} onClick={() => toggleSigner(n)}>
                  {signers.includes(n) ? '✍️' : '·'} {n}
                </button>
              ))}
            </div>
          </div>
          <div className="ax-control">
            <div className="ax-seg">
              <button className={!spent ? 'is-on' : ''} onClick={() => setSpent(false)}>Antes de gastar</button>
              <button className={spent ? 'is-on' : ''} onClick={() => setSpent(true)}>Después de gastar</button>
            </div>
          </div>
        </div>

        <div className="ax-onchain">
          <h4>⛓ Lo que hay en la cadena</h4>
          <div className="ax-onchain-row">
            <span className="k">Output (al recibir)</span>
            <span className="ax-mono">OP_0 <span className="ax-hl-hash">{short(scriptHash, 12, 8)}</span></span>
          </div>
          {spent && ready && (
            <div className="ax-onchain-row">
              <span className="k">Input (al gastar) · witness, 4 elementos</span>
              <div className="ax-ms-witness">
                <span className="ax-ms-wit ax-ms-wit--muted">‹vacío›</span>
                {sigsInOrder.map(n => <span key={n} className="ax-ms-wit">firma {n}</span>)}
                <span className="ax-ms-wit ax-ms-wit--script">
                  <ScriptView pubs={ms.pubs} signers={signers} exposed />
                </span>
              </div>
            </div>
          )}
        </div>

        <div className="ax-ms-status">
          {NAMES.map(n => {
            const signed = signers.includes(n);
            const open = spent && ready;
            return (
              <div key={n} className={`ax-ms-st ${open ? 'is-open' : ''}`}>
                <Lock open={open} />
                <div>
                  <strong>{n}</strong> {signed ? 'firma' : 'no firma'}
                  <div className="ax-addr-sub">{open ? 'su pública /0/' + index + ' queda publicada' : 'su pública sigue oculta tras el hash'}</div>
                </div>
              </div>
            );
          })}
        </div>

        {spent && ready && nonSigner && (
          <div className="ax-callout ax-callout--warn">
            <strong>{nonSigner} no ha firmado, pero su pública está en la cadena.</strong> El nodo necesita
            el script entero para comprobar dos cosas: que su SHA256 coincide con el hash del
            output y, al ejecutarlo, que las 2 firmas corresponden a 2 de las 3 claves. Si faltara
            una sola clave, el hash no cuadraría.
          </div>
        )}
        <Tech>
          El ‹vacío› del principio está ahí por un error histórico de OP_CHECKMULTISIG, que saca de la
          pila un elemento de más; hoy tiene que estar vacío (BIP147, NULLDUMMY). Las firmas van en
          el mismo orden que sus claves en el script.
        </Tech>
      </Section>

      <Section label="El alcance" title='¿Qué significa "un gasto expone las 3"?'>
        <div className="ax-ms-scope">
          <div className="ax-ms-scope-row is-bad">
            <span className="ax-ms-scope-k">Esta dirección (/0/{index})</span>
            <span>Tras el primer gasto, sus <strong>3 públicas</strong> quedan a la vista para siempre. Si vuelve a recibir, o le quedan monedas, están protegidas solo por el logaritmo discreto.</span>
          </div>
          <div className="ax-ms-scope-row is-good">
            <span className="ax-ms-scope-k">Las demás direcciones</span>
            <span>No les pasa nada: cada dirección usa <strong>otras</strong> hijas de cada cosignatario (cambia arriba a /0/{index === 0 ? 1 : 0} y lo verás).</span>
          </div>
          <div className="ax-ms-scope-row is-warn">
            <span className="ax-ms-scope-k">Las xpubs</span>
            <span>No van a la cadena. Pero en multisig <strong>se comparten</strong>: cada cosignatario y la app coordinadora guardan el descriptor con las 3 xpubs. Más copias, más sitios por donde se puede filtrar.</span>
          </div>
        </div>

        <div className="ax-ms-compare">
          <div className="ax-infocard">
            <h3>🔑 Una firma (P2WPKH)</h3>
            <p>Gastar publica <strong>1 pública</strong>. Para robar lo que quede detrás hay que romper <strong>1 clave</strong>.</p>
          </div>
          <div className="ax-infocard">
            <h3>🤝 2-de-3 (P2WSH)</h3>
            <p>Gastar publica <strong>3 públicas</strong>. Para robar hay que romper <strong>2 de ellas</strong>: más trabajo, aunque el atacante elige las dos que quiera.</p>
          </div>
        </div>
        <p className="ax-text" style={{ fontSize: '0.86rem', marginTop: '0.75rem' }}>
          Así que "un gasto expone las 3" quiere decir las tres públicas <em>de esa dirección</em>, no
          las tres wallets enteras. Las reglas son las mismas de toda la guía: no reutilices
          direcciones, gasta juntas las monedas de una dirección y cuida dónde acaban las xpubs.
        </p>
        <Tech>
          En Taproot cambia: un multisig <code>tr(NUMS, sortedmulti_a(2,A,B,C))</code> gastado por
          script-path publica la hoja con las 3 claves (como P2WSH) más el bloque de control. Con
          MuSig2 por key-path no se publica nada nuevo… porque la clave agregada ya estaba en la
          dirección desde el primer cobro.
        </Tech>
      </Section>

      <Takeaways items={[
        <>Una dirección multisig es el <strong>hash de un script</strong> que contiene las públicas de todos los cosignatarios.</>,
        <>Para gastar hay que publicar el <strong>script entero</strong>: también la pública del que no firma.</>,
        <>La exposición es <strong>por dirección</strong>: las demás direcciones usan otras claves. Las xpubs no van a la cadena, pero se comparten entre cosignatarios.</>,
      ]} />

      <GuideFooter step="exp-multisig" />
    </div>
  );
}
