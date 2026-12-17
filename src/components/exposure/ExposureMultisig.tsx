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
            <span>No van a la cadena. Pero en multisig <strong>se comparten</strong>: cada cosignatario y la app coordinadora guardan el descriptor con las 3 xpubs. Más copias, más sitios por donde se puede filtrar (lo vemos abajo).</span>
          </div>
        </div>

        <table className="ax-cmp ax-ms-table">
          <thead>
            <tr><th /><th>🔑 Una firma</th><th>🤝 Multisig 2-de-3</th></tr>
          </thead>
          <tbody>
            <tr><td className="ax-cmp-type">Al recibir</td><td>solo el hash</td><td>solo el hash</td></tr>
            <tr><td className="ax-cmp-type">Al gastar se publica</td><td><strong>1</strong> pública</td><td>las <strong>3</strong> públicas de esa dirección</td></tr>
            <tr><td className="ax-cmp-type">Para robar lo que quede</td><td>romper <strong>1</strong> clave</td><td>romper <strong>2</strong> de las 3</td></tr>
            <tr><td className="ax-cmp-type">Otras direcciones</td><td>no les afecta</td><td>no les afecta</td></tr>
            <tr><td className="ax-cmp-type">La xpub</td><td>se recalcula desde la semilla, si la wallet sigue los estándares (ruta y tipo de dirección)</td><td><strong>hay que guardar el descriptor</strong> (las 3 xpubs), y en varias copias</td></tr>
          </tbody>
        </table>
        <Tech>
          Romper 2 claves cuesta el <em>doble</em>, no el cuadrado: cada una se ataca por separado.
          La fuerza del multisig está en que hacen falta dos semillas para gastar, no en hacer más
          difícil el ataque matemático.
        </Tech>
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

      <Section label="El descriptor" title="Guárdalo… pero ojo dónde">
        <p>
          En una wallet de una firma parece que la xpub "sale sola" de la semilla, pero no es
          magia: la wallet la encuentra porque sigue un <strong>estándar</strong> que dice dónde
          buscar. Con BIP84 sabe que la ruta es <code>m/84'/0'/0'</code> y que las direcciones son
          bc1q, así que deriva esa xpub y mira si las direcciones tienen historial. Si tu wallet
          original usó otra ruta, otra cuenta, otro tipo de dirección o una passphrase, la nueva no
          "encontrará" nada aunque la semilla sea correcta.
        </p>
        <Tech>
          Las wallets prueban varias rutas estándar (BIP44, 49, 84, 86) y recorren direcciones hasta
          encontrar unas cuantas seguidas sin uso (el gap limit, normalmente 20). Por eso, incluso
          en una firma, conviene apuntar junto a la semilla qué wallet usaste o el descriptor
          (por ejemplo <code>wpkh([huella/84'/0'/0']xpub…/&lt;0;1&gt;/*)</code>). Ese apunte tiene los
          mismos riesgos que en multisig, aunque con una sola xpub.
        </Tech>
        <p>
          En multisig, en cambio, ningún estándar lo arregla, porque falta información que no
          está en tu semilla: el <strong>descriptor</strong> (las 3 xpubs + la regla 2-de-3) es imprescindible.
          Con 2 de las 3 semillas tienes 2 xpubs, pero sin la tercera no puedes reconstruir el
          script: no encuentras tus direcciones ni puedes gastar. Por eso se dice que no hay que
          perderlo y que conviene tener varias copias. Y cada copia es una xpub filtrable, por tres.
        </p>
        <div className="ax-tech" style={{ borderLeftStyle: 'solid', borderLeftColor: '#fbbf2466' }}>
          <span className="ax-mono" style={{ color: '#fde68a' }}>
            wsh(sortedmulti(2,[A/48'/0'/0'/2']{short(cosigners[0].xpub, 8, 4)}/&lt;0;1&gt;/*,[B/…]{short(cosigners[1].xpub, 8, 4)}/&lt;0;1&gt;/*,[C/…]{short(cosigners[2].xpub, 8, 4)}/&lt;0;1&gt;/*))
          </span>
        </div>

        <div className="ax-xpub-cmp">
          <div className="ax-xpub-col">
            <h3>😱 Si lo pierdes</h3>
            <div className="ax-xpub-sees">
              <ul>
                <li className="ko">✗ con 2 semillas no puedes reconstruir tus direcciones</li>
                <li className="ko">✗ sin direcciones, no hay forma de gastar</li>
                <li className="mid">~ salvo que uno de los cosignatarios o la app conserve una copia</li>
              </ul>
            </div>
          </div>
          <div className="ax-xpub-col">
            <h3>🕵️ Si lo encuentra alguien</h3>
            <div className="ax-xpub-sees">
              <ul>
                <li className="ok">✓ hoy no puede gastar nada: le faltan 2 semillas</li>
                <li className="mid">~ ve <strong>toda</strong> la wallet: saldo, historial y direcciones futuras</li>
                <li className="ko">✗ si cae el logaritmo discreto en 256 bits (cuántico o el posible ataque clásico), le bastan las 3 públicas de <strong>cuenta</strong> que trae: rompiendo 2, tiene la wallet entera, incluidas direcciones que nunca has gastado ni reutilizado</li>
              </ul>
            </div>
          </div>
        </div>

        <div className="ax-callout ax-callout--warn">
          <strong>Ese último punto es el importante:</strong> un descriptor filtrado se salta toda la
          protección del hash que hemos visto en la guía. Ya no es exposición por dirección, es la
          wallet completa.
        </div>

        <div className="ax-section-label" style={{ marginTop: '1rem' }}>Cómo equilibrar "no perderlo" y "no dejarlo por ahí"</div>
        <ul className="ax-ms-tips">
          <li><strong>Una copia junto a cada semilla</strong> (en el mismo sobre o la misma placa): quien la encuentre tiene una semilla y la visibilidad, pero no puede gastar.</li>
          <li><strong>Nunca en la nube ni en el correo sin cifrar.</strong> Si guardas copias digitales, que vayan cifradas (Sparrow, por ejemplo, permite cifrar el fichero de la wallet con contraseña).</li>
          <li><strong>Cuidado con la sincronización de las apps coordinadoras</strong>: comprueba si suben el descriptor a sus servidores y cómo lo protegen.</li>
        </ul>
        <Tech>
          Para montar el multisig entre varias personas existe BIP129 (BSMS, Bitcoin Secure Multisig
          Setup), un protocolo para intercambiar el descriptor de forma segura entre cosignatarios.
          En una firma pasa algo parecido, pero en menor grado: al conectar una hardware wallet, el
          fichero de la wallet guarda la xpub en tu ordenador.
        </Tech>
      </Section>

      <Takeaways items={[
        <>Una dirección multisig es el <strong>hash de un script</strong> que contiene las públicas de todos los cosignatarios.</>,
        <>Para gastar hay que publicar el <strong>script entero</strong>: también la pública del que no firma.</>,
        <>La exposición en la cadena es <strong>por dirección</strong>, igual que con una firma; para robar hay que romper 2 claves en vez de 1.</>,
        <>El <strong>descriptor</strong> hay que guardarlo, pero cada copia expone las 3 xpubs: <strong>junto a las semillas, nunca en claro en la nube</strong>.</>,
      ]} />

      <GuideFooter step="exp-multisig" />
    </div>
  );
}
