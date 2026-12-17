import type { ReactNode } from 'react';
import { useLessonNav } from '../../lessonNav';
import { GUIDE_STEPS, VIS_INFO, useHideTech, type GuideStepId, type Visibility } from './guide';
import './ExposureGuide.css';

// ─── Detalles técnicos (gris, ocultables) ────────────────────

/** Un detalle técnico: importante para que funcione, prescindible para entender. */
export function Tech({ children, inline = false }: { children: ReactNode; inline?: boolean }) {
  const [hide] = useHideTech();
  if (hide) return null;
  return inline
    ? <span className="ax-tech ax-tech--inline">{children}</span>
    : <div className="ax-tech">{children}</div>;
}

export function TechToggle() {
  const [hide, setHide] = useHideTech();
  return (
    <label className="ax-tech-toggle">
      <input type="checkbox" checked={!hide} onChange={e => setHide(!e.target.checked)} />
      <span>Mostrar detalles técnicos <span className="ax-tech-sample">(en gris)</span></span>
    </label>
  );
}

// ─── Cabecera y navegación ──────────────────────────────────

export function GuideHeader({ step, title, children }: { step: GuideStepId; title: string; children: ReactNode }) {
  const goTo = useLessonNav();
  const idx = GUIDE_STEPS.findIndex(s => s.id === step);
  return (
    <header className="ax-header">
      <nav className="ax-progress" aria-label="Pasos de la guía">
        {GUIDE_STEPS.map((s, i) => (
          <button
            key={s.id}
            className={`ax-progress-step ${i === idx ? 'is-current' : ''} ${i < idx ? 'is-done' : ''}`}
            onClick={() => goTo(s.id)}
            aria-current={i === idx ? 'step' : undefined}
          >
            <span className="ax-progress-num">{i + 1}</span>
            <span className="ax-progress-label">{s.short}</span>
          </button>
        ))}
      </nav>
      <div className="ax-kicker">Guía · direcciones y exposición · {idx + 1} de {GUIDE_STEPS.length}</div>
      <h1>{title}</h1>
      <p className="ax-subtitle">{children}</p>
      <TechToggle />
    </header>
  );
}

export function GuideFooter({ step }: { step: GuideStepId }) {
  const goTo = useLessonNav();
  const idx = GUIDE_STEPS.findIndex(s => s.id === step);
  const prev = GUIDE_STEPS[idx - 1];
  const next = GUIDE_STEPS[idx + 1];
  return (
    <nav className="ax-pager">
      {prev ? (
        <button className="ax-pager-btn" onClick={() => goTo(prev.id)}>
          <span className="ax-pager-dir">← Anterior</span>
          <span className="ax-pager-title">{idx}. {prev.short}</span>
        </button>
      ) : <span />}
      {next ? (
        <button className="ax-pager-btn ax-pager-btn--next" onClick={() => goTo(next.id)}>
          <span className="ax-pager-dir">Siguiente →</span>
          <span className="ax-pager-title">{idx + 2}. {next.short}</span>
        </button>
      ) : (
        <button className="ax-pager-btn ax-pager-btn--next" onClick={() => goTo('quantum-audit')}>
          <span className="ax-pager-dir">Ahora, con tu wallet →</span>
          <span className="ax-pager-title">Auditor de exposición cuántica</span>
        </button>
      )}
    </nav>
  );
}

// ─── Piezas pequeñas ────────────────────────────────────────

export function Legend({ only }: { only?: Visibility[] }) {
  const items = (only ?? (Object.keys(VIS_INFO) as Visibility[]));
  return (
    <div className="ax-legend">
      {items.map(v => (
        <span key={v} className={`ax-legend-item ax-vis-${v}`}>
          <span className="ax-dot" />
          <strong>{VIS_INFO[v].label}</strong>
          <span className="ax-legend-hint">{VIS_INFO[v].hint}</span>
        </span>
      ))}
    </div>
  );
}

export function Section({ label, title, children, className = '' }: {
  label?: string; title?: string; children: ReactNode; className?: string;
}) {
  return (
    <section className={`ax-section ${className}`}>
      {label && <div className="ax-section-label">{label}</div>}
      {title && <h2 className="ax-section-title">{title}</h2>}
      {children}
    </section>
  );
}

export function Takeaways({ items }: { items: ReactNode[] }) {
  return (
    <section className="ax-takeaways">
      <div className="ax-section-label">Para llevarte</div>
      <ul>
        {items.map((t, i) => <li key={i}>{t}</li>)}
      </ul>
    </section>
  );
}

export function Lock({ open }: { open: boolean }) {
  return (
    <span className={`ax-lock ${open ? 'is-open' : ''}`} aria-label={open ? 'pública a la vista' : 'solo hash'}>
      {open ? '🔓' : '🔒'}
    </span>
  );
}
