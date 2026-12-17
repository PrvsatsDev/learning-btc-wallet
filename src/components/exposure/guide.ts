import { useEffect, useState } from 'react';
import { accountContext, DEMO_MNEMONIC, type AccountContext } from '../../crypto/address-exposure';

/* Utilidades de la guía "Direcciones y exposición" (sin componentes, para el fast refresh). */

/** Las 5 subsecciones de la guía, en orden. */
export const GUIDE_STEPS = [
  { id: 'exp-keys', short: 'Semilla → dirección' },
  { id: 'exp-signing', short: 'Quién firma' },
  { id: 'exp-lifecycle', short: 'Vida de una dirección' },
  { id: 'exp-coin-control', short: 'Coin control' },
  { id: 'exp-compare', short: 'Comparativa' },
  { id: 'exp-multisig', short: 'Multisig' },
] as const;

export type GuideStepId = (typeof GUIDE_STEPS)[number]['id'];

// ─── Contexto de la semilla de ejemplo (PBKDF2 una sola vez) ──

let demoCtx: AccountContext | null = null;
let demoCtx1: AccountContext | null = null;
/** Cuenta 0 de la semilla de ejemplo BIP84 (abandon … about). */
export function demoContext(): AccountContext {
  if (!demoCtx) demoCtx = accountContext(DEMO_MNEMONIC.split(' '));
  return demoCtx;
}
/** Cuenta 1 de la misma semilla: la usamos como "otra wallet" que recibe pagos. */
export function demoContextOther(): AccountContext {
  if (!demoCtx1) demoCtx1 = accountContext(DEMO_MNEMONIC.split(' '), 1);
  return demoCtx1;
}

// ─── Detalles técnicos: preferencia de mostrar/ocultar ─────

const TECH_KEY = 'ax-hide-tech';
const listeners = new Set<(v: boolean) => void>();

/** Preferencia de UI (no es ningún dato sensible): ocultar o no los detalles técnicos. */
export function useHideTech(): [boolean, (v: boolean) => void] {
  const [hide, setHide] = useState(() => {
    try { return localStorage.getItem(TECH_KEY) === '1'; } catch { return false; }
  });
  useEffect(() => {
    listeners.add(setHide);
    return () => { listeners.delete(setHide); };
  }, []);
  const set = (v: boolean) => {
    try { localStorage.setItem(TECH_KEY, v ? '1' : '0'); } catch { /* sin almacenamiento: da igual */ }
    listeners.forEach(l => l(v));
  };
  return [hide, set];
}

export type Visibility = 'secret' | 'private' | 'public-spend' | 'public';

export const VIS_INFO: Record<Visibility, { label: string; hint: string }> = {
  secret: { label: 'Secreto', hint: 'quien lo tiene, gasta' },
  private: { label: 'Privado, no secreto', hint: 've todo, no gasta' },
  'public-spend': { label: 'Se publica al gastar', hint: 'aparece en el witness' },
  public: { label: 'Público siempre', hint: 'está en la cadena al recibir' },
};

/** Acorta un hex/dirección: abcd1234…wxyz */
export function short(s: string, head = 8, tail = 6): string {
  return s.length <= head + tail + 1 ? s : `${s.slice(0, head)}…${s.slice(-tail)}`;
}

export function sats(n: number): string {
  // es-ES no agrupa los números de 4 cifras (3955); en sats queremos 3.955 siempre
  return String(Math.trunc(n)).replace(/\B(?=(\d{3})+(?!\d))/g, '.');
}

