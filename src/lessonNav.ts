import { createContext, useContext } from 'react';

/**
 * Permite que una lección enlace a otra (p. ej. "Siguiente →" en la guía de
 * direcciones) sin pasar props: App provee `goTo` con el id de la lección.
 */
export const LessonNavContext = createContext<(id: string) => void>(() => {});

export function useLessonNav() {
  return useContext(LessonNavContext);
}
