import { useCallback, useSyncExternalStore } from 'react';

/** Live result of a CSS media query (false where `matchMedia` is unavailable). */
export function useMediaQuery(query: string): boolean {
  const subscribe = useCallback(
    (onChange: () => void) => {
      if (typeof window.matchMedia !== 'function') return () => undefined;
      const mq = window.matchMedia(query);
      mq.addEventListener('change', onChange);
      return () => {
        mq.removeEventListener('change', onChange);
      };
    },
    [query],
  );
  const get = () => typeof window.matchMedia === 'function' && window.matchMedia(query).matches;
  return useSyncExternalStore(subscribe, get, get);
}

/** Tailwind `sm` breakpoint: the header shows compact chips below it. */
export const SM_QUERY = '(min-width: 640px)';

/** Tailwind `md` breakpoint: tables become cards below it (docs/UI_GUIDELINES.md). */
export const MD_QUERY = '(min-width: 768px)';

/** Tailwind `lg` breakpoint. */
export const LG_QUERY = '(min-width: 1024px)';
