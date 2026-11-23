// Types shared by the dictionaries (en.ts, fr.ts) and the strings of each view (`views/*/*.i18n.ts`).
// No import: every view's strings depend on this module, never the reverse.

/** Same keys as `T`, any string values: the shape a translation implements. */
export type Widen<T> = { readonly [K in keyof T]: T[K] extends string ? string : Widen<T[K]> };

/** Strings of one view in one language, collected by `src/i18n/views.ts`. */
export interface ViewStrings {
  /** Sidebar label and page title (`nav.items.<id>`). */
  readonly nav: string;
  /** Description of the view's card in the Overview modules (`nav.modules.<id>`). */
  readonly module?: string;
  /** Strings of the view itself (`views.<id>`). */
  readonly view?: object;
  /**
   * Labels of the credential kinds and detail keys a protocol emits, merged into
   * `views.credentials.kind` and `views.credentials.detailKey` (the Credentials view only aggregates).
   */
  readonly credentials?: {
    readonly kind?: Readonly<Record<string, string>>;
    readonly detailKey?: Readonly<Record<string, string>>;
  };
}

/** Strings of a view in English and French: same keys (typecheck and i18n.test.ts). */
export interface ViewTexts<En extends ViewStrings = ViewStrings> {
  readonly en: En;
  readonly fr: Widen<En>;
}

/** `texts` of a view's `<id>.i18n.ts`: the French strings must have the keys of the English ones. */
export function defineTexts<En extends ViewStrings>(en: En, fr: Widen<En>): ViewTexts<En> {
  return { en, fr };
}
