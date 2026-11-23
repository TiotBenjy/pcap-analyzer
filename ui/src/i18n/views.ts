import type { ViewStrings } from './types';
import * as VIEWS from '../views/registry';

// Strings of every view (`views/*/*.i18n.ts`), collected from the registry (src/views/registry.ts)
// into the shape of the dictionaries: en.ts and fr.ts spread them, so that a new view edits
// neither of them.

type Registry = typeof VIEWS;
/** Id of a view of the registry (`dns`, `httpHeaders`...). */
export type ViewId = keyof Registry;
type En<K extends ViewId> = Registry[K]['texts']['en'];
type WithView = { [K in ViewId]: En<K> extends { view: object } ? K : never }[ViewId];
type WithModule = { [K in ViewId]: En<K> extends { module: string } ? K : never }[ViewId];

export interface CollectedTexts {
  /** `nav.items.<id>`: every view. */
  readonly nav: Readonly<Record<ViewId, string>>;
  /** `nav.modules.<id>`: views shown as Overview module cards. */
  readonly modules: Readonly<Record<WithModule, string>>;
  /** `views.<id>`: views with strings of their own. */
  readonly views: { readonly [K in WithView]: En<K> extends { view: infer V } ? V : never };
}

/** The strings of every view in `lang`, keyed as in the dictionaries. */
export function collectTexts(lang: 'en' | 'fr'): CollectedTexts {
  const nav: Record<string, string> = {};
  const modules: Record<string, string> = {};
  const views: Record<string, object> = {};
  const kinds: Record<string, string> = {};
  const detailKeys: Record<string, string> = {};
  for (const [id, entry] of Object.entries(VIEWS)) {
    const strings: ViewStrings = entry.texts[lang];
    nav[id] = strings.nav;
    if (strings.module !== undefined) modules[id] = strings.module;
    if (strings.view !== undefined) views[id] = strings.view;
    Object.assign(kinds, strings.credentials?.kind);
    Object.assign(detailKeys, strings.credentials?.detailKey);
  }
  // Credentials only aggregates: each protocol names the kinds and detail keys it emits.
  const credentials = views.credentials as { kind?: object; detailKey?: object } | undefined;
  if (credentials !== undefined) {
    views.credentials = {
      ...credentials,
      kind: { ...credentials.kind, ...kinds },
      detailKey: { ...credentials.detailKey, ...detailKeys },
    };
  }
  return { nav, modules, views } as unknown as CollectedTexts;
}
